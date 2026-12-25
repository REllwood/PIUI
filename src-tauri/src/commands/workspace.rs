use super::bridge::BridgeState;
use crate::domain::workspace::{
    LoadStart, ResourceCounts, TrustState, WorkspaceLifecycle, WorkspaceSummary,
};
use crate::protocol::{Envelope, ProtocolKind};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;
use tauri::{State, WebviewWindow};

const SCHEMA_VERSION: u8 = 1;
const WORKSPACE_TIMEOUT: Duration = Duration::from_secs(30);
const PRIVATE_REJECTED: &str = "workspace private response rejected";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeFolderSelectionRequest {}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceFileDiscoveryRequest {
    workspace_id: String,
    expected_revision: u64,
    query: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StateResponse {
    schema_version: u8,
    revision: u64,
    resource_state: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SyncResponse {
    schema_version: u8,
    revision: u64,
    trust_state: String,
    resource_state: String,
    synced: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LoadResponse {
    schema_version: u8,
    revision: u64,
    resource_state: String,
    counts: ResourceCounts,
    cached: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RevokeResponse {
    schema_version: u8,
    revision: u64,
    resource_state: String,
    requires_generation_stop: bool,
}

/// Internal native-selection seam. It is deliberately not a Tauri command:
/// the WebView cannot supply a project path.
pub(crate) fn acquire_selected_directory(
    state: &BridgeState,
    selected: &Path,
) -> Result<WorkspaceSummary, String> {
    state
        .workspace_registry()
        .acquire_selected_directory(selected)
}

pub(crate) fn inspect_workspace(
    state: &BridgeState,
    workspace_id: &str,
) -> Result<WorkspaceSummary, String> {
    state.workspace_registry().inspect_metadata(workspace_id)
}

pub(crate) fn open_workspace_untrusted(
    state: &BridgeState,
    workspace_id: &str,
    expected_revision: u64,
) -> Result<WorkspaceSummary, String> {
    let registry = state.workspace_registry();
    let summary = registry.open_untrusted(workspace_id, expected_revision)?;
    let generation = current_generation(state)?;
    let response = request(
        state,
        generation,
        "workspace.openUntrusted",
        Map::from_iter([
            ("schemaVersion".into(), Value::from(SCHEMA_VERSION)),
            ("workspaceId".into(), Value::from(workspace_id)),
            ("generation".into(), Value::from(generation)),
            ("revision".into(), Value::from(summary.revision)),
        ]),
    )?;
    let parsed: StateResponse = match parse_success(response) {
        Ok(parsed) => parsed,
        Err(error) => {
            let _ = state.cutoff_generation(generation);
            return Err(error);
        }
    };
    if parsed.schema_version != SCHEMA_VERSION
        || parsed.revision != summary.revision
        || parsed.resource_state != "open"
    {
        let _ = state.cutoff_generation(generation);
        return Err(PRIVATE_REJECTED.into());
    }
    Ok(summary)
}

/// Opens a folder PIUI knows and answers how it stands. Trust that was given and
/// never revoked goes through the same steps as trust given just now, so it gets
/// its own lease and revision.
pub(crate) fn open_workspace(
    state: &BridgeState,
    workspace_id: &str,
) -> Result<WorkspaceSummary, String> {
    let registry = state.workspace_registry();
    let mut workspace = registry.acquire_known(workspace_id)?;
    if workspace.lifecycle != WorkspaceLifecycle::OpenUntrusted {
        let inspected = registry.inspect_metadata(workspace_id)?;
        workspace = open_workspace_untrusted(state, workspace_id, inspected.revision)?;
    }
    if workspace.trust_state == TrustState::Untrusted && registry.trust_is_remembered(workspace_id)
    {
        workspace = authorise_workspace(state, workspace_id, workspace.revision)?;
    }
    Ok(workspace)
}

pub(crate) fn authorise_workspace(
    state: &BridgeState,
    workspace_id: &str,
    expected_revision: u64,
) -> Result<WorkspaceSummary, String> {
    let registry = state.workspace_registry();
    let generation = current_generation(state)?;
    sync_workspace(state, workspace_id, generation)?;
    let grant = registry.reserve_authorise(workspace_id, expected_revision)?;
    let response = request(
        state,
        generation,
        "workspace.authorise",
        Map::from_iter([
            ("schemaVersion".into(), Value::from(SCHEMA_VERSION)),
            ("workspaceId".into(), Value::from(workspace_id)),
            ("generation".into(), Value::from(generation)),
            ("expectedRevision".into(), Value::from(expected_revision)),
            ("revision".into(), Value::from(grant.revision)),
            ("leaseId".into(), Value::from(grant.lease_id.clone())),
        ]),
    );
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            registry.rollback_authorise(&grant);
            state.cutoff_generation(generation)?;
            return Err(error);
        }
    };
    let parsed: StateResponse = match parse_success(response) {
        Ok(parsed) => parsed,
        Err(error) => {
            registry.rollback_authorise(&grant);
            state.cutoff_generation(generation)?;
            return Err(error);
        }
    };
    if parsed.schema_version != SCHEMA_VERSION
        || parsed.revision != grant.revision
        || parsed.resource_state != "trusted"
    {
        registry.rollback_authorise(&grant);
        state.cutoff_generation(generation)?;
        return Err(PRIVATE_REJECTED.into());
    }
    match registry.commit_authorise(&grant) {
        Ok(summary) => Ok(summary),
        Err(error) => {
            registry.rollback_authorise(&grant);
            state.cutoff_generation(generation)?;
            Err(error)
        }
    }
}

pub(crate) fn load_trusted_workspace(
    state: &BridgeState,
    workspace_id: &str,
    expected_revision: u64,
) -> Result<WorkspaceSummary, String> {
    let registry = state.workspace_registry();
    // Hold the generation authority while checking the registry shortcut. This
    // linearises cached/in-progress success against stop/restart; those paths
    // take the same supervisor→registry lock order before invalidation.
    let supervisor = state.supervisor();
    let authority = supervisor
        .lock()
        .map_err(|_| "sidecar state unavailable".to_string())?;
    let generation = authority
        .current_generation()
        .ok_or_else(|| "sidecar unavailable".to_string())?;
    let existing = registry.existing_load(workspace_id, expected_revision, generation)?;
    if let Some(existing) = existing {
        return match existing {
            LoadStart::Cached(summary) | LoadStart::InProgress(summary) => Ok(summary),
            LoadStart::Dispatch(_) => Err(PRIVATE_REJECTED.into()),
        };
    }
    drop(authority);
    // A generation that does not already own this load must receive the exact
    // Rust-authoritative trust projection before dispatch can be reserved.
    sync_workspace(state, workspace_id, generation)?;
    let lease = match registry.begin_load(workspace_id, expected_revision, generation)? {
        LoadStart::Cached(summary) | LoadStart::InProgress(summary) => return Ok(summary),
        LoadStart::Dispatch(lease) => lease,
    };
    let snapshot_root = lease
        .snapshot_root
        .to_str()
        .ok_or_else(|| PRIVATE_REJECTED.to_string())?;
    let agent_root = lease
        .agent_root
        .to_str()
        .ok_or_else(|| PRIVATE_REJECTED.to_string())?;
    let response = request(
        state,
        generation,
        "workspace.loadTrusted",
        Map::from_iter([
            ("schemaVersion".into(), Value::from(SCHEMA_VERSION)),
            ("workspaceId".into(), Value::from(workspace_id)),
            ("generation".into(), Value::from(generation)),
            ("revision".into(), Value::from(expected_revision)),
            ("leaseId".into(), Value::from(lease.lease_id.clone())),
            ("snapshotRoot".into(), Value::from(snapshot_root)),
            ("agentRoot".into(), Value::from(agent_root)),
        ]),
    );
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            let _ = registry.mark_load_failed(&lease, true);
            let _ = state.cutoff_generation(generation);
            return Err(error);
        }
    };
    if let Some(error) = response.error.as_ref() {
        let preflight_rejection =
            error.category == crate::protocol::ErrorCategory::PermissionDenied;
        let _ = registry.mark_load_failed(&lease, !preflight_rejection);
        if !preflight_rejection {
            state.cutoff_generation(generation)?;
        }
        return Err(if preflight_rejection {
            "workspace resources were rejected".into()
        } else {
            "workspace execution uncertain".into()
        });
    }
    let parsed: LoadResponse = match parse_success(response) {
        Ok(parsed) => parsed,
        Err(error) => {
            let _ = registry.mark_load_failed(&lease, true);
            let _ = state.cutoff_generation(generation);
            return Err(error);
        }
    };
    if parsed.schema_version != SCHEMA_VERSION
        || parsed.revision != expected_revision
        || parsed.resource_state != "loaded"
        || parsed.cached
    {
        let _ = registry.mark_load_failed(&lease, true);
        let _ = state.cutoff_generation(generation);
        return Err(PRIVATE_REJECTED.into());
    }
    registry.complete_load(&lease, parsed.counts)
}

pub(crate) fn revoke_workspace(
    state: &BridgeState,
    workspace_id: &str,
    expected_revision: u64,
) -> Result<WorkspaceSummary, String> {
    let registry = state.workspace_registry();
    let remembered = registry.trust_is_remembered(workspace_id);
    // Forgotten first, so a crash part way through cannot bring the trust back.
    let forgotten = registry.forget_trust(workspace_id);
    // After a try that could not be saved, access is already off and only the
    // remembered choice is left to remove.
    let current = registry.summary(workspace_id)?;
    if remembered && current.trust_state == TrustState::Revoked {
        return forgotten.map(|()| current);
    }
    let revoked = revoke_open_workspace(state, workspace_id, expected_revision)?;
    forgotten?;
    Ok(revoked)
}

fn revoke_open_workspace(
    state: &BridgeState,
    workspace_id: &str,
    expected_revision: u64,
) -> Result<WorkspaceSummary, String> {
    let registry = state.workspace_registry();
    // Rust authority changes first. If any code attempt was associated with a
    // generation, that exact generation is cut off before a mirror request.
    let outcome = registry.revoke(workspace_id, expected_revision)?;
    if state
        .approval_registry()
        .cancel_workspace(workspace_id)
        .is_err()
    {
        if let Ok(generation) = current_generation(state) {
            let _ = state.cutoff_generation(generation);
        }
        return Err(PRIVATE_REJECTED.into());
    }
    if let Some(generation) = outcome.stop_generation {
        state.product_sessions().take_live_generation(workspace_id);
        state.cutoff_generation(generation)?;
        return Ok(outcome.cleanup());
    }

    let Ok(generation) = current_generation(state) else {
        return Ok(outcome.cleanup());
    };
    // A product session may be running in this workspace without any
    // resource load. The sidecar trusts its runtimes until they end, so the
    // only reliable stop is the generation that owns them. Other sessions
    // in that generation are stopped too; failing closed is deliberate.
    if state.product_sessions().take_live_generation(workspace_id) == Some(generation) {
        state.cutoff_generation(generation)?;
        return Ok(outcome.cleanup());
    }
    let response = request(
        state,
        generation,
        "workspace.revoke",
        Map::from_iter([
            ("schemaVersion".into(), Value::from(SCHEMA_VERSION)),
            ("workspaceId".into(), Value::from(workspace_id)),
            ("generation".into(), Value::from(generation)),
            ("expectedRevision".into(), Value::from(expected_revision)),
            ("revision".into(), Value::from(outcome.summary.revision)),
            ("leaseId".into(), Value::from(outcome.lease_id.clone())),
        ]),
    );
    let parsed: RevokeResponse = match response.and_then(parse_success) {
        Ok(parsed) => parsed,
        Err(error) => {
            state.cutoff_generation(generation)?;
            return Err(error);
        }
    };
    if parsed.schema_version != SCHEMA_VERSION
        || parsed.revision != outcome.summary.revision
        || parsed.resource_state != "revoked"
        || parsed.requires_generation_stop
    {
        state.cutoff_generation(generation)?;
        return Err(PRIVATE_REJECTED.into());
    }
    Ok(outcome.cleanup())
}

fn sync_workspace(state: &BridgeState, workspace_id: &str, generation: u64) -> Result<(), String> {
    let sync = state.workspace_registry().sync_state(workspace_id)?;
    let trust_state = match sync.trust_state {
        TrustState::Untrusted => "untrusted",
        TrustState::Trusted => "trusted",
        TrustState::Revoked => "revoked",
    };
    let mut payload = Map::from_iter([
        ("schemaVersion".into(), Value::from(SCHEMA_VERSION)),
        ("workspaceId".into(), Value::from(sync.workspace_id)),
        ("generation".into(), Value::from(generation)),
        ("revision".into(), Value::from(sync.revision)),
        ("trustState".into(), Value::from(trust_state)),
    ]);
    if let Some(lease_id) = sync.lease_id {
        payload.insert("leaseId".into(), Value::from(lease_id));
    }
    let parsed: SyncResponse =
        parse_success(request(state, generation, "workspace.sync", payload)?)?;
    let compatible_resource = match trust_state {
        "untrusted" => parsed.resource_state == "open",
        "revoked" => parsed.resource_state == "revoked",
        "trusted" => matches!(
            parsed.resource_state.as_str(),
            "trusted" | "loading" | "loaded" | "failed"
        ),
        _ => false,
    };
    if parsed.schema_version != SCHEMA_VERSION
        || parsed.revision != sync.revision
        || parsed.trust_state != trust_state
        || !compatible_resource
        || !parsed.synced
    {
        return Err(PRIVATE_REJECTED.into());
    }
    Ok(())
}

fn current_generation(state: &BridgeState) -> Result<u64, String> {
    state
        .supervisor()
        .lock()
        .map_err(|_| "sidecar state unavailable".to_string())?
        .current_generation()
        .ok_or_else(|| "sidecar unavailable".to_string())
}

fn request(
    state: &BridgeState,
    generation: u64,
    method: &str,
    payload: Map<String, Value>,
) -> Result<Envelope, String> {
    // Reserve the correlation and complete the generation-checked write while
    // holding the supervisor mutex, then release it before any bounded wait.
    // Revoke/stop/restart can therefore cut off a hung worker promptly.
    let supervisor = state.supervisor();
    let waiter = supervisor
        .lock()
        .map_err(|_| "sidecar state unavailable".to_string())?
        .begin_workspace_request(generation, method, payload)?;
    debug_assert_eq!(waiter.generation(), generation);
    waiter.wait(WORKSPACE_TIMEOUT)
}

#[tauri::command]
pub async fn workspace_select_directory(
    window: WebviewWindow,
    state: State<'_, BridgeState>,
    _request: NativeFolderSelectionRequest,
) -> Result<Option<WorkspaceSummary>, String> {
    let selected = crate::platform::present_native_folder_picker(window)
        .await
        .map_err(|error| error.code().to_string())?;
    selected
        .map(|path| acquire_selected_directory(state.inner(), &path))
        .transpose()
}

#[tauri::command]
pub async fn workspace_open(
    state: State<'_, BridgeState>,
    workspace_id: String,
) -> Result<WorkspaceSummary, String> {
    let transport = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || open_workspace(&transport, &workspace_id))
        .await
        .map_err(|_| "workspace worker failed".to_string())?
}

#[tauri::command]
pub fn workspace_inspect(
    state: State<'_, BridgeState>,
    workspace_id: String,
) -> Result<WorkspaceSummary, String> {
    inspect_workspace(state.inner(), &workspace_id)
}

// Each trust transition can wait up to `WORKSPACE_TIMEOUT` for the sidecar,
// so none of them may run on the main thread.
async fn run_workspace_operation(
    state: &BridgeState,
    workspace_id: String,
    expected_revision: u64,
    operation: fn(&BridgeState, &str, u64) -> Result<WorkspaceSummary, String>,
) -> Result<WorkspaceSummary, String> {
    let transport = state.clone();
    tauri::async_runtime::spawn_blocking(move || {
        operation(&transport, &workspace_id, expected_revision)
    })
    .await
    .map_err(|_| "workspace worker failed".to_string())?
}

#[tauri::command]
pub async fn workspace_open_untrusted(
    state: State<'_, BridgeState>,
    workspace_id: String,
    expected_revision: u64,
) -> Result<WorkspaceSummary, String> {
    run_workspace_operation(
        state.inner(),
        workspace_id,
        expected_revision,
        open_workspace_untrusted,
    )
    .await
}

#[tauri::command]
pub async fn workspace_authorise(
    state: State<'_, BridgeState>,
    workspace_id: String,
    expected_revision: u64,
) -> Result<WorkspaceSummary, String> {
    run_workspace_operation(
        state.inner(),
        workspace_id,
        expected_revision,
        authorise_workspace,
    )
    .await
}

#[tauri::command]
pub async fn workspace_load_trusted(
    state: State<'_, BridgeState>,
    workspace_id: String,
    expected_revision: u64,
) -> Result<WorkspaceSummary, String> {
    run_workspace_operation(
        state.inner(),
        workspace_id,
        expected_revision,
        load_trusted_workspace,
    )
    .await
}

#[tauri::command]
pub async fn workspace_revoke(
    state: State<'_, BridgeState>,
    workspace_id: String,
    expected_revision: u64,
) -> Result<WorkspaceSummary, String> {
    run_workspace_operation(
        state.inner(),
        workspace_id,
        expected_revision,
        revoke_workspace,
    )
    .await
}

#[tauri::command]
pub async fn workspace_discover_files(
    state: State<'_, BridgeState>,
    request_data: WorkspaceFileDiscoveryRequest,
) -> Result<Vec<String>, String> {
    if request_data.query.chars().count() > 160 || request_data.query.chars().any(char::is_control)
    {
        return Err("workspace-file-query-invalid".into());
    }
    let workspace = state
        .workspace_registry()
        .execution_context(&request_data.workspace_id, request_data.expected_revision)?;
    let root = workspace.canonical_path;
    let query = request_data.query.to_lowercase();
    tauri::async_runtime::spawn_blocking(move || discover_workspace_files(&root, &query))
        .await
        .map_err(|_| "workspace-file-discovery-worker-failed".to_string())?
}

fn discover_workspace_files(root: &Path, query: &str) -> Result<Vec<String>, String> {
    const MAX_VISITED: usize = 10_000;
    const MAX_RESULTS: usize = 100;
    const MAX_DEPTH: usize = 16;
    let mut stack = vec![(root.to_path_buf(), 0_usize)];
    let mut results = Vec::new();
    let mut visited = 0_usize;
    while let Some((directory, depth)) = stack.pop() {
        if visited >= MAX_VISITED || results.len() >= MAX_RESULTS || depth > MAX_DEPTH {
            break;
        }
        let mut entries = std::fs::read_dir(&directory)
            .map_err(|_| "workspace-file-discovery-failed".to_string())?
            .filter_map(Result::ok)
            .collect::<Vec<_>>();
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            visited += 1;
            if visited > MAX_VISITED || results.len() >= MAX_RESULTS {
                break;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.chars().any(char::is_control)
                || matches!(
                    name.as_ref(),
                    ".git" | "node_modules" | "target" | ".DS_Store"
                )
            {
                continue;
            }
            let path: PathBuf = entry.path();
            let metadata = std::fs::symlink_metadata(&path)
                .map_err(|_| "workspace-file-discovery-failed".to_string())?;
            if metadata.file_type().is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                stack.push((path, depth + 1));
                continue;
            }
            if !metadata.is_file() {
                continue;
            }
            let relative = path
                .strip_prefix(root)
                .map_err(|_| "workspace-file-discovery-failed".to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            if relative.len() <= 1_024 && relative.to_lowercase().contains(query) {
                results.push(relative);
            }
        }
    }
    results.sort();
    Ok(results)
}

fn parse_success<T: for<'de> Deserialize<'de>>(envelope: Envelope) -> Result<T, String> {
    if envelope.kind != ProtocolKind::Response || envelope.error.is_some() {
        return Err(PRIVATE_REJECTED.into());
    }
    serde_json::from_value(Value::Object(envelope.payload)).map_err(|_| PRIVATE_REJECTED.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::bridge::{
        bridge_restart_transport, bridge_start_transport, bridge_stop_transport,
    };
    use crate::protocol::ProtocolKind;
    use crate::supervisor::SupervisorPaths;
    use std::fs;
    use uuid::Uuid;

    #[test]
    fn native_folder_selection_request_rejects_webview_paths() {
        assert!(
            serde_json::from_value::<NativeFolderSelectionRequest>(serde_json::json!({})).is_ok()
        );
        assert!(
            serde_json::from_value::<NativeFolderSelectionRequest>(serde_json::json!({
                "path": "/forged"
            }))
            .is_err()
        );
    }

    #[test]
    fn shared_workspace_response_contract_has_matching_rust_verdicts() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../packages/protocol/fixtures/workspace-contract.json"
        ))
        .unwrap();
        let validate = |payload: &Value| {
            let object = payload.as_object().unwrap().clone();
            let envelope = Envelope {
                version: 1,
                kind: ProtocolKind::Response,
                id: "sidecar-contract".into(),
                correlation_id: Some("rust-workspace-contract".into()),
                decision_id: None,
                sequence: 1,
                payload: object.clone(),
                error: None,
            };
            if object.contains_key("synced") {
                parse_success::<SyncResponse>(envelope).is_ok_and(|response| {
                    response.synced
                        && match response.trust_state.as_str() {
                            "untrusted" => response.resource_state == "open",
                            "revoked" => response.resource_state == "revoked",
                            "trusted" => matches!(
                                response.resource_state.as_str(),
                                "trusted" | "loading" | "loaded" | "failed"
                            ),
                            _ => false,
                        }
                })
            } else if object.contains_key("counts") {
                parse_success::<LoadResponse>(envelope)
                    .and_then(|response| response.counts.validate().map(|_| response))
                    .is_ok()
            } else if object.contains_key("requiresGenerationStop") {
                parse_success::<RevokeResponse>(envelope).is_ok()
            } else {
                parse_success::<StateResponse>(envelope).is_ok()
            }
        };
        for response in fixture["validResponses"].as_array().unwrap() {
            assert!(validate(response));
        }
        for response in fixture["invalidResponses"].as_array().unwrap() {
            assert!(!validate(response));
        }
    }

    #[test]
    fn response_shapes_deny_unknown_keys_and_path_bearing_payloads() {
        let envelope = Envelope {
            version: 1,
            kind: ProtocolKind::Response,
            id: "sidecar-1".into(),
            correlation_id: Some("rust-workspace-1-1".into()),
            decision_id: None,
            sequence: 1,
            payload: Map::from_iter([
                ("schemaVersion".into(), Value::from(1)),
                ("revision".into(), Value::from(1)),
                ("resourceState".into(), Value::from("trusted")),
                ("path".into(), Value::from("/private/canary")),
            ]),
            error: None,
        };
        assert!(parse_success::<StateResponse>(envelope).is_err());
    }

    #[test]
    fn revoking_a_workspace_stops_a_live_product_runtime_without_a_resource_load() {
        let fixture = std::env::temp_dir().join(format!("piui-revoke-runtime-{}", Uuid::new_v4()));
        let resources = fixture.join("sidecar");
        let workspace_root = fixture.join("workspace");
        fs::create_dir_all(resources.join("dist")).unwrap();
        fs::create_dir_all(&workspace_root).unwrap();
        fs::write(resources.join("manifest.json"), b"{}\n").unwrap();
        // Only a handshake: the revoke must not depend on the sidecar
        // agreeing to stop its own runtimes.
        fs::write(
            resources.join("dist/index.js"),
            concat!(
                r#"
process.stdout.write(`${JSON.stringify({version:1,kind:'handshake',id:'sidecar-handshake',
  sequence:0,payload:{nonce:process.env.PIUI_HANDSHAKE_NONCE,
  desktopVersion:process.env.PIUI_DESKTOP_VERSION,protocolVersion:1,nodeVersion:'"#,
                env!("PIUI_NODE_VERSION"),
                r#"',
  piVersion:'"#,
                env!("PIUI_PI_VERSION"),
                r#"',architecture:'arm64',
  capabilities:['cancel','status','stream','host-credentials','workspace-trust-v1']}})}\n`);
process.stdin.resume();
"#
            ),
        )
        .unwrap();
        let paths = SupervisorPaths::validated(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("binaries/piui-node-aarch64-apple-darwin"),
            resources,
        )
        .unwrap();
        let state = BridgeState::new(paths);
        let registry = state.workspace_registry();
        let acquired = registry
            .acquire_selected_directory(&workspace_root)
            .unwrap();
        registry.inspect_metadata(&acquired.workspace_id).unwrap();
        registry.open_untrusted(&acquired.workspace_id, 0).unwrap();
        let (trusted, _) = registry.authorise(&acquired.workspace_id, 0).unwrap();
        bridge_start_transport(&state).unwrap();
        let generation = current_generation(&state).unwrap();
        // A session was created (or resumed) in this workspace, but no
        // resource load ever ran, so the registry has no generation to stop.
        state
            .product_sessions()
            .mark_live(&trusted.workspace_id, generation);

        let revoked = revoke_workspace(&state, &trusted.workspace_id, trusted.revision).unwrap();
        assert_eq!(revoked.trust_state, TrustState::Revoked);
        let status = state.supervisor().lock().unwrap().status();
        assert!(!status.running, "the runtime's generation must be cut off");
        assert!(
            state
                .product_sessions()
                .take_live_generation(&trusted.workspace_id)
                .is_none()
        );
        bridge_stop_transport(&state).unwrap();
        fs::remove_dir_all(fixture).unwrap();
    }

    #[test]
    fn trust_that_could_not_be_forgotten_can_be_removed_on_a_second_try() {
        let fixture = std::env::temp_dir().join(format!("piui-forget-{}", Uuid::new_v4()));
        let resources = fixture.join("sidecar");
        let project = fixture.join("project");
        let remembered = fixture.join("remembered.json");
        fs::create_dir_all(resources.join("dist")).unwrap();
        fs::create_dir_all(&project).unwrap();
        fs::write(resources.join("manifest.json"), b"{}\n").unwrap();
        fs::write(resources.join("dist/index.js"), b"").unwrap();
        let state = BridgeState::with_parts(
            SupervisorPaths::validated(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("binaries/piui-node-aarch64-apple-darwin"),
                resources,
            )
            .unwrap(),
            crate::credentials::CredentialProxy::default(),
            crate::domain::workspace::WorkspaceRegistry::remembering(remembered.clone()),
        );
        let registry = state.workspace_registry();
        let id = registry
            .acquire_selected_directory(&project)
            .unwrap()
            .workspace_id;
        registry.inspect_metadata(&id).unwrap();
        registry.open_untrusted(&id, 0).unwrap();
        let (trusted, _) = registry.authorise(&id, 0).unwrap();
        let lock = |flag: &str| {
            let status = std::process::Command::new("/usr/bin/chflags")
                .args([flag, remembered.to_str().unwrap()])
                .status();
            assert!(status.unwrap().success());
        };

        lock("uchg");
        let first = revoke_workspace(&state, &id, trusted.revision);
        lock("nouchg");
        assert_eq!(first.unwrap_err(), "workspace-trust-not-forgotten");
        assert_eq!(
            registry.summary(&id).unwrap().trust_state,
            TrustState::Revoked
        );

        // The person still holds the revision from before the first try.
        let second = revoke_workspace(&state, &id, trusted.revision).unwrap();
        assert_eq!(second.trust_state, TrustState::Revoked);
        assert!(!registry.trust_is_remembered(&id));
        // With nothing left to forget, a stale request is still refused.
        assert!(revoke_workspace(&state, &id, trusted.revision).is_err());
        fs::remove_dir_all(fixture).unwrap();
    }

    fn copy_tree(source: &Path, destination: &Path) {
        fs::create_dir_all(destination).unwrap();
        for entry in fs::read_dir(source).unwrap() {
            let entry = entry.unwrap();
            let target = destination.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    #[test]
    #[ignore = "requires the staged official Node runtime and sidecar resources"]
    fn a_trusted_project_opens_again_after_piui_restarts() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let fixture =
            std::env::temp_dir().join(format!("piui-remembered-{}", Uuid::new_v4().simple()));
        let project = fixture.join("project");
        fs::create_dir_all(&project).unwrap();
        let start = || {
            let paths = SupervisorPaths::validated(
                manifest.join("binaries/piui-node-aarch64-apple-darwin"),
                manifest.join("resources/sidecar"),
            )
            .expect("stage the official runtime first");
            let state = BridgeState::with_parts(
                paths,
                crate::credentials::CredentialProxy::default(),
                crate::domain::workspace::WorkspaceRegistry::remembering(
                    fixture.join("state/remembered.json"),
                ),
            );
            bridge_start_transport(&state).unwrap();
            state
        };

        let first = start();
        let id = acquire_selected_directory(&first, &project)
            .unwrap()
            .workspace_id;
        assert_eq!(
            open_workspace(&first, &id).unwrap().trust_state,
            TrustState::Untrusted
        );
        // Asking again, and choosing the same folder again, must both work.
        let again = acquire_selected_directory(&first, &project).unwrap();
        assert_eq!(again.workspace_id, id);
        let open = open_workspace(&first, &id).unwrap();
        let trusted = authorise_workspace(&first, &id, open.revision).unwrap();
        assert_eq!(open_workspace(&first, &id).unwrap(), trusted);
        load_trusted_workspace(&first, &id, trusted.revision).unwrap();
        bridge_stop_transport(&first).unwrap();

        let second = start();
        let reopened = open_workspace(&second, &id).unwrap();
        assert_eq!(reopened.trust_state, TrustState::Trusted);
        load_trusted_workspace(&second, &id, reopened.revision).unwrap();
        let revoked = revoke_workspace(&second, &id, reopened.revision).unwrap();
        assert_eq!(revoked.trust_state, TrustState::Revoked);
        bridge_start_transport(&second).unwrap();
        assert_eq!(
            open_workspace(&second, &id).unwrap().trust_state,
            TrustState::Revoked
        );
        bridge_stop_transport(&second).unwrap();

        let third = start();
        assert_eq!(
            open_workspace(&third, &id).unwrap().trust_state,
            TrustState::Untrusted
        );
        bridge_stop_transport(&third).unwrap();
        fs::remove_dir_all(fixture).unwrap();
    }

    #[test]
    #[ignore = "requires the staged official Node runtime and sidecar resources"]
    fn actual_staged_workspace_path_isolated_worker_restart_replay_and_retrust() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let paths = SupervisorPaths::validated(
            manifest.join("binaries/piui-node-aarch64-apple-darwin"),
            manifest.join("resources/sidecar"),
        )
        .expect("stage the official runtime first");
        let state = BridgeState::new(paths);
        bridge_start_transport(&state).unwrap();
        let source =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/fixtures/hostile-project");
        let root =
            std::env::temp_dir().join(format!("piui-a16-actual-{}", Uuid::new_v4().simple()));
        copy_tree(&source, &root);
        let summary = acquire_selected_directory(&state, &root).unwrap();
        inspect_workspace(&state, &summary.workspace_id).unwrap();
        open_workspace_untrusted(&state, &summary.workspace_id, 0).unwrap();
        assert!(load_trusted_workspace(&state, &summary.workspace_id, 0).is_err());
        authorise_workspace(&state, &summary.workspace_id, 0).unwrap();
        bridge_restart_transport(&state).unwrap();
        load_trusted_workspace(&state, &summary.workspace_id, 1).unwrap();
        assert_eq!(
            state
                .workspace_registry()
                .snapshot_marker_lines(&summary.workspace_id)
                .unwrap(),
            1
        );

        let mut replays = Vec::new();
        for _ in 0..16 {
            let replay_state = state.clone();
            let workspace_id = summary.workspace_id.clone();
            replays.push(std::thread::spawn(move || {
                load_trusted_workspace(&replay_state, &workspace_id, 1)
            }));
        }
        assert!(
            replays
                .into_iter()
                .all(|result| result.join().unwrap().is_ok())
        );
        assert_eq!(
            state
                .workspace_registry()
                .snapshot_marker_lines(&summary.workspace_id)
                .unwrap(),
            1
        );
        revoke_workspace(&state, &summary.workspace_id, 1).unwrap();
        bridge_start_transport(&state).unwrap();
        assert!(load_trusted_workspace(&state, &summary.workspace_id, 2).is_err());
        assert!(
            state
                .workspace_registry()
                .snapshot_is_absent(&summary.workspace_id)
                .unwrap()
        );
        assert!(!root.join("import-marker.log").exists());
        authorise_workspace(&state, &summary.workspace_id, 2).unwrap();
        load_trusted_workspace(&state, &summary.workspace_id, 3).unwrap();
        assert_eq!(
            state
                .workspace_registry()
                .snapshot_marker_lines(&summary.workspace_id)
                .unwrap(),
            1
        );
        assert!(!root.join("import-marker.log").exists());

        let hung_root =
            std::env::temp_dir().join(format!("piui-a16-hung-{}", Uuid::new_v4().simple()));
        copy_tree(&source, &hung_root);
        fs::write(
            hung_root.join(".pi/extensions/00-hang.js"),
            "while (true) {}",
        )
        .unwrap();
        let hung = acquire_selected_directory(&state, &hung_root).unwrap();
        inspect_workspace(&state, &hung.workspace_id).unwrap();
        open_workspace_untrusted(&state, &hung.workspace_id, 0).unwrap();
        authorise_workspace(&state, &hung.workspace_id, 0).unwrap();
        let loading_state = state.clone();
        let loading_id = hung.workspace_id.clone();
        let loading =
            std::thread::spawn(move || load_trusted_workspace(&loading_state, &loading_id, 1));
        std::thread::sleep(Duration::from_millis(200));
        let revoke_started = std::time::Instant::now();
        revoke_workspace(&state, &hung.workspace_id, 1).unwrap();
        assert!(revoke_started.elapsed() < Duration::from_secs(2));
        assert!(loading.join().unwrap().is_err());
        assert!(!hung_root.join("import-marker.log").exists());

        let throwing_root =
            std::env::temp_dir().join(format!("piui-a16-throwing-{}", Uuid::new_v4().simple()));
        copy_tree(&source, &throwing_root);
        fs::write(
            throwing_root.join(".pi/extensions/00-throw.js"),
            "throw new Error('project controlled')",
        )
        .unwrap();
        bridge_start_transport(&state).unwrap();
        let throwing = acquire_selected_directory(&state, &throwing_root).unwrap();
        inspect_workspace(&state, &throwing.workspace_id).unwrap();
        open_workspace_untrusted(&state, &throwing.workspace_id, 0).unwrap();
        authorise_workspace(&state, &throwing.workspace_id, 0).unwrap();
        assert!(load_trusted_workspace(&state, &throwing.workspace_id, 1).is_err());
        assert!(!throwing_root.join("import-marker.log").exists());

        let _ = bridge_stop_transport(&state);
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(hung_root).unwrap();
        fs::remove_dir_all(throwing_root).unwrap();
    }
}
