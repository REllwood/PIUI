use crate::credentials::{CredentialMetadata, CredentialProxy, KeychainRepository, SecretMaterial};
use crate::platform::{
    CREDENTIAL_SHEET_BUSY, CredentialSheetDecision, CredentialSheetRequest, CredentialSheetResult,
    INVALID_CREDENTIAL_INPUT, present_native_credential_sheet,
};
use crate::supervisor::pi_agent_dir_within;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tauri::{AppHandle, State, WebviewWindow};

const MAX_PROVIDER_LABEL_CHARS: usize = 80;

#[derive(Clone)]
pub struct CredentialSheetState {
    active: Arc<AtomicBool>,
    credential_proxy: CredentialProxy,
}

impl CredentialSheetState {
    pub fn new(credential_proxy: CredentialProxy) -> Self {
        Self {
            active: Arc::new(AtomicBool::new(false)),
            credential_proxy,
        }
    }

    fn try_acquire(&self) -> Result<CredentialSheetPermit, String> {
        self.active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| CREDENTIAL_SHEET_BUSY.to_string())?;
        Ok(CredentialSheetPermit {
            active: Arc::clone(&self.active),
        })
    }

    pub(crate) fn credential_proxy(&self) -> CredentialProxy {
        self.credential_proxy.clone()
    }
}

fn import_source_path(app: &AppHandle) -> Result<PathBuf, String> {
    use tauri::Manager;
    let home = app
        .path()
        .home_dir()
        .map_err(|_| "credential-import-source-unavailable".to_string())?;
    Ok(import_source_within(&home))
}

fn import_source_within(home: &Path) -> PathBuf {
    pi_agent_dir_within(home).join("auth.json")
}

// Both commands read and hash the source file and the import writes the
// Keychain, so they run off the main thread.
#[tauri::command]
pub async fn credential_import_inspect(
    app: AppHandle,
) -> Result<crate::credentials::import::ImportInspection, String> {
    let path = import_source_path(&app)?;
    tauri::async_runtime::spawn_blocking(move || crate::credentials::import::inspect(&path))
        .await
        .map_err(|_| "credential-import-worker-failed".to_string())?
}

#[tauri::command]
pub async fn credential_import_selected(
    app: AppHandle,
    state: State<'_, CredentialSheetState>,
    provider_ids: Vec<String>,
) -> Result<crate::credentials::import::ImportReceipt, String> {
    let path = import_source_path(&app)?;
    let proxy = state.credential_proxy();
    tauri::async_runtime::spawn_blocking(move || {
        crate::credentials::import::import_selected(&path, provider_ids, &proxy)
    })
    .await
    .map_err(|_| "credential-import-worker-failed".to_string())?
}

struct CredentialSheetPermit {
    active: Arc<AtomicBool>,
}

impl Drop for CredentialSheetPermit {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
    }
}

#[tauri::command]
pub async fn present_credential_sheet(
    window: WebviewWindow,
    state: State<'_, CredentialSheetState>,
    storage: State<'_, super::application::AppStorageState>,
    request: CredentialSheetRequest,
) -> Result<CredentialSheetResult, String> {
    let provider_id = crate::credentials::proxy::normalise_provider_id(&request.provider_id)?;
    let provider_label = normalise_provider_label(&request.provider_label)?;
    let account_label = KeychainRepository::normalise_account_label(&request.account_label)
        .map_err(|error| error.code().to_string())?;
    let _permit = state.try_acquire()?;

    let system_is_dark = window
        .theme()
        .is_ok_and(|theme| theme == tauri::Theme::Dark);
    let dark = storage.prefers_dark(system_is_dark);
    let decision = present_native_credential_sheet(window, provider_label, dark)
        .await
        .map_err(|error| error.code().to_string())?;
    match prepare_credential_completion(decision, account_label) {
        CredentialCompletion::Complete(result) => Ok(result),
        CredentialCompletion::Persist {
            account_label,
            secret,
        } => {
            let credential_proxy = state.credential_proxy.clone();
            tauri::async_runtime::spawn_blocking(move || {
                credential_proxy
                    .store_native_api_key(&provider_id, &account_label, secret)
                    .map(|credential_reference| {
                        CredentialSheetResult::saved(credential_reference, account_label)
                    })
                    .map_err(str::to_owned)
            })
            .await
            .map_err(|_| "keychain-unavailable".to_string())?
        }
    }
}

enum CredentialCompletion {
    Complete(CredentialSheetResult),
    Persist {
        account_label: String,
        secret: SecretMaterial,
    },
}

fn prepare_credential_completion(
    decision: CredentialSheetDecision,
    account_label: String,
) -> CredentialCompletion {
    match decision {
        CredentialSheetDecision::Cancel => {
            CredentialCompletion::Complete(CredentialSheetResult::cancelled(account_label))
        }
        CredentialSheetDecision::Save(secret) => CredentialCompletion::Persist {
            account_label,
            secret,
        },
    }
}

#[doc(hidden)]
pub fn store_credential(
    repository: &KeychainRepository,
    account_label: &str,
    secret: SecretMaterial,
) -> Result<CredentialSheetResult, String> {
    repository
        .create(account_label, secret)
        .map(map_created_credential)
        .map_err(|error| error.code().to_string())
}

fn map_created_credential(metadata: CredentialMetadata) -> CredentialSheetResult {
    CredentialSheetResult::saved(metadata.credential_id, metadata.account_label)
}

fn normalise_provider_label(provider_label: &str) -> Result<String, String> {
    let provider_label = provider_label.trim();
    if provider_label.is_empty()
        || provider_label.chars().count() > MAX_PROVIDER_LABEL_CHARS
        || provider_label.chars().any(char::is_control)
    {
        Err(INVALID_CREDENTIAL_INPUT.to_string())
    } else {
        Ok(provider_label.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CredentialCompletion, CredentialSheetState, map_created_credential,
        normalise_provider_label, prepare_credential_completion,
    };
    use crate::credentials::{CredentialMetadata, CredentialProxy, KeychainRepository};
    use crate::platform::{CREDENTIAL_SHEET_BUSY, CredentialSheetDecision};

    #[test]
    fn import_source_is_the_shared_pi_agent_directory() {
        assert_eq!(
            super::import_source_within(std::path::Path::new("/Users/example")),
            std::path::Path::new("/Users/example/.pi/agent/auth.json")
        );
    }

    #[test]
    fn credential_sheet_provider_label_is_bounded_and_normalised() {
        assert_eq!(
            normalise_provider_label("  Example provider  ").unwrap(),
            "Example provider"
        );
        assert!(normalise_provider_label("").is_err());
        assert!(normalise_provider_label("provider\nlabel").is_err());
        assert!(normalise_provider_label(&"p".repeat(81)).is_err());
    }

    #[test]
    fn credential_sheet_provider_id_uses_proxy_bounds() {
        assert_eq!(
            crate::credentials::proxy::normalise_provider_id("example-provider").unwrap(),
            "example-provider"
        );
        assert!(crate::credentials::proxy::normalise_provider_id("").is_err());
        assert!(crate::credentials::proxy::normalise_provider_id("provider\nname").is_err());
        assert!(crate::credentials::proxy::normalise_provider_id(&"p".repeat(129)).is_err());
    }

    #[test]
    fn credential_sheet_account_label_uses_keychain_bounds() {
        assert_eq!(
            KeychainRepository::normalise_account_label("  Work account  ").unwrap(),
            "Work account"
        );
        assert!(KeychainRepository::normalise_account_label("").is_err());
        assert!(KeychainRepository::normalise_account_label("account\nlabel").is_err());
        assert!(KeychainRepository::normalise_account_label(&"a".repeat(129)).is_err());
    }

    #[test]
    fn credential_sheet_guard_rejects_concurrency_and_releases_on_drop() {
        let state = CredentialSheetState::new(CredentialProxy::default());
        let permit = state.try_acquire().unwrap();
        let error = match state.try_acquire() {
            Ok(_) => panic!("concurrent credential sheet was accepted"),
            Err(error) => error,
        };
        assert_eq!(error, CREDENTIAL_SHEET_BUSY);
        drop(permit);
        assert!(state.try_acquire().is_ok());
    }

    #[test]
    fn credential_sheet_cancel_completes_without_requesting_storage() {
        let completion =
            prepare_credential_completion(CredentialSheetDecision::Cancel, "Work account".into());
        let CredentialCompletion::Complete(result) = completion else {
            panic!("cancelled credential sheet requested persistence");
        };
        assert_eq!(
            serde_json::to_value(result).unwrap(),
            serde_json::json!({
                "credentialReference": null,
                "savedState": "cancelled",
                "validationState": "not-run",
                "accountLabel": "Work account"
            })
        );
    }

    #[test]
    fn credential_sheet_saved_result_reports_no_provider_validation() {
        let result = map_created_credential(CredentialMetadata {
            credential_id: "credential-0123456789abcdef0123456789abcdef".into(),
            account_label: "Work account".into(),
        });
        assert_eq!(
            serde_json::to_value(result).unwrap(),
            serde_json::json!({
                "credentialReference": "credential-0123456789abcdef0123456789abcdef",
                "savedState": "saved",
                "validationState": "saved-not-validated",
                "accountLabel": "Work account"
            })
        );
    }
}
