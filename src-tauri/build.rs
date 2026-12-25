use std::path::Path;

fn main() {
    export_runtime_versions();
    tauri_build::build()
}

/// The protocol, Pi and Node versions live in one JSON file that the sidecar,
/// the protocol package and the scripts read too.
fn export_runtime_versions() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../packages/protocol/schema/runtime-versions.json");
    println!("cargo:rerun-if-changed={}", path.display());
    let text = std::fs::read_to_string(&path).expect("runtime-versions.json is readable");
    let versions: serde_json::Value =
        serde_json::from_str(&text).expect("runtime-versions.json is JSON");
    let protocol = versions["protocol"]
        .as_u64()
        .expect("runtime-versions.json names the protocol version");
    let pi = versions["pi"]
        .as_str()
        .expect("runtime-versions.json names the Pi version");
    let node = versions["node"]
        .as_str()
        .expect("runtime-versions.json names the Node version");
    println!("cargo:rustc-env=PIUI_PROTOCOL_VERSION={protocol}");
    println!("cargo:rustc-env=PIUI_PI_VERSION={pi}");
    println!("cargo:rustc-env=PIUI_NODE_VERSION={node}");
}
