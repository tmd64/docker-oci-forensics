use std::fs;
use std::process::Command;

#[test]
fn analyzes_existing_r002_layout_and_writes_json() {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let layout = format!("{manifest_dir}/../../dataset/dataset/real/samples/R002/layout");
    let output_path =
        std::env::temp_dir().join(format!("oci-rust-r002-{}.json", std::process::id()));
    let status = Command::new(env!("CARGO_BIN_EXE_oci-forensics-rust"))
        .args(["analyze", &layout, "--platform", "linux/amd64", "--json"])
        .arg(&output_path)
        .output()
        .expect("run native analyzer");
    assert!(
        status.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(&output_path).expect("JSON output"))
            .expect("valid JSON output");
    assert_eq!(value["status"], "complete");
    assert_eq!(
        value["manifest_digest"],
        "sha256:1c30149f5c677e734bae11ba53de42d5d2afcb4e0275d4917b912a6897e164c2"
    );
    assert_eq!(value["residual_count"], 68);
    let _ = fs::remove_file(output_path);
}

#[test]
fn recover_refuses_to_overwrite_existing_output() {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let layout = format!("{manifest_dir}/../../dataset/dataset/real/samples/R002/layout");
    let ground_truth =
        format!("{manifest_dir}/../../dataset/dataset/real/samples/R002/ground_truth.json");
    let truth: serde_json::Value =
        serde_json::from_slice(&fs::read(ground_truth).expect("ground truth"))
            .expect("valid ground truth");
    let version_id = truth["findings"][0]["version_id"]
        .as_str()
        .expect("finding version id");
    let output_path =
        std::env::temp_dir().join(format!("oci-rust-recover-{}.bin", std::process::id()));
    let first = Command::new(env!("CARGO_BIN_EXE_oci-forensics-rust"))
        .args(["recover", &layout, "--version-id", version_id, "--output"])
        .arg(&output_path)
        .output()
        .expect("run recover");
    assert!(
        first.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let second = Command::new(env!("CARGO_BIN_EXE_oci-forensics-rust"))
        .args(["recover", &layout, "--version-id", version_id, "--output"])
        .arg(&output_path)
        .output()
        .expect("run second recover");
    assert!(
        !second.status.success(),
        "second recover unexpectedly overwrote output"
    );
    let _ = fs::remove_file(output_path);
}
