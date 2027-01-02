use std::fs;
use std::path::Path;
use std::process::Command;

use assert_cmd::Command as AssertCommand;
use tempfile::TempDir;

fn patchproof_cmd() -> AssertCommand {
    AssertCommand::from_std(Command::new(env!("CARGO_BIN_EXE_patchproof")))
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(dir)
        .args(args)
        .status()
        .expect("git must be available for integration tests");
    assert!(status.success(), "git {args:?} failed");
}

fn init_temp_repo() -> TempDir {
    let tmp = TempDir::new().expect("create temp dir");
    git(tmp.path(), &["init", "-b", "main"]);
    git(tmp.path(), &["config", "user.name", "PatchProof Test"]);
    git(tmp.path(), &["config", "user.email", "test@patchproof.dev"]);

    fs::write(tmp.path().join("README.md"), "# Demo Repo\n").unwrap();
    git(tmp.path(), &["add", "."]);
    git(tmp.path(), &["commit", "-m", "initial commit"]);
    tmp
}

#[test]
fn test_init_and_verify_pass_generates_evidence_and_reports() {
    let repo = init_temp_repo();

    patchproof_cmd()
        .current_dir(repo.path())
        .arg("init")
        .assert()
        .success();

    assert!(repo.path().join("patchproof.toml").exists());

    let cfg = r#"
[project]
name = "demo-service"
output_dir = "patchproof"

[git]
base = "HEAD"

[checks.build]
enabled = true
command = "echo build-ok"

[checks.tests]
enabled = true
command = "echo 'test result: ok. 3 passed; 0 failed;'"

[security]
secret_detection = true
dependency_inspection = true
fail_on_secrets = true

[execution]
timeout_seconds = 15
parallel = false
"#;
    fs::write(repo.path().join("patchproof.toml"), cfg).unwrap();
    fs::write(repo.path().join("app.rs"), "fn main() {}\n").unwrap();

    // Verify requires --yes in non-interactive mode
    patchproof_cmd()
        .current_dir(repo.path())
        .arg("verify")
        .assert()
        .failure();

    // Verify with --yes succeeds and generates BLAKE3 evidence + reports
    let output = patchproof_cmd()
        .current_dir(repo.path())
        .args(["verify", "--yes"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let stdout = String::from_utf8_lossy(&output);
    assert!(stdout.contains("VERIFICATION STATUS"));
    assert!(repo.path().join("patchproof/evidence.json").exists());
    assert!(repo.path().join("patchproof/report.md").exists());
    assert!(repo.path().join("patchproof/report.html").exists());

    let json_out = patchproof_cmd()
        .current_dir(repo.path())
        .args(["report", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let parsed: serde_json::Value = serde_json::from_slice(&json_out).unwrap();
    assert_eq!(parsed["status"], "PASSED");
    assert_eq!(parsed["manifest_blake3"].as_str().unwrap().len(), 64);

    patchproof_cmd()
        .current_dir(repo.path())
        .arg("status")
        .assert()
        .success();
}

#[test]
fn test_detects_exposed_dummy_secret_and_fails_verify() {
    let repo = init_temp_repo();

    let cfg = r#"
[project]
name = "secret-test"
output_dir = "patchproof"

[checks.build]
enabled = true
command = "echo ok"

[security]
secret_detection = true
fail_on_secrets = true
"#;
    fs::write(repo.path().join("patchproof.toml"), cfg).unwrap();

    let synthetic_key = format!("{}IOSFODNN7EXAMPLE", "AKIA");
    fs::write(
        repo.path().join("config.rs"),
        format!("pub const KEY: &str = \"{synthetic_key}\";\n"),
    )
    .unwrap();

    patchproof_cmd()
        .current_dir(repo.path())
        .args(["verify", "--yes"])
        .assert()
        .failure();

    let report_md = fs::read_to_string(repo.path().join("patchproof/report.md")).unwrap();
    assert!(report_md.contains("SEC-AWS-KEY"));
    assert!(report_md.contains("AKIA****MPLE"));
    assert!(!report_md.contains(&synthetic_key));
}

#[test]
fn test_failing_command_returns_nonzero_exit_code() {
    let repo = init_temp_repo();
    let cfg = r#"
[project]
name = "fail-test"
output_dir = "patchproof"

[checks.tests]
enabled = true
command = "exit 1"
"#;
    fs::write(repo.path().join("patchproof.toml"), cfg).unwrap();

    patchproof_cmd()
        .current_dir(repo.path())
        .args(["verify", "--yes"])
        .assert()
        .failure();
}

#[test]
fn test_command_timeout_is_enforced() {
    let repo = init_temp_repo();
    #[cfg(windows)]
    let slow_cmd = "ping -n 6 127.0.0.1 > nul";
    #[cfg(not(windows))]
    let slow_cmd = "sleep 5";

    let cfg = format!(
        r#"
[project]
name = "timeout-test"
output_dir = "patchproof"

[checks.build]
enabled = true
command = "{slow_cmd}"
timeout_seconds = 1

[execution]
timeout_seconds = 1
"#
    );
    fs::write(repo.path().join("patchproof.toml"), cfg).unwrap();

    patchproof_cmd()
        .current_dir(repo.path())
        .args(["verify", "--yes"])
        .assert()
        .failure();

    let evidence_raw = fs::read_to_string(repo.path().join("patchproof/evidence.json")).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&evidence_raw).unwrap();
    assert_eq!(parsed["checks"][0]["timed_out"].as_bool(), Some(true));
}
