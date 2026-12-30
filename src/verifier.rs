use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Result;
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::config::{NamedCheck, PatchProofConfig};
use crate::error::PatchProofError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub name: String,
    pub command: String,
    pub required: bool,
    pub passed: bool,
    pub timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub duration_ms: u128,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tests_passed: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tests_failed: Option<usize>,
}

/// Ensures explicit user approval before executing configured shell commands.
pub fn confirm_execution(checks: &[NamedCheck], auto_approve: bool) -> Result<()> {
    if checks.is_empty() || auto_approve {
        return Ok(());
    }

    if !io::stdin().is_terminal() {
        return Err(PatchProofError::ExecutionNotApproved.into());
    }

    println!("\nConfigured commands to execute:");
    for c in checks {
        println!("  - [{}] {}", c.name, c.spec.command);
    }
    print!("\nApprove execution of these commands? [y/N]: ");
    io::stdout().flush()?;

    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    let trimmed = answer.trim().to_lowercase();
    if trimmed == "y" || trimmed == "yes" {
        Ok(())
    } else {
        Err(PatchProofError::ExecutionNotApproved.into())
    }
}

fn read_capped<R: Read>(mut reader: R, max_bytes: usize) -> (String, bool) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut truncated = false;

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len() < max_bytes {
                    let take = (max_bytes - buf.len()).min(n);
                    buf.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }

    (String::from_utf8_lossy(&buf).to_string(), truncated)
}

fn parse_test_counts(output: &str) -> (Option<usize>, Option<usize>) {
    let Ok(cargo_re) = Regex::new(r"test result:\s+\w+\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;")
    else {
        return (None, None);
    };

    let mut total_passed = 0usize;
    let mut total_failed = 0usize;
    let mut matched = false;

    for cap in cargo_re.captures_iter(output) {
        if let (Some(p), Some(f)) = (cap.get(1), cap.get(2)) {
            total_passed += p.as_str().parse::<usize>().unwrap_or(0);
            total_failed += f.as_str().parse::<usize>().unwrap_or(0);
            matched = true;
        }
    }

    if matched {
        return (Some(total_passed), Some(total_failed));
    }

    if let Some(cap) = Regex::new(r"\b(\d+)\s+passed\b")
        .ok()
        .and_then(|re| re.captures(output))
    {
        let p = cap[1].parse::<usize>().unwrap_or(0);
        let f = Regex::new(r"\b(\d+)\s+failed\b")
            .ok()
            .and_then(|r| r.captures(output))
            .and_then(|c| c[1].parse::<usize>().ok())
            .unwrap_or(0);
        return (Some(p), Some(f));
    }

    (None, None)
}

pub fn execute_single_check(
    repo_root: &Path,
    check: &NamedCheck,
    default_timeout: u64,
    max_output_bytes: usize,
) -> CheckResult {
    let timeout_secs = check.spec.timeout_seconds.unwrap_or(default_timeout).max(1);
    let timeout = Duration::from_secs(timeout_secs);
    let start = Instant::now();

    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", &check.spec.command]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", &check.spec.command]);
        c
    };

    cmd.current_dir(repo_root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return CheckResult {
                name: check.name.clone(),
                command: check.spec.command.clone(),
                required: check.spec.required,
                passed: false,
                timed_out: false,
                exit_code: None,
                duration_ms: start.elapsed().as_millis(),
                stdout: String::new(),
                stderr: format!("Failed to spawn process: {e}"),
                stdout_truncated: false,
                stderr_truncated: false,
                tests_passed: None,
                tests_failed: None,
            };
        }
    };

    let stdout_handle = child
        .stdout
        .take()
        .map(|out| thread::spawn(move || read_capped(out, max_output_bytes)));
    let stderr_handle = child
        .stderr
        .take()
        .map(|err| thread::spawn(move || read_capped(err, max_output_bytes)));

    let mut timed_out = false;
    let mut exit_code = None;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                break;
            }
        }
    }

    let (stdout, stdout_truncated) = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_else(|| (String::new(), false));
    let (mut stderr, stderr_truncated) = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_else(|| (String::new(), false));

    if timed_out {
        if !stderr.is_empty() {
            stderr.push('\n');
        }
        stderr.push_str(&format!(
            "Command exceeded configured timeout of {timeout_secs}s and was terminated."
        ));
    }

    let combined = format!("{stdout}\n{stderr}");
    let (tests_passed, tests_failed) = parse_test_counts(&combined);
    let passed = !timed_out && exit_code == Some(0);

    CheckResult {
        name: check.name.clone(),
        command: check.spec.command.clone(),
        required: check.spec.required,
        passed,
        timed_out,
        exit_code,
        duration_ms: start.elapsed().as_millis(),
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        tests_passed,
        tests_failed,
    }
}

pub fn run_checks(
    repo_root: &Path,
    checks: &[NamedCheck],
    config: &PatchProofConfig,
) -> Vec<CheckResult> {
    let timeout = config.execution.timeout_seconds;
    let max_bytes = config.execution.max_output_bytes;

    if config.execution.parallel {
        checks
            .par_iter()
            .map(|c| execute_single_check(repo_root, c, timeout, max_bytes))
            .collect()
    } else {
        checks
            .iter()
            .map(|c| execute_single_check(repo_root, c, timeout, max_bytes))
            .collect()
    }
}
