use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::change_analyzer::ChangeAnalysis;
use crate::config::PatchProofConfig;
use crate::error::PatchProofError;
use crate::git_inspector::{ChangeKind, GitInspection};
use crate::security::SecurityReport;
use crate::verifier::CheckResult;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum VerificationStatus {
    Passed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEvidenceHash {
    pub path: String,
    pub status: String,
    pub blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckEvidenceHash {
    pub name: String,
    pub blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationManifest {
    pub schema_version: String,
    pub tool_version: String,
    pub run_id: String,
    pub timestamp_utc: String,
    pub project_name: String,
    pub profile: String,
    pub status: VerificationStatus,
    pub git: GitInspection,
    pub analysis: ChangeAnalysis,
    pub security: SecurityReport,
    pub checks: Vec<CheckResult>,
    pub file_hashes: Vec<FileEvidenceHash>,
    pub check_hashes: Vec<CheckEvidenceHash>,
    pub manifest_blake3: String,
    pub integrity_note: String,
}

/// Pure-Rust UTC ISO-8601 timestamp using Howard Hinnant's civil-from-days algorithm.
pub fn current_utc_iso8601() -> (String, u64) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    (
        format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z"),
        secs,
    )
}

pub fn build_manifest(
    repo_root: &Path,
    config: &PatchProofConfig,
    profile: String,
    git: GitInspection,
    analysis: ChangeAnalysis,
    security: SecurityReport,
    checks: Vec<CheckResult>,
) -> Result<VerificationManifest> {
    let (timestamp_utc, unix_secs) = current_utc_iso8601();

    let file_hashes: Vec<FileEvidenceHash> = git
        .files
        .iter()
        .map(|f| {
            let hash = if f.kind == ChangeKind::Deleted {
                blake3::hash(format!("DELETED:{}", f.path).as_bytes())
                    .to_hex()
                    .to_string()
            } else {
                let full_path = repo_root.join(&f.path);
                match fs::read(&full_path) {
                    Ok(bytes) => blake3::hash(&bytes).to_hex().to_string(),
                    Err(_) => blake3::hash(format!("UNREADABLE:{}", f.path).as_bytes())
                        .to_hex()
                        .to_string(),
                }
            };
            FileEvidenceHash {
                path: f.path.clone(),
                status: format!("{:?}", f.kind),
                blake3: hash,
            }
        })
        .collect();

    let check_hashes: Vec<CheckEvidenceHash> = checks
        .iter()
        .map(|c| {
            let mut hasher = blake3::Hasher::new();
            hasher.update(c.name.as_bytes());
            hasher.update(b"\n");
            hasher.update(c.command.as_bytes());
            hasher.update(b"\n");
            hasher.update(format!("{:?}", c.exit_code).as_bytes());
            hasher.update(b"\n");
            hasher.update(c.stdout.as_bytes());
            hasher.update(b"\n");
            hasher.update(c.stderr.as_bytes());
            CheckEvidenceHash {
                name: c.name.clone(),
                blake3: hasher.finalize().to_hex().to_string(),
            }
        })
        .collect();

    let required_checks_ok = checks.iter().filter(|c| c.required).all(|c| c.passed);
    let secrets_ok = !config.security.fail_on_secrets || security.secret_findings_count == 0;
    let status = if required_checks_ok && secrets_ok {
        VerificationStatus::Passed
    } else {
        VerificationStatus::Failed
    };

    let run_id = format!("run-{unix_secs}-{}", &git.head_commit);

    let mut manifest = VerificationManifest {
        schema_version: "1.0".into(),
        tool_version: env!("CARGO_PKG_VERSION").into(),
        run_id,
        timestamp_utc,
        project_name: config.project.name.clone(),
        profile,
        status,
        git,
        analysis,
        security,
        checks,
        file_hashes,
        check_hashes,
        manifest_blake3: String::new(),
        integrity_note: "BLAKE3 hashes establish evidence integrity for this manifest, not machine authenticity or mathematical proof of software correctness.".into(),
    };

    let canonical = serde_json::to_vec(&manifest)?;
    manifest.manifest_blake3 = blake3::hash(&canonical).to_hex().to_string();

    Ok(manifest)
}

pub fn save_manifest(output_dir: &Path, manifest: &VerificationManifest) -> Result<PathBuf> {
    let history_dir = output_dir.join("history");
    fs::create_dir_all(&history_dir)
        .with_context(|| format!("Failed to create {}", history_dir.display()))?;

    let json = serde_json::to_string_pretty(manifest)?;
    let latest_path = output_dir.join("evidence.json");
    fs::write(&latest_path, &json)
        .with_context(|| format!("Failed to write {}", latest_path.display()))?;

    let snapshot_path = history_dir.join(format!("{}.json", manifest.run_id));
    let _ = fs::write(&snapshot_path, &json);

    Ok(latest_path)
}

pub fn load_latest_manifest(output_dir: &Path) -> Result<VerificationManifest> {
    let latest_path = output_dir.join("evidence.json");
    if !latest_path.exists() {
        return Err(PatchProofError::EvidenceNotFound(latest_path).into());
    }
    let raw = fs::read_to_string(&latest_path)
        .with_context(|| format!("Failed to read {}", latest_path.display()))?;
    let manifest: VerificationManifest = serde_json::from_str(&raw)
        .with_context(|| format!("Failed to parse {}", latest_path.display()))?;
    Ok(manifest)
}
