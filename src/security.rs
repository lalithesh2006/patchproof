use std::fs;
use std::path::Path;

use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::change_analyzer::ChangeAnalysis;
use crate::config::PatchProofConfig;
use crate::git_inspector::{ChangeKind, FileChange, GitInspection};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    High,
    Medium,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub rule_id: String,
    pub severity: Severity,
    pub category: String,
    pub file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masked_preview: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityReport {
    pub scanned_files: usize,
    pub secret_findings_count: usize,
    pub findings: Vec<SecurityFinding>,
}

struct SecretRule {
    id: &'static str,
    label: &'static str,
    severity: Severity,
    regex: Regex,
}

fn compile_rules() -> Vec<SecretRule> {
    let raw: &[(&str, &str, Severity, &str)] = &[
        (
            "SEC-AWS-KEY",
            "Potential AWS Access Key ID",
            Severity::High,
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        ),
        (
            "SEC-GITHUB-TOKEN",
            "Potential GitHub Personal Access Token",
            Severity::High,
            r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b",
        ),
        (
            "SEC-PRIVATE-KEY",
            "Private Key Material Header",
            Severity::High,
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        ),
        (
            "SEC-STRIPE-KEY",
            "Potential Live Stripe Secret Key",
            Severity::High,
            r"\bsk_live_[0-9a-zA-Z]{16,}\b",
        ),
        (
            "SEC-SLACK-TOKEN",
            "Potential Slack Token",
            Severity::High,
            r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b",
        ),
        (
            "SEC-GOOGLE-API",
            "Potential Google API Key",
            Severity::High,
            r"\bAIza[0-9A-Za-z\-_]{35}\b",
        ),
        (
            "SEC-API-KEY-ASSIGN",
            "Potential Hardcoded Secret or API Key Assignment",
            Severity::Medium,
            r#"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|db[_-]?password)\s*[:=]\s*["'][A-Za-z0-9_\-\/+=]{16,}["']"#,
        ),
    ];

    raw.iter()
        .filter_map(|(id, label, sev, pat)| {
            Regex::new(pat).ok().map(|regex| SecretRule {
                id,
                label,
                severity: sev.clone(),
                regex,
            })
        })
        .collect()
}

/// Redacts sensitive strings so PatchProof never leaks secrets into its own reports.
pub fn mask_secret(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 8 {
        return "********".to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}****{suffix}")
}

fn scan_single_file(repo_root: &Path, fc: &FileChange, rules: &[SecretRule]) -> Vec<SecurityFinding> {
    if fc.kind == ChangeKind::Deleted {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let lower = fc.path.to_lowercase();
    let filename = Path::new(&lower)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    let is_suspicious_file = (filename.starts_with(".env") && !filename.ends_with(".example"))
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || filename == "id_rsa"
        || filename == "id_ed25519";

    if is_suspicious_file {
        findings.push(SecurityFinding {
            rule_id: "SEC-SUSPICIOUS-FILE".into(),
            severity: Severity::High,
            category: "suspicious-file".into(),
            file: fc.path.clone(),
            line: None,
            message: "Potentially sensitive credential or private key file detected in change set."
                .into(),
            masked_preview: None,
        });
    }

    let full_path = repo_root.join(&fc.path);
    let Ok(bytes) = fs::read(&full_path) else {
        return findings;
    };

    if bytes.len() > 2 * 1024 * 1024 || bytes.contains(&0) {
        return findings;
    }

    let text = String::from_utf8_lossy(&bytes);
    for (idx, line) in text.lines().enumerate() {
        for rule in rules {
            if let Some(m) = rule.regex.find(line) {
                findings.push(SecurityFinding {
                    rule_id: rule.id.into(),
                    severity: rule.severity.clone(),
                    category: "secret".into(),
                    file: fc.path.clone(),
                    line: Some(idx + 1),
                    message: format!(
                        "{} (potential finding — review manually before shipping)",
                        rule.label
                    ),
                    masked_preview: Some(mask_secret(m.as_str())),
                });
            }
        }
    }

    findings
}

pub fn run_security_checks(
    repo_root: &Path,
    git: &GitInspection,
    analysis: &ChangeAnalysis,
    config: &PatchProofConfig,
) -> SecurityReport {
    let mut findings = Vec::new();
    let mut scanned_files = 0usize;

    if config.security.secret_detection {
        let rules = compile_rules();
        let scannable: Vec<&FileChange> = git
            .files
            .iter()
            .filter(|f| f.kind != ChangeKind::Deleted)
            .collect();
        scanned_files = scannable.len();

        let secret_findings: Vec<SecurityFinding> = scannable
            .par_iter()
            .flat_map(|fc| scan_single_file(repo_root, fc, &rules))
            .collect();
        findings.extend(secret_findings);
    }

    if config.security.dependency_inspection {
        for dep in &analysis.dependency_files {
            findings.push(SecurityFinding {
                rule_id: "SEC-DEP-MODIFIED".into(),
                severity: Severity::Info,
                category: "dependency".into(),
                file: dep.clone(),
                line: None,
                message: "Dependency manifest modified — verify package sources and lockfile diffs."
                    .into(),
                masked_preview: None,
            });
        }
    }

    findings.sort_by(|a, b| a.file.cmp(&b.file).then_with(|| a.line.cmp(&b.line)));

    let secret_findings_count = findings
        .iter()
        .filter(|f| f.category == "secret" || f.category == "suspicious-file")
        .count();

    SecurityReport {
        scanned_files,
        secret_findings_count,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mask_secret_redacts_middle() {
        assert_eq!(mask_secret("AKIAIOSFODNN7EXAMPLE"), "AKIA****MPLE");
        assert_eq!(mask_secret("short"), "********");
    }

    #[test]
    fn test_detects_dummy_aws_key() {
        let rules = compile_rules();
        let sample = format!("let aws = \"{}IOSFODNN7EXAMPLE\";", "AKIA");
        assert!(rules
            .iter()
            .any(|r| r.id == "SEC-AWS-KEY" && r.regex.is_match(&sample)));
    }
}
