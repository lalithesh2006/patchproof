use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::PatchProofConfig;
use crate::git_inspector::GitInspection;

const DEPENDENCY_MANIFESTS: &[&str] = &[
    "cargo.toml",
    "cargo.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements.txt",
    "pyproject.toml",
    "poetry.lock",
    "pipfile",
    "pipfile.lock",
    "go.mod",
    "go.sum",
    "gemfile",
    "gemfile.lock",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
];

const CONFIG_FILENAMES: &[&str] = &[
    "patchproof.toml",
    "dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "makefile",
    "tsconfig.json",
    ".eslintrc.json",
    "vite.config.ts",
    "next.config.js",
    "next.config.mjs",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeAnalysis {
    pub files_changed: usize,
    pub dependency_files: Vec<String>,
    pub config_files: Vec<String>,
    pub sensitive_files: Vec<String>,
    pub large_change_warnings: Vec<String>,
    pub risk_level: RiskLevel,
}

pub fn analyze_changes(git: &GitInspection, config: &PatchProofConfig) -> ChangeAnalysis {
    let mut dependency_files = Vec::new();
    let mut config_files = Vec::new();
    let mut sensitive_files = Vec::new();

    for f in &git.files {
        let lower = f.path.to_lowercase();
        let filename = Path::new(&lower)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");

        if DEPENDENCY_MANIFESTS.contains(&filename) {
            dependency_files.push(f.path.clone());
        }

        let is_config = CONFIG_FILENAMES.contains(&filename)
            || lower.starts_with(".github/")
            || filename.starts_with(".env")
            || lower.ends_with(".toml")
            || lower.ends_with(".yaml")
            || lower.ends_with(".yml");
        if is_config {
            config_files.push(f.path.clone());
        }

        let is_sensitive = filename.starts_with(".env")
            || lower.ends_with(".pem")
            || lower.ends_with(".key")
            || lower.ends_with(".p12")
            || config
                .security
                .sensitive_paths
                .iter()
                .any(|sp| lower.contains(&sp.to_lowercase()));
        if is_sensitive {
            sensitive_files.push(f.path.clone());
        }
    }

    let mut large_change_warnings = Vec::new();
    let total_lines = git.total_insertions + git.total_deletions;

    if git.files.len() > config.git.max_files_warning {
        large_change_warnings.push(format!(
            "High file count: {} files changed (threshold: {})",
            git.files.len(),
            config.git.max_files_warning
        ));
    }
    if total_lines > config.git.max_lines_warning {
        large_change_warnings.push(format!(
            "High line churn: {} lines changed (+{}/-{}, threshold: {})",
            total_lines, git.total_insertions, git.total_deletions, config.git.max_lines_warning
        ));
    }
    if !git.outside_boundary_files.is_empty() {
        large_change_warnings.push(format!(
            "{} file(s) modified outside configured allowed_paths",
            git.outside_boundary_files.len()
        ));
    }

    let risk_level = if !sensitive_files.is_empty() || !git.outside_boundary_files.is_empty() {
        RiskLevel::High
    } else if !dependency_files.is_empty() || !large_change_warnings.is_empty() {
        RiskLevel::Medium
    } else {
        RiskLevel::Low
    };

    ChangeAnalysis {
        files_changed: git.files.len(),
        dependency_files,
        config_files,
        sensitive_files,
        large_change_warnings,
        risk_level,
    }
}
