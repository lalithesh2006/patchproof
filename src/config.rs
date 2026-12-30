use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::error::PatchProofError;

pub const DEFAULT_CONFIG_FILE: &str = "patchproof.toml";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchProofConfig {
    pub project: ProjectConfig,
    #[serde(default)]
    pub git: GitConfig,
    #[serde(default)]
    pub checks: ChecksConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub execution: ExecutionConfig,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectConfig {
    pub name: String,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    #[serde(default = "default_output_dir")]
    pub output_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitConfig {
    #[serde(default = "default_git_base")]
    pub base: String,
    #[serde(default = "default_max_files_warning")]
    pub max_files_warning: usize,
    #[serde(default = "default_max_lines_warning")]
    pub max_lines_warning: usize,
}

impl Default for GitConfig {
    fn default() -> Self {
        Self {
            base: default_git_base(),
            max_files_warning: default_max_files_warning(),
            max_lines_warning: default_max_lines_warning(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ChecksConfig {
    #[serde(default)]
    pub build: Option<CheckSpec>,
    #[serde(default)]
    pub tests: Option<CheckSpec>,
    #[serde(default)]
    pub lint: Option<CheckSpec>,
    #[serde(default)]
    pub format: Option<CheckSpec>,
    #[serde(default)]
    pub custom: BTreeMap<String, CheckSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub command: String,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    #[serde(default = "default_true")]
    pub required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    #[serde(default = "default_true")]
    pub secret_detection: bool,
    #[serde(default = "default_true")]
    pub dependency_inspection: bool,
    #[serde(default = "default_true")]
    pub fail_on_secrets: bool,
    #[serde(default)]
    pub ignore_paths: Vec<String>,
    #[serde(default)]
    pub sensitive_paths: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            secret_detection: true,
            dependency_inspection: true,
            fail_on_secrets: true,
            ignore_paths: vec![
                "patchproof/".into(),
                "target/".into(),
                "node_modules/".into(),
                ".git/".into(),
            ],
            sensitive_paths: vec![
                ".github/workflows/".into(),
                "auth".into(),
                "security".into(),
                "migrations".into(),
                "infra".into(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionConfig {
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u64,
    #[serde(default)]
    pub parallel: bool,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            timeout_seconds: default_timeout_seconds(),
            parallel: false,
            max_output_bytes: default_max_output_bytes(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileConfig {
    pub checks: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct NamedCheck {
    pub name: String,
    pub spec: CheckSpec,
}

fn default_true() -> bool {
    true
}

fn default_output_dir() -> String {
    "patchproof".to_string()
}

fn default_git_base() -> String {
    "HEAD".to_string()
}

fn default_max_files_warning() -> usize {
    25
}

fn default_max_lines_warning() -> usize {
    1000
}

fn default_timeout_seconds() -> u64 {
    120
}

fn default_max_output_bytes() -> usize {
    65_536
}

impl PatchProofConfig {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Err(PatchProofError::ConfigNotFound(path.to_path_buf()).into());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("Failed to read {}", path.display()))?;
        let parsed: Self = toml::from_str(&raw).map_err(|e| PatchProofError::InvalidConfig {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        Ok(parsed)
    }

    pub fn load_or_default_for_inspect(path: &Path, repo_root: &Path) -> Result<Self> {
        if path.exists() {
            Self::load(path)
        } else {
            Ok(Self::detect_for_dir(repo_root))
        }
    }

    /// Collect enabled checks, optionally filtered by a named profile.
    pub fn resolve_checks(&self, profile: Option<&str>) -> Result<Vec<NamedCheck>> {
        let mut all: Vec<NamedCheck> = Vec::new();
        for (name, spec_opt) in [
            ("build", &self.checks.build),
            ("tests", &self.checks.tests),
            ("lint", &self.checks.lint),
            ("format", &self.checks.format),
        ] {
            if let Some(spec) = spec_opt.as_ref().filter(|s| s.enabled) {
                all.push(NamedCheck {
                    name: name.into(),
                    spec: spec.clone(),
                });
            }
        }
        for (name, spec) in &self.checks.custom {
            if spec.enabled {
                all.push(NamedCheck {
                    name: name.clone(),
                    spec: spec.clone(),
                });
            }
        }

        match profile {
            None | Some("default") => Ok(all),
            Some(prof_name) => {
                let prof = self
                    .profiles
                    .get(prof_name)
                    .ok_or_else(|| PatchProofError::ProfileNotFound(prof_name.to_string()))?;
                let filtered = all
                    .into_iter()
                    .filter(|c| prof.checks.iter().any(|p| p == &c.name))
                    .collect();
                Ok(filtered)
            }
        }
    }

    /// Auto-detect sensible starter configuration for Rust, Node, Python, or generic repos.
    pub fn detect_for_dir(dir: &Path) -> Self {
        let project_name = dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("my-project")
            .to_string();

        let checks = if dir.join("Cargo.toml").exists() {
            ChecksConfig {
                build: Some(CheckSpec {
                    enabled: true,
                    command: "cargo check".into(),
                    timeout_seconds: None,
                    required: true,
                }),
                tests: Some(CheckSpec {
                    enabled: true,
                    command: "cargo test".into(),
                    timeout_seconds: None,
                    required: true,
                }),
                lint: Some(CheckSpec {
                    enabled: false,
                    command: "cargo clippy -- -D warnings".into(),
                    timeout_seconds: None,
                    required: true,
                }),
                format: Some(CheckSpec {
                    enabled: false,
                    command: "cargo fmt -- --check".into(),
                    timeout_seconds: None,
                    required: false,
                }),
                custom: BTreeMap::new(),
            }
        } else if dir.join("package.json").exists() {
            ChecksConfig {
                build: Some(CheckSpec {
                    enabled: true,
                    command: "npm run build --if-present".into(),
                    timeout_seconds: None,
                    required: true,
                }),
                tests: Some(CheckSpec {
                    enabled: true,
                    command: "npm test".into(),
                    timeout_seconds: None,
                    required: true,
                }),
                lint: Some(CheckSpec {
                    enabled: false,
                    command: "npm run lint --if-present".into(),
                    timeout_seconds: None,
                    required: false,
                }),
                format: None,
                custom: BTreeMap::new(),
            }
        } else if dir.join("pyproject.toml").exists() || dir.join("requirements.txt").exists() {
            ChecksConfig {
                build: None,
                tests: Some(CheckSpec {
                    enabled: true,
                    command: "pytest".into(),
                    timeout_seconds: None,
                    required: true,
                }),
                lint: Some(CheckSpec {
                    enabled: false,
                    command: "ruff check .".into(),
                    timeout_seconds: None,
                    required: false,
                }),
                format: None,
                custom: BTreeMap::new(),
            }
        } else {
            ChecksConfig {
                build: Some(CheckSpec {
                    enabled: true,
                    command: "echo \"Configure your build command in patchproof.toml\"".into(),
                    timeout_seconds: None,
                    required: true,
                }),
                tests: None,
                lint: None,
                format: None,
                custom: BTreeMap::new(),
            }
        };

        let mut profiles = BTreeMap::new();
        profiles.insert(
            "quick".into(),
            ProfileConfig {
                checks: vec!["build".into()],
            },
        );
        profiles.insert(
            "strict".into(),
            ProfileConfig {
                checks: vec![
                    "build".into(),
                    "tests".into(),
                    "lint".into(),
                    "format".into(),
                ],
            },
        );

        Self {
            project: ProjectConfig {
                name: project_name,
                allowed_paths: Vec::new(),
                output_dir: default_output_dir(),
            },
            git: GitConfig::default(),
            checks,
            security: SecurityConfig::default(),
            execution: ExecutionConfig::default(),
            profiles,
        }
    }

    pub fn write_starter(path: &Path, dir: &Path, force: bool) -> Result<PathBuf> {
        if path.exists() && !force {
            anyhow::bail!(
                "`{}` already exists. Pass `--force` to overwrite.",
                path.display()
            );
        }
        let cfg = Self::detect_for_dir(dir);
        let serialized = toml::to_string_pretty(&cfg)?;
        let header = "# PatchProof Configuration\n# Commands listed here are explicitly displayed before execution.\n\n";
        fs::write(path, format!("{header}{serialized}"))
            .with_context(|| format!("Failed to write {}", path.display()))?;
        Ok(path.to_path_buf())
    }
}
