use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PatchProofError {
    #[error("configuration file not found at `{0}`. Run `patchproof init` to create one.")]
    ConfigNotFound(PathBuf),

    #[error("failed to parse configuration `{path}`: {message}")]
    InvalidConfig { path: PathBuf, message: String },

    #[error("current directory is not inside a Git repository: {0}")]
    NotAGitRepo(String),

    #[error("git command failed: {0}")]
    GitCommandFailed(String),

    #[error("profile `{0}` not found in patchproof.toml")]
    ProfileNotFound(String),

    #[error("command execution was not approved. Inspect patchproof.toml and re-run with `--yes` (or run interactively).")]
    ExecutionNotApproved,

    #[error("no verification evidence found at `{0}`. Run `patchproof verify` first.")]
    EvidenceNotFound(PathBuf),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
