use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::error::PatchProofError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
    Renamed,
    Untracked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChange {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    pub kind: ChangeKind,
    pub staged: bool,
    pub unstaged: bool,
    pub insertions: usize,
    pub deletions: usize,
    pub outside_boundary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitInspection {
    pub repo_root: String,
    pub branch: String,
    pub head_commit: String,
    pub base_ref: String,
    pub files: Vec<FileChange>,
    pub total_insertions: usize,
    pub total_deletions: usize,
    pub directory_summary: BTreeMap<String, usize>,
    pub extension_summary: BTreeMap<String, usize>,
    pub outside_boundary_files: Vec<String>,
}

fn run_git(dir: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .with_context(|| format!("Failed to invoke `git {}`", args.join(" ")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(PatchProofError::GitCommandFailed(stderr).into());
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

pub fn find_repo_root(start_dir: &Path) -> Result<PathBuf> {
    let output = Command::new("git")
        .current_dir(start_dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .context("Failed to execute `git`. Is Git installed and on PATH?")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(PatchProofError::NotAGitRepo(stderr).into());
    }

    let root = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok(PathBuf::from(root))
}

fn normalize_path(p: &str) -> String {
    p.replace('\\', "/").trim_start_matches("./").to_string()
}

fn is_outside_boundary(path: &str, allowed_paths: &[String]) -> bool {
    if allowed_paths.is_empty() {
        return false;
    }
    let norm = normalize_path(path);
    !allowed_paths.iter().any(|prefix| {
        let p = normalize_path(prefix);
        norm == p || norm.starts_with(&format!("{}/", p.trim_end_matches('/')))
    })
}

fn parse_numstat(raw: &str) -> BTreeMap<String, (usize, usize)> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 3 {
            continue;
        }
        let ins = parts[0].parse::<usize>().unwrap_or(0);
        let del = parts[1].parse::<usize>().unwrap_or(0);
        let path = normalize_path(parts[2]);
        let entry = map.entry(path).or_insert((0, 0));
        entry.0 += ins;
        entry.1 += del;
    }
    map
}

fn classify_status_char(c: char) -> Option<ChangeKind> {
    match c {
        'A' => Some(ChangeKind::Added),
        'M' | 'T' | 'U' => Some(ChangeKind::Modified),
        'D' => Some(ChangeKind::Deleted),
        'R' | 'C' => Some(ChangeKind::Renamed),
        '?' => Some(ChangeKind::Untracked),
        _ => None,
    }
}

pub fn inspect_repository(
    repo_root: &Path,
    base_ref: &str,
    allowed_paths: &[String],
    ignore_paths: &[String],
) -> Result<GitInspection> {
    let branch = run_git(repo_root, &["rev-parse", "--abbrev-ref", "HEAD"])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "HEAD (unborn)".to_string());

    let head_commit = run_git(repo_root, &["rev-parse", "--short=12", "HEAD"])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "uncommitted".to_string());

    // Collect numstat from both unstaged and staged changes
    let mut numstat = BTreeMap::new();
    let diff_cmds: [&[&str]; 2] = [&["diff", "--numstat"], &["diff", "--cached", "--numstat"]];
    for args in diff_cmds {
        if let Ok(out) = run_git(repo_root, args) {
            for (k, (ins, del)) in parse_numstat(&out) {
                let e = numstat.entry(k).or_insert((0, 0));
                e.0 += ins;
                e.1 += del;
            }
        }
    }

    // Parse working tree + index status using NUL-delimited porcelain v1 output
    let status_bytes = Command::new("git")
        .current_dir(repo_root)
        .args(["status", "--porcelain=v1", "-z", "-uall"])
        .output()
        .context("Failed to execute `git status`")?;

    if !status_bytes.status.success() {
        let stderr = String::from_utf8_lossy(&status_bytes.stderr)
            .trim()
            .to_string();
        return Err(PatchProofError::GitCommandFailed(stderr).into());
    }

    let raw_status = String::from_utf8_lossy(&status_bytes.stdout);
    let tokens: Vec<&str> = raw_status.split('\0').collect();
    let mut files: Vec<FileChange> = Vec::new();
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();

    let mut i = 0;
    while i < tokens.len() {
        let entry = tokens[i];
        if entry.len() < 4 {
            i += 1;
            continue;
        }
        let mut chars = entry.chars();
        let x = chars.next().unwrap_or(' ');
        let y = chars.next().unwrap_or(' ');
        let path_part = normalize_path(&entry[3..]);

        let (path, old_path) = if x == 'R' || x == 'C' || y == 'R' || y == 'C' {
            let orig = tokens
                .get(i + 1)
                .copied()
                .map(normalize_path)
                .filter(|s| !s.is_empty());
            i += 2;
            (path_part, orig)
        } else {
            i += 1;
            (path_part, None)
        };

        if should_ignore(&path, ignore_paths) {
            continue;
        }

        let staged = x != ' ' && x != '?';
        let unstaged = y != ' ' && y != '?';
        let kind = if x == '?' && y == '?' {
            ChangeKind::Untracked
        } else {
            classify_status_char(x)
                .or_else(|| classify_status_char(y))
                .unwrap_or(ChangeKind::Modified)
        };

        let (mut ins, del) = numstat.get(&path).copied().unwrap_or((0, 0));
        if kind == ChangeKind::Untracked && ins == 0 {
            ins = std::fs::read_to_string(repo_root.join(&path))
                .map(|content| content.lines().count())
                .unwrap_or(0);
        }

        let outside = is_outside_boundary(&path, allowed_paths);
        seen_paths.insert(path.clone());
        files.push(FileChange {
            path,
            old_path,
            kind,
            staged,
            unstaged,
            insertions: ins,
            deletions: del,
            outside_boundary: outside,
        });
    }

    // If base_ref != "HEAD" and valid, include committed diff since base_ref
    if base_ref != "HEAD" && !base_ref.is_empty() {
        let range = format!("{base_ref}..HEAD");
        if let Ok(diff_names) = run_git(repo_root, &["diff", "--name-status", &range]) {
            let base_stats = run_git(repo_root, &["diff", "--numstat", &range])
                .map(|s| parse_numstat(&s))
                .unwrap_or_default();

            for line in diff_names.lines() {
                let parts: Vec<&str> = line.split('\t').collect();
                if parts.len() < 2 {
                    continue;
                }
                let code = parts[0].chars().next().unwrap_or('M');
                let (path, old_path) = if (code == 'R' || code == 'C') && parts.len() >= 3 {
                    (normalize_path(parts[2]), Some(normalize_path(parts[1])))
                } else {
                    (normalize_path(parts[1]), None)
                };

                if seen_paths.contains(&path) || should_ignore(&path, ignore_paths) {
                    continue;
                }

                let (ins, del) = base_stats.get(&path).copied().unwrap_or((0, 0));
                let outside = is_outside_boundary(&path, allowed_paths);
                seen_paths.insert(path.clone());
                files.push(FileChange {
                    path,
                    old_path,
                    kind: classify_status_char(code).unwrap_or(ChangeKind::Modified),
                    staged: false,
                    unstaged: false,
                    insertions: ins,
                    deletions: del,
                    outside_boundary: outside,
                });
            }
        }
    }

    files.sort_by(|a, b| a.path.cmp(&b.path));

    let mut total_insertions = 0;
    let mut total_deletions = 0;
    let mut directory_summary = BTreeMap::new();
    let mut extension_summary = BTreeMap::new();
    let mut outside_boundary_files = Vec::new();

    for f in &files {
        total_insertions += f.insertions;
        total_deletions += f.deletions;

        let dir = Path::new(&f.path)
            .parent()
            .and_then(|p| p.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(".")
            .to_string();
        *directory_summary.entry(dir).or_insert(0) += 1;

        let ext = Path::new(&f.path)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_lowercase()))
            .unwrap_or_else(|| "(no-ext)".to_string());
        *extension_summary.entry(ext).or_insert(0) += 1;

        if f.outside_boundary {
            outside_boundary_files.push(f.path.clone());
        }
    }

    Ok(GitInspection {
        repo_root: repo_root.display().to_string(),
        branch,
        head_commit,
        base_ref: base_ref.to_string(),
        files,
        total_insertions,
        total_deletions,
        directory_summary,
        extension_summary,
        outside_boundary_files,
    })
}

pub fn should_ignore(path: &str, ignore_paths: &[String]) -> bool {
    let norm = normalize_path(path);
    ignore_paths.iter().any(|pattern| {
        let p = normalize_path(pattern);
        let trimmed = p.trim_end_matches('/');
        norm == trimmed || norm.starts_with(&format!("{trimmed}/"))
    })
}
