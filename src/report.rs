use colored::Colorize;
use comfy_table::{presets::UTF8_FULL, Cell, Color, ContentArrangement, Table};

use crate::change_analyzer::ChangeAnalysis;
use crate::evidence::{VerificationManifest, VerificationStatus};
use crate::git_inspector::GitInspection;
use crate::security::{SecurityReport, Severity};

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn print_inspect_terminal(
    project_name: &str,
    git: &GitInspection,
    analysis: &ChangeAnalysis,
    security: &SecurityReport,
) {
    println!(
        "\n{} v{}",
        "PATCHPROOF".cyan().bold(),
        env!("CARGO_PKG_VERSION")
    );
    println!("{}", "Code Change Inspection Summary".dimmed());
    println!(
        "\nPROJECT: {}  |  BRANCH: {}  |  HEAD: {}",
        project_name.bold(),
        git.branch.cyan(),
        git.head_commit.yellow()
    );

    let mut summary = Table::new();
    summary.load_preset(UTF8_FULL);
    summary.set_content_arrangement(ContentArrangement::Dynamic);
    summary.set_header(vec!["Metric", "Value"]);
    summary.add_row(vec![
        Cell::new("Files changed"),
        Cell::new(git.files.len()),
    ]);
    summary.add_row(vec![
        Cell::new("Line churn"),
        Cell::new(format!("+{} / -{}", git.total_insertions, git.total_deletions)),
    ]);
    summary.add_row(vec![
        Cell::new("Dependencies modified"),
        Cell::new(analysis.dependency_files.len()),
    ]);
    summary.add_row(vec![
        Cell::new("Sensitive files"),
        Cell::new(analysis.sensitive_files.len()),
    ]);
    summary.add_row(vec![
        Cell::new("Potential secret findings"),
        Cell::new(security.secret_findings_count).fg(if security.secret_findings_count > 0 {
            Color::Red
        } else {
            Color::Green
        }),
    ]);
    summary.add_row(vec![
        Cell::new("Change risk level"),
        Cell::new(format!("{:?}", analysis.risk_level)).fg(match analysis.risk_level {
            crate::change_analyzer::RiskLevel::High => Color::Red,
            crate::change_analyzer::RiskLevel::Medium => Color::Yellow,
            crate::change_analyzer::RiskLevel::Low => Color::Green,
        }),
    ]);

    println!("\n{summary}");

    if !git.files.is_empty() {
        let mut files_tbl = Table::new();
        files_tbl.load_preset(UTF8_FULL);
        files_tbl.set_content_arrangement(ContentArrangement::Dynamic);
        files_tbl.set_header(vec!["Kind", "Path", "Lines", "Boundary"]);
        for f in &git.files {
            files_tbl.add_row(vec![
                Cell::new(format!("{:?}", f.kind)),
                Cell::new(&f.path),
                Cell::new(format!("+{} / -{}", f.insertions, f.deletions)),
                if f.outside_boundary {
                    Cell::new("OUTSIDE").fg(Color::Red)
                } else {
                    Cell::new("OK").fg(Color::Green)
                },
            ]);
        }
        println!("\n{files_tbl}");
    }

    if !security.findings.is_empty() {
        println!("\n{}", "Security & Change Findings:".yellow().bold());
        for f in &security.findings {
            let loc = f
                .line
                .map(|l| format!("{}:{l}", f.file))
                .unwrap_or_else(|| f.file.clone());
            let preview = f
                .masked_preview
                .as_ref()
                .map(|p| format!(" [{p}]"))
                .unwrap_or_default();
            println!(
                "  [{:?}] {} ({}) — {}{}",
                f.severity, f.rule_id, loc, f.message, preview
            );
        }
    }
}

pub fn print_verify_summary(manifest: &VerificationManifest, report_path: &str) {
    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(vec!["Metric", "Value"]);

    let checks_passed = manifest.checks.iter().filter(|c| c.passed).count();
    let checks_failed = manifest.checks.len().saturating_sub(checks_passed);
    let parsed_passed: usize = manifest.checks.iter().filter_map(|c| c.tests_passed).sum();
    let parsed_failed: usize = manifest.checks.iter().filter_map(|c| c.tests_failed).sum();
    let has_test_counts = manifest.checks.iter().any(|c| c.tests_passed.is_some());

    table.add_row(vec![
        Cell::new("Files changed"),
        Cell::new(manifest.git.files.len()),
    ]);
    table.add_row(vec![
        Cell::new("Dependencies modified"),
        Cell::new(manifest.analysis.dependency_files.len()),
    ]);
    table.add_row(vec![
        Cell::new("Checks executed"),
        Cell::new(manifest.checks.len()),
    ]);
    table.add_row(vec![
        Cell::new("Checks passed / failed"),
        Cell::new(format!("{checks_passed} / {checks_failed}")).fg(if checks_failed == 0 {
            Color::Green
        } else {
            Color::Red
        }),
    ]);
    if has_test_counts {
        table.add_row(vec![
            Cell::new("Parsed unit tests (pass / fail)"),
            Cell::new(format!("{parsed_passed} / {parsed_failed}")),
        ]);
    }
    table.add_row(vec![
        Cell::new("Secret findings"),
        Cell::new(manifest.security.secret_findings_count).fg(
            if manifest.security.secret_findings_count == 0 {
                Color::Green
            } else {
                Color::Red
            },
        ),
    ]);
    table.add_row(vec![
        Cell::new("Evidence BLAKE3"),
        Cell::new(&manifest.manifest_blake3[..16.min(manifest.manifest_blake3.len())]),
    ]);

    println!("\n{table}\n");

    let status_badge = match manifest.status {
        VerificationStatus::Passed => "PASSED".green().bold(),
        VerificationStatus::Failed => "FAILED".red().bold(),
    };
    println!("VERIFICATION STATUS: {status_badge}");
    println!("Report: {report_path}");
}

pub fn render_markdown(manifest: &VerificationManifest) -> String {
    let status_str = match manifest.status {
        VerificationStatus::Passed => "PASSED",
        VerificationStatus::Failed => "FAILED",
    };

    let mut md = format!(
        "# PatchProof Verification Report\n\n\
         **Status:** `{status_str}`  \n\
         **Project:** `{}`  \n\
         **Profile:** `{}`  \n\
         **Branch / Commit:** `{}` (`{}`)  \n\
         **Timestamp (UTC):** `{}`  \n\
         **Manifest BLAKE3:** `{}`\n\n",
        manifest.project_name,
        manifest.profile,
        manifest.git.branch,
        manifest.git.head_commit,
        manifest.timestamp_utc,
        manifest.manifest_blake3
    );

    md.push_str("## Summary\n\n");
    md.push_str("| Metric | Value |\n|---|---|\n");
    md.push_str(&format!("| Files changed | {} |\n", manifest.git.files.len()));
    md.push_str(&format!(
        "| Line churn | +{} / -{} |\n",
        manifest.git.total_insertions, manifest.git.total_deletions
    ));
    md.push_str(&format!(
        "| Dependencies modified | {} |\n",
        manifest.analysis.dependency_files.len()
    ));
    md.push_str(&format!(
        "| Potential secret findings | {} |\n",
        manifest.security.secret_findings_count
    ));
    md.push_str(&format!(
        "| Change risk level | {:?} |\n\n",
        manifest.analysis.risk_level
    ));

    md.push_str("## Verification Checks\n\n");
    if manifest.checks.is_empty() {
        md.push_str("_No verification checks were executed._\n\n");
    } else {
        md.push_str("| Check | Command | Status | Exit | Duration |\n|---|---|---|---|---|\n");
        for c in &manifest.checks {
            let st = if c.timed_out {
                "TIMEOUT"
            } else if c.passed {
                "PASS"
            } else {
                "FAIL"
            };
            let exit = c
                .exit_code
                .map(|e| e.to_string())
                .unwrap_or_else(|| "-".into());
            md.push_str(&format!(
                "| `{}` | `{}` | **{}** | {} | {} ms |\n",
                c.name, c.command, st, exit, c.duration_ms
            ));
        }
        md.push('\n');
    }

    md.push_str("## Security & Change Findings\n\n");
    if manifest.security.findings.is_empty() {
        md.push_str("No security or dependency findings detected.\n\n");
    } else {
        md.push_str("| Severity | Rule | Location | Message |\n|---|---|---|---|\n");
        for f in &manifest.security.findings {
            let loc = f
                .line
                .map(|l| format!("{}:{l}", f.file))
                .unwrap_or_else(|| f.file.clone());
            let preview = f
                .masked_preview
                .as_ref()
                .map(|p| format!(" (`{p}`)"))
                .unwrap_or_default();
            md.push_str(&format!(
                "| {:?} | `{}` | `{}` | {}{} |\n",
                f.severity, f.rule_id, loc, f.message, preview
            ));
        }
        md.push('\n');
    }

    md.push_str("## Changed Files & BLAKE3 Evidence\n\n");
    if manifest.file_hashes.is_empty() {
        md.push_str("_No changed files detected._\n\n");
    } else {
        md.push_str("| Status | Path | BLAKE3 (first 16) |\n|---|---|---|\n");
        for fh in &manifest.file_hashes {
            let short = &fh.blake3[..16.min(fh.blake3.len())];
            md.push_str(&format!("| {} | `{}` | `{short}` |\n", fh.status, fh.path));
        }
        md.push('\n');
    }

    md.push_str(&format!("> **Trust Model Note:** {}\n", manifest.integrity_note));
    md
}

pub fn render_html(manifest: &VerificationManifest) -> String {
    let (status_label, status_class) = match manifest.status {
        VerificationStatus::Passed => ("PASSED", "badge-pass"),
        VerificationStatus::Failed => ("FAILED", "badge-fail"),
    };

    let checks_passed = manifest.checks.iter().filter(|c| c.passed).count();

    let mut check_rows = String::new();
    for c in &manifest.checks {
        let (st, cls) = if c.timed_out {
            ("TIMEOUT", "badge-fail")
        } else if c.passed {
            ("PASS", "badge-pass")
        } else {
            ("FAIL", "badge-fail")
        };
        let exit = c
            .exit_code
            .map(|e| e.to_string())
            .unwrap_or_else(|| "-".into());
        let log_block = if !c.stderr.is_empty() || !c.stdout.is_empty() {
            let combined_log = format!("{}\n{}", c.stdout.trim(), c.stderr.trim());
            format!(
                r##"<details><summary>View logs</summary><pre>{}</pre></details>"##,
                escape_html(combined_log.trim())
            )
        } else {
            "-".into()
        };

        check_rows.push_str(&format!(
            r##"<tr>
                <td><strong>{}</strong></td>
                <td><code>{}</code></td>
                <td><span class="{cls}">{st}</span></td>
                <td>{exit}</td>
                <td>{} ms</td>
                <td>{log_block}</td>
            </tr>"##,
            escape_html(&c.name),
            escape_html(&c.command),
            c.duration_ms
        ));
    }
    if check_rows.is_empty() {
        check_rows =
            r##"<tr><td colspan="6" class="muted">No verification checks executed.</td></tr>"##
                .into();
    }

    let mut finding_rows = String::new();
    for f in &manifest.security.findings {
        let sev_cls = match f.severity {
            Severity::High => "badge-fail",
            Severity::Medium => "badge-warn",
            Severity::Info => "badge-info",
        };
        let loc = f
            .line
            .map(|l| format!("{}:{l}", f.file))
            .unwrap_or_else(|| f.file.clone());
        let preview = f
            .masked_preview
            .as_ref()
            .map(|p| format!(" <code>{}</code>", escape_html(p)))
            .unwrap_or_default();
        finding_rows.push_str(&format!(
            r##"<tr>
                <td><span class="{sev_cls}">{:?}</span></td>
                <td><code>{}</code></td>
                <td><code>{}</code></td>
                <td>{}{}</td>
            </tr>"##,
            f.severity,
            escape_html(&f.rule_id),
            escape_html(&loc),
            escape_html(&f.message),
            preview
        ));
    }
    if finding_rows.is_empty() {
        finding_rows =
            r##"<tr><td colspan="4" class="muted">No security findings detected.</td></tr>"##.into();
    }

    let mut file_rows = String::new();
    for fh in &manifest.file_hashes {
        file_rows.push_str(&format!(
            r##"<tr>
                <td>{}</td>
                <td><code>{}</code></td>
                <td><code>{}</code></td>
            </tr>"##,
            escape_html(&fh.status),
            escape_html(&fh.path),
            escape_html(&fh.blake3)
        ));
    }
    if file_rows.is_empty() {
        file_rows =
            r##"<tr><td colspan="3" class="muted">No changed files detected.</td></tr>"##.into();
    }

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>PatchProof Report — {project}</title>
<style>
  :root {{
    --bg: #0a0f1d;
    --card: #111827;
    --border: #1f2937;
    --text: #e5e7eb;
    --muted: #9ca3af;
    --accent: #38bdf8;
    --green: #34d399;
    --red: #f87171;
    --yellow: #fbbf24;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 32px 20px 64px;
    background: radial-gradient(circle at top left, #172554 0%, var(--bg) 42%);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1100px; margin: 0 auto; }}
  .top {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    margin-bottom: 24px;
  }}
  h1 {{ margin: 0; font-size: 28px; }}
  .brand {{ color: var(--accent); }}
  .meta {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px; }}
  .chip {{
    background: #162033;
    border: 1px solid var(--border);
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 12px;
    color: var(--muted);
  }}
  .kpis {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 14px;
    margin-bottom: 22px;
  }}
  .kpi {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 18px;
  }}
  .kpi-label {{ font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
  .kpi-value {{ font-size: 28px; font-weight: 800; margin-top: 6px; }}
  .card {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 20px;
    margin-bottom: 20px;
  }}
  .card h2 {{ margin: 0 0 14px; font-size: 17px; }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-size: 12px; text-transform: uppercase; }}
  code {{ background: #1e293b; padding: 2px 6px; border-radius: 6px; font-size: 12px; }}
  pre {{
    background: #090d16;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px;
    max-height: 220px;
    overflow: auto;
    font-size: 12px;
    white-space: pre-wrap;
  }}
  .badge-pass {{
    background: rgba(52, 211, 153, 0.16);
    color: var(--green);
    border: 1px solid rgba(52, 211, 153, 0.45);
    padding: 4px 10px;
    border-radius: 999px;
    font-weight: 700;
    font-size: 12px;
  }}
  .badge-fail {{
    background: rgba(248, 113, 113, 0.16);
    color: var(--red);
    border: 1px solid rgba(248, 113, 113, 0.45);
    padding: 4px 10px;
    border-radius: 999px;
    font-weight: 700;
    font-size: 12px;
  }}
  .badge-warn {{
    background: rgba(251, 191, 36, 0.16);
    color: var(--yellow);
    border: 1px solid rgba(251, 191, 36, 0.45);
    padding: 4px 10px;
    border-radius: 999px;
    font-weight: 700;
    font-size: 12px;
  }}
  .badge-info {{
    background: rgba(56, 189, 248, 0.16);
    color: var(--accent);
    border: 1px solid rgba(56, 189, 248, 0.45);
    padding: 4px 10px;
    border-radius: 999px;
    font-weight: 700;
    font-size: 12px;
  }}
  .muted {{ color: var(--muted); }}
  .hash-box {{
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
    word-break: break-all;
    background: #0d1424;
    border: 1px solid var(--border);
    padding: 12px;
    border-radius: 10px;
    color: var(--accent);
  }}
  .footer {{ text-align: center; color: var(--muted); font-size: 12px; margin-top: 24px; }}
</style>
</head>
<body>
  <div class="wrap">
    <div class="top">
      <div>
        <h1><span class="brand">PATCHPROOF</span> Verification Evidence</h1>
        <div class="meta">
          <span class="chip">Project: {project}</span>
          <span class="chip">Branch: {branch}</span>
          <span class="chip">Commit: {commit}</span>
          <span class="chip">Profile: {profile}</span>
          <span class="chip">UTC: {timestamp}</span>
        </div>
      </div>
      <div><span class="{status_class}">VERIFICATION {status_label}</span></div>
    </div>

    <div class="kpis">
      <div class="kpi"><div class="kpi-label">Files Changed</div><div class="kpi-value">{files_changed}</div></div>
      <div class="kpi"><div class="kpi-label">Line Churn</div><div class="kpi-value">+{ins} / -{del}</div></div>
      <div class="kpi"><div class="kpi-label">Checks Passed</div><div class="kpi-value">{checks_passed} / {checks_total}</div></div>
      <div class="kpi"><div class="kpi-label">Secret Findings</div><div class="kpi-value">{secrets}</div></div>
    </div>

    <div class="card">
      <h2>Verification Checks</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Check</th><th>Command</th><th>Status</th><th>Exit</th><th>Duration</th><th>Output</th></tr>
          </thead>
          <tbody>{check_rows}</tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h2>Security &amp; Dependency Findings</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Severity</th><th>Rule</th><th>Location</th><th>Message</th></tr>
          </thead>
          <tbody>{finding_rows}</tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h2>Changed Files &amp; BLAKE3 Evidence Hashes</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Status</th><th>Path</th><th>BLAKE3 Hash</th></tr>
          </thead>
          <tbody>{file_rows}</tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h2>Evidence Integrity Manifest</h2>
      <div class="hash-box">BLAKE3: {manifest_hash}</div>
      <p class="muted" style="font-size: 13px; margin-top: 10px;">{integrity_note}</p>
    </div>

    <div class="footer">
      Generated locally by <strong>PatchProof v{version}</strong> — Don't trust the diff. Verify it.
    </div>
  </div>
</body>
</html>
"##,
        project = escape_html(&manifest.project_name),
        branch = escape_html(&manifest.git.branch),
        commit = escape_html(&manifest.git.head_commit),
        profile = escape_html(&manifest.profile),
        timestamp = escape_html(&manifest.timestamp_utc),
        status_class = status_class,
        status_label = status_label,
        files_changed = manifest.git.files.len(),
        ins = manifest.git.total_insertions,
        del = manifest.git.total_deletions,
        checks_passed = checks_passed,
        checks_total = manifest.checks.len(),
        secrets = manifest.security.secret_findings_count,
        check_rows = check_rows,
        finding_rows = finding_rows,
        file_rows = file_rows,
        manifest_hash = escape_html(&manifest.manifest_blake3),
        integrity_note = escape_html(&manifest.integrity_note),
        version = escape_html(&manifest.tool_version),
    )
}
