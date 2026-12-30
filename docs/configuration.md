# Configuration Guide (`patchproof.toml`)

Run `patchproof init` to generate a starter `patchproof.toml` tailored to your project.

## Sections

- **`[project]`**: Project `name`, `output_dir` (default `"patchproof"`), and optional `allowed_paths` boundary prefixes.
- **`[git]`**: `base` ref (default `"HEAD"`, or `"HEAD~1"` / `"origin/main"`), `max_files_warning`, and `max_lines_warning`.
- **`[checks.<name>]`**: Built-in slots (`build`, `tests`, `lint`, `format`) plus `[checks.custom.<name>]`. Each check accepts `enabled`, `command`, `required`, and optional `timeout_seconds`.
- **`[security]`**: Toggle `secret_detection`, `dependency_inspection`, `fail_on_secrets`, `ignore_paths`, and `sensitive_paths`.
- **`[execution]`**: Global `timeout_seconds`, `parallel` (`true`/`false`), and `max_output_bytes`.
- **`[profiles.<name>]`**: Named subsets of checks selectable via `patchproof verify --profile quick --yes`.
