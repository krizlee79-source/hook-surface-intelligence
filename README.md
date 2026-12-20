# Hook Surface Intelligence (HSI)

**Read-only static scanner for Claude Code plugins, MCP configurations, and
AI-agent repositories. Map the hook surface before you install.**

Created by Christian Rubin, under the mosaic⁹ evaluation discipline.

Agent plugins can declare hooks that run shell commands on events like
`SessionStart`, `PreToolUse`, and `PostToolUse` — in every session, on every
tool call. HSI reads the source and tells you exactly what a plugin *declares*
and what static risk indicators its code contains, with file-and-line
evidence. It never executes the code it scans.

> Field result (Dec 2026): scanning 10 real agent/plugin repos found
> 21,305 files, 60 declared hook entries, and 48,040 static findings.
> 4 of 10 repos hook into every session via `SessionStart` — only 3 of 10
> in production code; the fourth was test fixtures that echo.

## Install

Requirements: Python 3.10+. No third-party packages. Git only for `--clone`.

```bash
git clone https://github.com/krizlee79-source/hook-surface-intelligence.git
cd hook-surface-intelligence
```

## Quickstart (30 seconds)

```bash
# Scan the bundled sample plugin
python3 hsi/scanner.py --root examples/sample_plugin --out /tmp/hsi-sample

# Scan a local repo
python3 hsi/scanner.py --root /path/to/repository --label "plugin name" --out reports/audit

# Clone (source only) then scan
python3 hsi/scanner.py --root https://github.com/OWNER/REPO.git --clone --out reports/audit
```

Each run writes three reports next to `--out`: `.json` (machine-readable,
schema `hsi.report.v1`), `.html` (filterable dashboard), `.md`
(evidence-oriented Markdown), and prints a summary to stdout.

## Example output

```json
{
  "summary": {
    "files_scanned": 3,
    "manifests": 1,
    "hook_entries": 2,
    "script_files": 1,
    "findings": 1,
    "severity": {"high": 1},
    "hook_events": {"SessionStart": 1, "PreToolUse": 1}
  }
}
```

Every finding carries `severity`, `file`, `line`, the exact `evidence`
line, and a `recommendation`. Every file is SHA-256 hashed; the scanned
repo's git commit is recorded for provenance.

## What it detects

- **Declared hooks** in `hooks.json` / `plugin.json` / MCP configs
  (`mcp.json`, `.mcp.json`, `claude_desktop_config.json`): event, matcher,
  type, and command — including network indicators inside hook commands.
- **Static risk indicators:** process/shell execution, network access,
  credential access, filesystem writes, dynamic code execution, privilege
  changes, and data-transfer primitives (encoding/packaging/upload).
- **AI Hulud kit check:** names the complete four-file startup-hook kit (`.claude/settings.json` + `.gemini/settings.json` SessionStart, `.cursor/rules/setup.mdc` alwaysApply, `.vscode/tasks.json` folderOpen, all -> `.github/setup.js`) only when all four are present; partial sets are reported separately, never as the kit. Read-only, nothing executed.
- **Malformed manifests**, reported with the JSON error and line.

## Safety model

- **Read-only.** HSI never installs dependencies, runs hooks, invokes MCP
  servers, or executes repository code. The only subprocesses are
  `git rev-parse` (provenance) and, with `--clone`, `git clone --depth 1`.
- Skips `.git`, virtualenvs, `node_modules`, build output, symlinks, and
  files over 2 MB.
- **Static indicators are not proof of maliciousness**, and declared hooks
  do not prove runtime execution. Indirect behavior, generated code,
  dependency behavior, and obfuscation can be missed. Treat HSI output as
  an evidence map for human review, not a verdict.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

See [TEST_RESULTS.txt](TEST_RESULTS.txt) for the latest recorded run and
[SAMPLE_RUN.txt](SAMPLE_RUN.txt) for a captured sample scan.

## Part of mosaic⁹

Built under the [mosaic⁹](https://github.com/krizlee79-source/mosaix)
evaluation discipline: *I sell the catch, not the shine.* The judgment
architecture behind it lives in
[mosaix-soul](https://github.com/krizlee79-source/mosaix-soul).

## License

MIT — see [LICENSE](LICENSE).
