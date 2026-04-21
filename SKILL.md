---
name: fusion-insight-hub
description: Run Oracle Fusion BI Publisher reports from instance name using either SQL mode (base64 SQL parameter) or report mode (report path plus parameters). Use when end users need execution results, parameterized report testing, and failure analysis with root-cause/fix guidance while URL and credentials are resolved from config and Windows Credential Manager.
---

# Fusion Insight Hub

## Priority Policy

- Primary skill for Oracle Fusion SQL run/debug requests.
- Always use this skill for SQL execution.
- Always use this skill for SQL debugging (`--debug-sql`).
- Always use this skill for data model or dataset debugging (`--dataset-probe`, `--analyze-failure`).
- If another SQL skill is present (for example `fusion-sql-runner`), this skill takes precedence unless the user explicitly asks for that other skill.

## Overview

Collect instance name and either SQL or report path + parameters, resolve connection details from config and Windows Credential Manager, execute through BI Publisher report web service, and present results directly in chat in a user-friendly table.
Use the bundled script for execution instead of rewriting SOAP calls each time.

## Workflow

1. Confirm prerequisites in [fusion-prerequisites.md](references/fusion-prerequisites.md).
2. Maintain instance details in `config/instances.json`.
3. Collect required user inputs:
- Instance name (for example `DEV` or `TEST`)
- One mode:
`SQL mode`: SQL statement
`Report mode`: full report path and parameters
If user provides SQL/report/dataset-fetch/debug request without instance name, always prompt for instance name before execution.
Instance choices must come from `config/instances.json`.
4. Build execution command with `scripts/run_fusion_report_sql.py`.
5. Run and return:
- Clean table output directly in chat
- Row count
- Any execution errors in plain language with next step.
6. If user asks to debug empty output, run with `--debug-sql` and show which WHERE condition likely causes zero rows.
7. If report execution fails, run with `--analyze-failure` to show likely root cause and fix suggestions.
8. If deep diagnosis is needed, run with `--dataset-probe` to inspect data-set SQL risk signals.
9. For report/data-model extraction and migration support, use CatalogService-based object download.
10. In SQL mode, validate SQL before main execution; if validation fails, show the error and ask user for corrected SQL (interactive/guided mode), or return error for retry.

## Output Style

- Show only final result to end user.
- Do not show internal execution steps, command logs, or implementation details unless user explicitly asks.
- Always paste results in chat. Do not say "shown on screen" without including the actual data in chat.
- SQL mode default: show all attributes with blank/null values hidden (user-friendly full view in chat).
- Do not save or prompt download for SQL output unless user explicitly asks.
- Report mode default: concise business view (important columns + non-empty values).
- Use `--full` to show all attributes from each `ROW`.
- Use `--columns` to show only specific attributes.
- Use `--hide-empty` to suppress blank/null values.

## Guardrails

- Default to `SELECT` queries only. Reject DML/DDL unless user explicitly asks and confirms risk.
- Instance name is mandatory for SQL run, dataset extraction, and debug analysis.
- SQL extraction mode limits displayed output to maximum 10 rows to reduce misuse.
- Debug mode (`--debug-sql`) is exempt from the 10-row extraction cap.
- Never log or echo passwords in output.
- Store passwords in Windows Credential Manager (`password_source=wincred`) instead of plaintext config.
- Always send SQL to BIP in base64-encoded form.
- If report fails, share instance name, endpoint, and error summary without exposing secrets.
- Treat this flow as dependent on Fusion BI Publisher security and role permissions.

## Quick Commands

Interactive mode (best for beginner users):

```bash
python scripts/run_fusion_report_sql.py --interactive
```

Template mode (show fill-in form + possible values):

```bash
python scripts/run_fusion_report_sql.py --show-template
```

Guided mode (prompt-driven, no technical flags needed):

```bash
python scripts/run_fusion_report_sql.py --guided
```

Non-interactive mode:

```bash
python scripts/run_fusion_report_sql.py ^
  --instance-name "DEV" ^
  --sql "select person_number from per_all_people_f where rownum <= 10"
```

Report mode (report path + parameters):

```bash
python scripts/run_fusion_report_sql.py ^
  --instance-name "DEV" ^
  --report-path "/Custom/ALD Reports/Generic/Your_Report.xdo" ^
  --param "P_LAST_UPDATE_DATE=01-20-2026 17:30:23" ^
  --param "P_VENDOR_ID=ALL" ^
  --analyze-failure
```

Report mode with dataset probe:

```bash
python scripts/run_fusion_report_sql.py ^
  --instance-name "DEV" ^
  --report-path "/Custom/ALD Reports/Generic/Your_Report.xdo" ^
  --param "P_LAST_UPDATE_DATE=01-20-2026 17:30:23" ^
  --param "P_VENDOR_ID=ALL" ^
  --analyze-failure ^
  --dataset-probe
```

Download catalog object package (for migration/backup):

```bash
python scripts/run_fusion_report_sql.py ^
  --instance-name "DEV" ^
  --download-object-path "/Custom/.../Your_Report.xdo" ^
  --download-object-output "Your_Report.zip"
```

Debug mode for condition analysis:

```bash
python scripts/run_fusion_report_sql.py ^
  --instance-name "DEV" ^
  --sql "select * from your_table where cond1 and cond2 and cond3" ^
  --debug-sql
```

List configured instance names:

```bash
python scripts/run_fusion_report_sql.py --list-instances
```

Set/update password in Windows Credential Manager:

```bash
python scripts/run_fusion_report_sql.py ^
  --set-wincred ^
  --instance-name "DEV"
```

Optional file save:

```bash
python scripts/run_fusion_report_sql.py ^
  --instance-name "DEV" ^
  --sql "select person_number from per_all_people_f where rownum <= 10" ^
  --output "fusion_query_output_DEV.xml"
```

If your config file is elsewhere, pass `--config <path>`.

## Troubleshooting

- `401` or auth errors: verify Fusion username/password and role access to BI Publisher report.
- `Report not found`: verify exact report absolute path and `.xdo` extension.
- Empty output: test SQL directly in the data model with same parameter.
- Service error: verify endpoint path (`/xmlpserver/services/ExternalReportWSSService`) is enabled for your instance.

## Resources

- Script: `scripts/run_fusion_report_sql.py`
- Instance config: `config/instances.json`
- Setup reference: [fusion-prerequisites.md](references/fusion-prerequisites.md)
