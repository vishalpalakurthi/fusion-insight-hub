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
- Always use this skill for BI Publisher catalog data model/report creation (`--create-catalog-report`).
- If another SQL skill is present (for example `fusion-sql-runner`), this skill takes precedence unless the user explicitly asks for that other skill.

## Overview

Collect instance name and either SQL or report path + parameters, resolve connection details from config and Windows Credential Manager, execute through BI Publisher report web service, and present results directly in chat in a user-friendly table.
Use the bundled script for execution instead of rewriting SOAP calls each time.
Also use this skill for BI Publisher dataset SQL code review/static analysis, including direct SQL, report path, or data model path review.

## Workflow

1. Confirm prerequisites in [fusion-prerequisites.md](references/fusion-prerequisites.md).
2. Maintain instance details in `config/instances.json`.
3. Collect required user inputs:
- Instance name (for example `DEV` or `TEST`)
- One mode:
`SQL mode`: SQL statement
`Report mode`: full report path and parameters
`Create mode`: SQL statement plus target report folder, data model name, report name, and optional template file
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
11. In create mode, validate SQL with the same zero-row probe before creating/updating catalog objects; for SQL bind parameters, require sample `--param` / `--params-json` values so validation can resolve binds safely.
12. For SQL code review/static analysis requests, use `--static-sql-review` / `--sql-review`. Accept direct `--sql`, `--report-path`, or `--data-model-path`; for report paths, resolve the attached data model and review all SQL datasets.
13. For "create a data model/report" requests, use `--create-catalog-report`; do not manually copy an existing report unless the user specifically asks for a clone.

## Output Style

- Show only final result to end user.
- Do not show internal execution steps, command logs, or implementation details unless user explicitly asks.
- Always paste results in chat. Do not say "shown on screen" without including the actual data in chat.
- SQL mode default: show all attributes with blank/null values hidden (user-friendly full view in chat).
- SQL mode must always state which BI Publisher report path and data model path were used to run the SQL. If the data model cannot be resolved through CatalogService, say that plainly and still provide the report path.
- SQL mode default rendering rule:
- If more than one row is returned, present results as a markdown table in chat.
- If exactly one row is returned, present results as `Field | Value` pairs in chat.
- Do not paste raw per-row attribute dumps when a markdown table can represent multi-row output.
- Do not save or prompt download for SQL output unless user explicitly asks.
- Report mode default: concise business view (important columns + non-empty values).
- For RTF/XLSX report verification, use `--output-format xlsx`; do not force XML output when the report template only supports XLSX/PDF-style rendering.
- For user-facing XLSX deliverables, always produce a usable spreadsheet, not a raw/plain BIP export. Run report output with `--output-format xlsx --output <file>.xlsx --style-xlsx-output` so the saved workbook has bold/shaded headers, borders, wrapped cells, practical column widths, freeze panes, filters, and numeric formatting for amount/balance/bucket/day/installment columns.
- The XLSX post-processor should also unmerge BIP-generated spacer ranges and remove fully blank columns before applying styling, because RTF-to-XLSX rendering can otherwise leave empty spacer columns in wide tables.
- When creating XLSX-oriented reports, verify the actual generated workbook with a spreadsheet reader (for example openpyxl), checking header bold/fill/borders, column widths, wrap text, and numeric cell types/number formats. Do not rely on a screenshot alone.
- Prefer RTF-backed report templates for this Fusion tenant when the required catalog output format is `xlsx`; native Publisher Excel templates may fail at runtime in DEV with server-side Excel-template parser faults. If a native Excel template is attempted, validate it by executing the uploaded report before considering it done; if it fails, restore the RTF-backed report package and use the XLSX post-processor for styling.
- Create mode default: return the final report path, data model path, created/updated status, and verification row count.
- Static review mode default: return a summary-first output with metadata/validation coverage, an executive summary, top observations, and then a detailed severity-sorted markdown table.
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
- For catalog creation, build package uploads and use CatalogService `uploadObject`; do not create raw `xdm` / `xdo` XML objects directly.
- When package structure is uncertain, download a comparable working `.xdm` / `.xdo` with CatalogService `downloadObject`, unzip locally, and mirror the package file names and metadata pattern.
- Data model package creation must produce `.xdmz` zip content with `_datamodel.xdm`, `sample.xml`, `~metadata.meta`, and `~security.sec`, then upload using `objectType=xdmz` and an object path without `.xdm`.
- In create mode, run a small `ROWNUM <= 5` SQL sample probe after parse validation and use that result to populate `sample.xml` so BI Publisher can show dataset columns.
- Pass parameter value `ALL` as the literal string `ALL`; do not normalize it to null because many Fusion BIP SQL datasets explicitly test `:P_PARAM = 'ALL'`.
- Report package creation must produce `.xdoz` zip content with `_report.xdo`, `xdo.cfg`, `~metadata.meta`, `~security.sec`, and the report template files when supplied, then upload using `objectType=xdoz` and an object path without `.xdo`.
- `uploadObject` does not overwrite existing catalog artifacts in this tenant; for package replacement, call `deleteObject` for the `.xdm` / `.xdo` path first, ignore not-found faults, then call `uploadObject`. Do not send `.xdmz` / `.xdoz` package bytes through `updateObject`; that can corrupt the artifact by nesting the zip.
- Default data model location for generated reports is `<catalog-folder>/Data Model`; override with `--data-model-folder` only when the user explicitly wants a different location.
- For catalog creation, use a Standard SQL data set (`<dataSet type="complex"><sql dataSourceRef="ApplicationDB_FSCM"><![CDATA[...]]></sql></dataSet>`) for SELECT SQL. Do not use `type="simple"` because Fusion BI Publisher shows that as Non-standard SQL.
- For generated Oracle Fusion report SQL, prefer Oracle database non-ANSI join syntax (`table1 a, table2 b WHERE a.id = b.id`) and Oracle outer join syntax `(+)` where an outer join is required. Do not generate ANSI `JOIN ... ON ...` SQL for catalog data models unless the user explicitly asks for ANSI SQL.
- For generated RTF-backed reports, align the template loop with the dataset XML tag (`G_1` by default), and include the template inside the `.xdoz` package instead of relying on a second template upload step.
- For generated data models, use the exported BIP structure pattern: `<dataSet name="1" type="complex">` and `<output><nodeList name="data-structure"><dataStructure tagName="DATA_DS"><group name="G_1" source="1">...<element .../></group></dataStructure></nodeList></output>`. Do not use only `<nodeList name="G_1"/>`; BIP may not show dataset columns.
- For generated reports, disable report/document cache (`cachePerUser=false`, `cacheDocument=false`, `cacheDuration=0`) and verify execution after create/update unless explicitly skipped.
- If report fails, share instance name, endpoint, and error summary without exposing secrets.
- Treat this flow as dependent on Fusion BI Publisher security and role permissions.
- Static SQL review should check zero-row parse validation, table/column metadata where available, functions on indexed columns using `ALL_IND_COLUMNS`, scalar subquery row-risk patterns, redundant `ROWNUM = 1` inside `EXISTS`, `FND_LOOKUP_VALUES` active/enabled/language predicates, and HCM effective-dated table predicates. If zero-row validation passes for a dataset, suppress noisy table/column metadata warnings for that dataset and focus on actionable review findings.
- If `ALL_TABLES`, `ALL_TAB_COLUMNS`, or `ALL_IND_COLUMNS` access is unavailable, still return text-pattern findings and clearly state metadata coverage was unavailable.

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

Report mode with styled XLSX saved locally:

```bash
python scripts/run_fusion_report_sql.py ^
  --instance-name "DEV" ^
  --report-path "/Custom/ALD Reports/FIN/Receivables/Your_Report.xdo" ^
  --param "P_AS_OF_DATE=2026-05-23" ^
  --output-format xlsx ^
  --style-xlsx-output ^
  --output "Your_Report.xlsx"
```

Static SQL review for all datasets in a report:

```bash
python scripts/run_fusion_report_sql.py ^
  --instance-name "DEV" ^
  --report-path "/Custom/ALD Reports/Generic/Your_Report.xdo" ^
  --static-sql-review ^
  --param "P_AS_OF_DATE=2026-05-22"
```

Static SQL review for a data model:

```bash
python scripts/run_fusion_report_sql.py ^
  --instance-name "DEV" ^
  --data-model-path "/Custom/ALD Reports/Generic/Your_Data_Model.xdm" ^
  --static-sql-review ^
  --param "P_AS_OF_DATE=2026-05-22"
```

Static SQL review for direct SQL:

```bash
python scripts/run_fusion_report_sql.py ^
  --instance-name "DEV" ^
  --sql "select person_number from per_all_people_f where rownum <= 10" ^
  --static-sql-review
```

Create a BI Publisher data model and report directly in the catalog:

```bash
python scripts/run_fusion_report_sql.py ^
  --instance-name "DEV" ^
  --create-catalog-report ^
  --catalog-folder "/Custom/ALD Reports" ^
  --data-model-name "ALD_User_Role_Data_Access_Assignments_DM" ^
  --new-report-name "ALD_User_Role_Data_Access_Assignments_RPT" ^
  --sql "select * from dual" ^
  --catalog-param "P_USERNAME=User Name" ^
  --param "P_USERNAME=vishal.palakurthi@oracle.com"
```

Create-mode notes:

- `--data-model-name` and `--new-report-name` may include or omit `.xdm` / `.xdo`; the script normalizes names.
- Generated data models are uploaded as `.xdmz` packages and generated reports as `.xdoz` packages through CatalogService `uploadObject`.
- Unless `--data-model-folder` is passed, the data model is created under `<catalog-folder>/Data Model` and the report is created directly under `<catalog-folder>`.
- SQL bind parameters such as `:P_USERNAME` are inferred automatically; use `--catalog-param "P_USERNAME=User Name"` only to control labels or add explicit parameters.
- `--param` / `--params-json` values are used for pre-create SQL validation sample binds and for the verification run after the catalog objects are created.
- The script uploads package content idempotently and prints the final data model/report paths.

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
