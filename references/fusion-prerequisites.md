# Fusion Prerequisites For SQL Runner

## 1) Know the limitation first

Oracle Fusion SaaS does not usually allow direct database SQL execution from external scripts.
This skill works by running a BI Publisher report/data model that your Fusion admin has already published.

## 2) Create BI data model and report in Fusion

1. Create a BI Publisher Data Model.
2. Add a SQL query data set that uses a parameter for base64 SQL text, such as `:P_SQL_TEXT`.
3. In the data model logic, decode base64 to SQL text before execution.
4. Restrict this data model to authorized roles only.
5. Create a Report (`.xdo`) based on that data model.
6. Note the report absolute path, for example:
`/Custom/XX/SQLRunner.xdo`

## 3) Parameter contract with this skill

By default, the Python script base64-encodes SQL and passes it into report parameter `P_SQL_TEXT`.
If your report uses another parameter name, set `sql_parameter_name` for that instance in `config/instances.json`.
The script always requests BIP output in `xml` format.

## 4) Security guidance

- Prefer read-only SQL (`SELECT` / `WITH`).
- Add validation and whitelisting in your data model where possible.
- Restrict report access to admin/reporting roles.
- Avoid sending credentials in logs or screenshots.
- Store credentials in Windows Credential Manager and reference by key from config.

## 5) Required connection endpoint

Default SOAP service path used by script:
`/xmlpserver/services/ExternalReportWSSService`

Full endpoint example:
`https://<fusion-host>/xmlpserver/services/ExternalReportWSSService`

If your instance exposes a different service path, set `service_path` in `config/instances.json`.

## 6) Multi-instance config file

Use `config/instances.json` to maintain all technical details per instance:

- `instance_url`
- `username`
- `password_source` (`wincred` recommended)
- `password_key` (Credential Manager target, for example `fusion/DEV`)
- `report_path`
- Optional `service_path`
- Optional `sql_parameter_name`
- Optional `default_format`
  (`default_format` is ignored because XML is always requested)

To save password for an instance:

```bash
python scripts/run_fusion_report_sql.py --set-wincred --instance-name DEV
```

To help non-technical users:

```bash
python scripts/run_fusion_report_sql.py --show-template
python scripts/run_fusion_report_sql.py --guided
```

End users should provide only:

- instance name
- either SQL statement, or report path + parameter values

For SQL condition debugging, users can run with `--debug-sql` to get per-condition counts (single condition and cumulative condition).

For report execution failures, users can run with `--analyze-failure` to get root-cause and fix guidance.
For deeper analysis, add `--dataset-probe` to inspect data-set SQL risk signals from report definition.
The skill now uses `/xmlpserver/services/v2/CatalogService` (`getObject`/`downloadObject`) to extract report and data-model objects.
