#!/usr/bin/env python3
"""
Run a SQL statement in Oracle Fusion through a BI Publisher report service.

This script expects a report/data model already created in Fusion that accepts
base64-encoded SQL as a parameter (default: P_SQL_TEXT).
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import datetime as dt
import gzip
import html
import getpass
import io
import json
import os
import pathlib
import re
import sys
import time
import urllib.parse
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile


SOAP_NS_11 = "http://schemas.xmlsoap.org/soap/envelope/"
SOAP_NS_12 = "http://www.w3.org/2003/05/soap-envelope"
PUB_NS = "http://xmlns.oracle.com/oxp/service/PublicReportService"
XSI_NS = "http://www.w3.org/2001/XMLSchema-instance"
CRED_TYPE_GENERIC = 1
CRED_PERSIST_LOCAL_MACHINE = 2


class FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


class CREDENTIAL_ATTRIBUTEW(ctypes.Structure):
    _fields_ = [
        ("Keyword", ctypes.c_wchar_p),
        ("Flags", ctypes.c_uint32),
        ("ValueSize", ctypes.c_uint32),
        ("Value", ctypes.POINTER(ctypes.c_ubyte)),
    ]


class CREDENTIALW(ctypes.Structure):
    _fields_ = [
        ("Flags", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("TargetName", ctypes.c_wchar_p),
        ("Comment", ctypes.c_wchar_p),
        ("LastWritten", FILETIME),
        ("CredentialBlobSize", ctypes.c_uint32),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", ctypes.c_uint32),
        ("AttributeCount", ctypes.c_uint32),
        ("Attributes", ctypes.POINTER(CREDENTIAL_ATTRIBUTEW)),
        ("TargetAlias", ctypes.c_wchar_p),
        ("UserName", ctypes.c_wchar_p),
    ]


class ReportExecutionError(RuntimeError):
    def __init__(self, message: str, *, fault: str = "", raw_body: str = "") -> None:
        super().__init__(message)
        self.fault = fault
        self.raw_body = raw_body


class DatasetProbeResult:
    def __init__(self, name: str, scalar_subqueries: int, param_refs: list[str], notes: list[str]) -> None:
        self.name = name
        self.scalar_subqueries = scalar_subqueries
        self.param_refs = param_refs
        self.notes = notes


class SQLReviewFinding:
    def __init__(
        self,
        severity: str,
        dataset: str,
        rule: str,
        finding: str,
        recommendation: str,
    ) -> None:
        self.severity = severity
        self.dataset = dataset
        self.rule = rule
        self.finding = finding
        self.recommendation = recommendation


class SQLValidationReviewResult:
    def __init__(self, status: str, missing_params: list[str] | None = None, error: str = "") -> None:
        self.status = status
        self.missing_params = missing_params or []
        self.error = error


def print_rca_section(
    dataset_name: str,
    issue: str,
    causing_value: str,
    fix: str,
    prevent: str,
    best_practice: str,
) -> None:
    print("```markdown")
    print("### RCA Summary")
    print("")
    print("**DataSet Name**")
    print(f"*{dataset_name}*")
    print("")
    print("---")
    print("")
    print("**What is the issue or root cause**")
    print(f"*{issue}*")
    print("")
    print("---")
    print("")
    print("**Which value is Causing the issue**")
    print(f"*{causing_value}*")
    print("")
    print("---")
    print("")
    print("**What is the fix**")
    print(f"*{fix}*")
    print("")
    print("---")
    print("")
    print("**How to prevent it happening again**")
    print(f"*{prevent}*")
    print("")
    print("---")
    print("")
    print("**Best Practise**")
    print(f"*{best_practice}*")
    print("```")


def _decode_credential_blob(blob: bytes) -> str:
    if not blob:
        return ""
    if len(blob) % 2 == 0:
        try:
            return blob.decode("utf-16-le").rstrip("\x00")
        except UnicodeDecodeError:
            pass
    try:
        return blob.decode("utf-8")
    except UnicodeDecodeError:
        return blob.decode("latin1")


def read_windows_credential_password(target: str) -> str:
    if os.name != "nt":
        raise RuntimeError("Windows Credential Manager is supported only on Windows.")
    cred_ptr = ctypes.POINTER(CREDENTIALW)()
    advapi32 = ctypes.WinDLL("Advapi32.dll", use_last_error=True)
    advapi32.CredReadW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.POINTER(CREDENTIALW)),
    ]
    advapi32.CredReadW.restype = ctypes.c_int
    advapi32.CredFree.argtypes = [ctypes.c_void_p]
    advapi32.CredFree.restype = None

    ok = advapi32.CredReadW(target, CRED_TYPE_GENERIC, 0, ctypes.byref(cred_ptr))
    if not ok:
        err = ctypes.get_last_error()
        raise RuntimeError(f"Credential '{target}' not found (Windows error {err}).")
    try:
        cred = cred_ptr.contents
        blob = ctypes.string_at(cred.CredentialBlob, cred.CredentialBlobSize)
        return _decode_credential_blob(blob)
    finally:
        advapi32.CredFree(cred_ptr)


def write_windows_credential_password(target: str, username: str, password: str) -> None:
    if os.name != "nt":
        raise RuntimeError("Windows Credential Manager is supported only on Windows.")
    advapi32 = ctypes.WinDLL("Advapi32.dll", use_last_error=True)
    advapi32.CredWriteW.argtypes = [ctypes.POINTER(CREDENTIALW), ctypes.c_uint32]
    advapi32.CredWriteW.restype = ctypes.c_int

    blob_bytes = password.encode("utf-16-le")
    blob_buf = ctypes.create_string_buffer(blob_bytes)
    cred = CREDENTIALW()
    cred.Flags = 0
    cred.Type = CRED_TYPE_GENERIC
    cred.TargetName = target
    cred.Comment = None
    cred.CredentialBlobSize = len(blob_bytes)
    cred.CredentialBlob = ctypes.cast(blob_buf, ctypes.POINTER(ctypes.c_ubyte))
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE
    cred.AttributeCount = 0
    cred.Attributes = None
    cred.TargetAlias = None
    cred.UserName = username or ""

    ok = advapi32.CredWriteW(ctypes.byref(cred), 0)
    if not ok:
        err = ctypes.get_last_error()
        raise RuntimeError(f"Failed to write credential '{target}' (Windows error {err}).")


def script_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parent.parent


def default_config_path() -> pathlib.Path:
    return script_root() / "config" / "instances.json"


def load_instances(config_path: pathlib.Path) -> dict:
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or "instances" not in raw:
        raise ValueError("Config must be a JSON object with key 'instances'.")
    instances = raw["instances"]
    if not isinstance(instances, dict) or not instances:
        raise ValueError("'instances' must be a non-empty object.")
    return instances


def prompt_if_missing(args: argparse.Namespace, available_instances: list[str]) -> None:
    if not args.instance_name:
        print("Available instances:")
        for name in available_instances:
            print(f"- {name}")
        args.instance_name = input("Instance name: ").strip()
    if not args.sql:
        print("Enter SQL (end with an empty line):")
        lines = []
        while True:
            line = input()
            if not line.strip():
                break
            lines.append(line)
        args.sql = "\n".join(lines).strip()


def parse_columns(columns_arg: str | None) -> list[str]:
    if not columns_arg:
        return []
    return [c.strip().upper() for c in columns_arg.split(",") if c.strip()]


def normalize_param_value(value: str) -> str | None:
    return value.strip()


def parse_name_value(line: str) -> tuple[str, str | None]:
    if "=" not in line:
        raise ValueError(f"Invalid parameter format '{line}'. Expected NAME=VALUE.")
    name, value = line.split("=", 1)
    name = name.strip()
    if not name:
        raise ValueError(f"Invalid parameter format '{line}'. Parameter name is empty.")
    return name, normalize_param_value(value)


def parse_params_input(param_lines: list[str] | None, params_json: str | None) -> dict[str, list[str | None]]:
    values: dict[str, list[str | None]] = {}
    if params_json:
        raw = json.loads(params_json)
        if not isinstance(raw, dict):
            raise ValueError("--params-json must be a JSON object.")
        for k, v in raw.items():
            if isinstance(v, list):
                values[str(k)] = [normalize_param_value(str(x)) for x in v]
            else:
                values[str(k)] = [normalize_param_value(str(v))]
    for line in param_lines or []:
        name, value = parse_name_value(line)
        values.setdefault(name, []).append(value)
    return values


def print_template(instances: list[str]) -> None:
    print("Fusion SQL Runner - User Input Template")
    print("----------------------------------------")
    print("Use one of the templates below and fill only the values:")
    print("")
    print("Template A - SQL mode:")
    print("Instance name: <choose one>")
    print("SQL:")
    print("<paste your SELECT SQL here>")
    print("")
    print("Template B - Report mode:")
    print("Instance name: <choose one>")
    print("Report absolute path: /Custom/.../YourReport.xdo")
    print("Parameters (name=value):")
    print("P_LAST_UPDATE_DATE=01-20-2026 17:30:23")
    print("P_VENDOR_ID=ALL")
    print("")
    print("Possible instance values:")
    for name in instances:
        print(f"- {name}")
    print("")
    print("Optional display controls:")
    print("- columns: comma-separated column names (example: SEGMENT1,VENDOR_ID,VENDOR_NAME)")
    print("- full: yes/no")
    print("- hide empty: yes/no")
    print("- max rows: number (default 20)")


def run_guided_input(args: argparse.Namespace, instances: list[str]) -> None:
    print("Fusion SQL Runner - Guided Mode")
    print("-------------------------------")
    if not args.instance_name:
        print("Available instances:")
        for name in instances:
            print(f"- {name}")
        args.instance_name = input("Instance name: ").strip()
    if not args.sql and not args.report_path:
        mode = input("Execution mode [sql/report] (default: sql): ").strip().lower() or "sql"
        if mode == "report":
            args.report_path = input("Report absolute path (/Custom/.../*.xdo): ").strip()
            if not args.param:
                print("Enter parameters one per line as NAME=VALUE (empty line to finish):")
                params = []
                while True:
                    line = input().strip()
                    if not line:
                        break
                    params.append(line)
                args.param = params
        else:
            print("Enter SQL (end with an empty line):")
            lines = []
            while True:
                line = input()
                if not line.strip():
                    break
                lines.append(line)
            args.sql = "\n".join(lines).strip()

    if not args.columns:
        cols = input("Columns (optional, comma-separated): ").strip()
        if cols:
            args.columns = cols
    if not args.full:
        full_in = input("Show full attributes? (y/N): ").strip().lower()
        if full_in in {"y", "yes"}:
            args.full = True
    if not args.hide_empty:
        hide_in = input("Hide empty/null values? (Y/n): ").strip().lower()
        args.hide_empty = hide_in not in {"n", "no"}
    if args.max_rows is None:
        max_in = input("Max rows to display [20]: ").strip()
        if max_in:
            try:
                args.max_rows = max(1, int(max_in))
            except ValueError:
                args.max_rows = 20
        else:
            args.max_rows = 20


def prompt_instance_if_missing_for_request(args: argparse.Namespace, available_instances: list[str]) -> None:
    needs_instance = bool(
        args.sql
        or args.report_path
        or args.data_model_path
        or args.fetch_dataset_sql
        or args.download_object_path
        or args.debug_sql
        or args.create_catalog_report
        or args.static_sql_review
    )
    if args.instance_name or not needs_instance:
        return
    if not sys.stdin or not sys.stdin.isatty():
        return
    print("Available instances:")
    for name in available_instances:
        print(f"- {name}")
    try:
        args.instance_name = input("Instance name: ").strip()
    except EOFError:
        # Non-interactive caller: leave unset and let main() print the required-arg message.
        args.instance_name = ""


def normalize_instance(instance_url: str, service_path: str) -> str:
    parsed = urllib.parse.urlparse(instance_url)
    if not parsed.scheme:
        raise ValueError("Instance URL must include scheme, for example https://...")
    if not parsed.netloc:
        raise ValueError("Invalid instance URL.")
    clean_path = service_path if service_path.startswith("/") else f"/{service_path}"
    return f"{parsed.scheme}://{parsed.netloc}{clean_path}"


def is_select_sql(sql_text: str) -> bool:
    compact = re.sub(r"/\*.*?\*/", " ", sql_text, flags=re.S)
    compact = re.sub(r"--.*?$", " ", compact, flags=re.M).strip().lower()
    return compact.startswith("select") or compact.startswith("with")


def build_envelope(
    report_path: str,
    parameter_values: dict[str, list[str | None]],
    output_format: str,
    soap_version: str,
    include_credentials_in_body: bool,
    username: str,
    password: str,
) -> bytes:
    soap_ns = SOAP_NS_12 if soap_version == "1.2" else SOAP_NS_11
    envelope = ET.Element(f"{{{soap_ns}}}Envelope")
    ET.SubElement(envelope, f"{{{soap_ns}}}Header")
    body = ET.SubElement(envelope, f"{{{soap_ns}}}Body")
    run_report = ET.SubElement(body, f"{{{PUB_NS}}}runReport")
    report_request = ET.SubElement(run_report, f"{{{PUB_NS}}}reportRequest")

    ET.SubElement(report_request, f"{{{PUB_NS}}}attributeFormat").text = output_format
    ET.SubElement(report_request, f"{{{PUB_NS}}}reportAbsolutePath").text = report_path
    ET.SubElement(report_request, f"{{{PUB_NS}}}sizeOfDataChunkDownload").text = "-1"

    if parameter_values:
        params = ET.SubElement(report_request, f"{{{PUB_NS}}}parameterNameValues")
        for param_name, vals in parameter_values.items():
            item = ET.SubElement(params, f"{{{PUB_NS}}}item")
            ET.SubElement(item, f"{{{PUB_NS}}}name").text = param_name
            values = ET.SubElement(item, f"{{{PUB_NS}}}values")
            for v in vals:
                p_item = ET.SubElement(values, f"{{{PUB_NS}}}item")
                if v is None:
                    p_item.set(f"{{{XSI_NS}}}nil", "true")
                else:
                    p_item.text = v

    if include_credentials_in_body:
        ET.SubElement(run_report, f"{{{PUB_NS}}}userID").text = username
        ET.SubElement(run_report, f"{{{PUB_NS}}}password").text = password

    return ET.tostring(envelope, encoding="utf-8", xml_declaration=True)


def encode_sql_to_base64(sql_text: str) -> str:
    return base64.b64encode(sql_text.encode("utf-8")).decode("ascii")


def find_first_text(root: ET.Element, local_name: str) -> str | None:
    for elem in root.iter():
        if elem.tag.split("}")[-1] == local_name and elem.text:
            return elem.text.strip()
    return None


def run_report(endpoint: str, payload: bytes, soap_version: str, username: str, password: str) -> bytes:
    headers = {}
    if soap_version == "1.2":
        headers["Content-Type"] = 'application/soap+xml; charset=utf-8; action="runReport"'
    else:
        headers["Content-Type"] = "text/xml; charset=utf-8"
        headers["SOAPAction"] = "runReport"
    auth = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    headers["Authorization"] = f"Basic {auth}"

    req = urllib.request.Request(
        endpoint,
        data=payload,
        method="POST",
        headers=headers,
    )
    with urllib.request.urlopen(req, timeout=120) as response:
        return response.read()


def get_required_string(profile: dict, key: str, instance_name: str) -> str:
    value = profile.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Instance '{instance_name}' is missing required field '{key}'.")
    return value.strip()


def resolve_instance_password(profile: dict, instance_name: str) -> str:
    source = str(profile.get("password_source") or "plain").strip().lower()
    if source == "wincred":
        key = get_required_string(profile, "password_key", instance_name)
        return read_windows_credential_password(key)
    if source == "plain":
        return get_required_string(profile, "password", instance_name)
    raise ValueError(
        f"Instance '{instance_name}' has unsupported password_source '{source}'. "
        "Use 'wincred' or 'plain'."
    )


def format_value(value: str) -> str:
    text = (value or "").strip()
    if not text:
        return "(blank)"
    if text.lower() == "null":
        return "(null)"
    return text


def print_kv_table(pairs: list[tuple[str, str]], title: str) -> None:
    def _md_escape(text: str) -> str:
        # Keep output chat-friendly by escaping markdown-table separators.
        t = (text or "").replace("|", "\\|")
        t = t.replace("\r\n", "\n").replace("\r", "\n")
        return t.replace("\n", "<br>")

    print(title)
    print("| Attribute | Value |")
    print("|---|---|")
    for key, raw_value in pairs:
        value = format_value(raw_value)
        print(f"| {_md_escape(key)} | {_md_escape(value)} |")


def _is_empty_value(value: str) -> bool:
    v = (value or "").strip()
    return v == "" or v.lower() == "null"


def select_display_pairs(
    row_pairs: list[tuple[str, str]],
    selected_columns: list[str],
    hide_empty: bool,
    full: bool,
) -> list[tuple[str, str]]:
    pairs = [(k.upper(), v) for k, v in row_pairs]
    if selected_columns:
        wanted = set(selected_columns)
        pairs = [(k, v) for k, v in pairs if k in wanted]
    elif not full:
        preferred = [
            "SEGMENT1",
            "VENDOR_ID",
            "VENDOR_NAME",
            "CUSTOMER_TRX_ID",
            "TRX_NUMBER",
            "ENABLED_FLAG",
            "STATUS_TRX",
            "BUSINESS_RELATIONSHIP",
        ]
        pref_pairs = [(k, v) for k, v in pairs if k in preferred]
        extra_pairs = [(k, v) for k, v in pairs if k not in preferred and not _is_empty_value(v)]
        pairs = pref_pairs + extra_pairs[:8]
    if hide_empty:
        pairs = [(k, v) for k, v in pairs if not _is_empty_value(v)]
    return pairs


def normalize_sql(sql_text: str) -> str:
    return sql_text.strip().rstrip(";").strip()


def _find_keyword_top_level(sql: str, keyword: str, start: int = 0) -> int:
    kw = keyword.lower()
    s = sql
    n = len(s)
    depth = 0
    i = start
    in_single = False
    in_double = False
    while i < n:
        ch = s[i]
        if in_single:
            if ch == "'" and (i + 1 >= n or s[i + 1] != "'"):
                in_single = False
            elif ch == "'" and i + 1 < n and s[i + 1] == "'":
                i += 1
            i += 1
            continue
        if in_double:
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            i += 1
            continue
        if depth == 0 and s[i : i + len(kw)].lower() == kw:
            left_ok = i == 0 or not s[i - 1].isalnum()
            right_ok = i + len(kw) >= n or not s[i + len(kw)].isalnum()
            if left_ok and right_ok:
                return i
        i += 1
    return -1


def _split_top_level_and(where_expr: str) -> list[str]:
    s = where_expr.strip()
    parts: list[str] = []
    n = len(s)
    depth = 0
    i = 0
    in_single = False
    in_double = False
    start = 0
    while i < n:
        ch = s[i]
        if in_single:
            if ch == "'" and (i + 1 >= n or s[i + 1] != "'"):
                in_single = False
            elif ch == "'" and i + 1 < n and s[i + 1] == "'":
                i += 1
            i += 1
            continue
        if in_double:
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            i += 1
            continue
        if depth == 0 and s[i : i + 3].lower() == "and":
            left_ok = i == 0 or s[i - 1].isspace() or s[i - 1] == ")"
            right_ok = i + 3 >= n or s[i + 3].isspace() or s[i + 3] == "("
            if left_ok and right_ok:
                part = s[start:i].strip()
                if part:
                    parts.append(part)
                start = i + 3
                i += 3
                continue
        i += 1
    tail = s[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_debug_conditions(sql_text: str) -> tuple[str, list[str]] | None:
    sql = normalize_sql(sql_text)
    where_idx = _find_keyword_top_level(sql, "where")
    if where_idx < 0:
        return None

    # Keep the debug path predictable: reject complex compound query forms.
    for token in (" union ", " minus ", " intersect ", " connect by ", " start with "):
        if _find_keyword_top_level(sql, token.strip()) >= 0:
            return None

    tail_markers = [" group by", " having", " order by", " fetch", " offset"]
    tail_idx = -1
    for marker in tail_markers:
        idx = _find_keyword_top_level(sql, marker.strip(), start=where_idx + 5)
        if idx >= 0 and (tail_idx < 0 or idx < tail_idx):
            tail_idx = idx

    base_prefix = sql[:where_idx].strip()
    where_expr = sql[where_idx + 5 : tail_idx if tail_idx >= 0 else len(sql)].strip()
    conditions = _split_top_level_and(where_expr)
    if len(conditions) < 2:
        return None
    return base_prefix, conditions


def _first_row_columns(xml_text: str) -> list[tuple[str, str]]:
    root = ET.fromstring(xml_text)
    rows = _find_output_rows(root)
    row = rows[0] if rows else None
    if row is None:
        return []
    return [(col.tag.split("}")[-1], (col.text or "").strip()) for col in list(row)]


def _find_output_rows(root: ET.Element) -> list[ET.Element]:
    rows = list(root.findall(".//ROW"))
    if rows:
        return rows
    candidates: dict[str, list[ET.Element]] = {}
    for elem in root.iter():
        local = elem.tag.split("}")[-1]
        if local.upper().startswith("P_"):
            continue
        children = list(elem)
        if not children:
            continue
        child_locals = [child.tag.split("}")[-1] for child in children]
        if any(name.upper().startswith("P_") for name in child_locals):
            continue
        if any(list(child) for child in children):
            continue
        candidates.setdefault(local, []).append(elem)
    if not candidates:
        return []
    return max(candidates.values(), key=len)


def _xml_rows_as_dicts(xml_text: str) -> list[dict[str, str]]:
    root = ET.fromstring(xml_text)
    rows: list[dict[str, str]] = []
    for row in _find_output_rows(root):
        rows.append({col.tag.split("}")[-1].upper(): (col.text or "").strip() for col in list(row)})
    return rows


def _extract_row_count(xml_text: str) -> int | None:
    cols = _first_row_columns(xml_text)
    if not cols:
        return 0
    for name, value in cols:
        if name.upper() == "ROW_COUNT":
            try:
                return int(value)
            except ValueError:
                return None
    try:
        return int(cols[0][1])
    except (ValueError, IndexError):
        return None


def execute_bip_sql(
    sql_query: str,
    endpoint: str,
    report_path: str,
    sql_parameter_name: str,
    soap_version: str,
    include_credentials_in_body: bool,
    username: str,
    password: str,
) -> str:
    return execute_bip_report(
        endpoint=endpoint,
        report_path=report_path,
        parameter_values={sql_parameter_name: [encode_sql_to_base64(sql_query)]},
        soap_version=soap_version,
        include_credentials_in_body=include_credentials_in_body,
        username=username,
        password=password,
        output_format="xml",
    )


def execute_bip_report(
    endpoint: str,
    report_path: str,
    parameter_values: dict[str, list[str | None]],
    soap_version: str,
    include_credentials_in_body: bool,
    username: str,
    password: str,
    output_format: str = "xml",
) -> str:
    return execute_bip_report_bytes(
        endpoint=endpoint,
        report_path=report_path,
        parameter_values=parameter_values,
        soap_version=soap_version,
        include_credentials_in_body=include_credentials_in_body,
        username=username,
        password=password,
        output_format=output_format,
    ).decode("utf-8", errors="ignore")


def execute_bip_report_bytes(
    endpoint: str,
    report_path: str,
    parameter_values: dict[str, list[str | None]],
    soap_version: str,
    include_credentials_in_body: bool,
    username: str,
    password: str,
    output_format: str = "xml",
) -> bytes:
    payload = build_envelope(
        report_path=report_path,
        parameter_values=parameter_values,
        output_format=output_format,
        soap_version=soap_version,
        include_credentials_in_body=include_credentials_in_body,
        username=username,
        password=password,
    )
    try:
        raw_response = run_report(endpoint, payload, soap_version, username, password)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="ignore")
        fault = ""
        try:
            root = ET.fromstring(body)
            fault = find_first_text(root, "faultstring") or ""
        except ET.ParseError:
            pass
        msg = f"HTTP {exc.code} from Fusion service."
        if fault:
            msg = f"{msg} Fault: {fault}"
        raise ReportExecutionError(msg, fault=fault, raw_body=body) from exc

    try:
        root = ET.fromstring(raw_response)
    except ET.ParseError as exc:
        raise ReportExecutionError("Unexpected response (not XML).") from exc

    report_bytes_b64 = find_first_text(root, "reportBytes")
    if not report_bytes_b64:
        fault = find_first_text(root, "faultstring") or ""
        if fault:
            raise ReportExecutionError(f"Service fault: {fault}", fault=fault)
        raise ReportExecutionError("No reportBytes returned from service.")
    return base64.b64decode(report_bytes_b64)


def style_xlsx_output_bytes(content: bytes) -> bytes:
    try:
        from openpyxl import load_workbook
        from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
        from openpyxl.utils import get_column_letter
    except Exception as exc:
        raise ReportExecutionError(f"XLSX styling requires openpyxl: {exc}") from exc

    workbook_stream = io.BytesIO(content)
    wb = load_workbook(workbook_stream)
    ws = wb.active
    if ws.max_row < 1 or ws.max_column < 1:
        return content

    for merged_range in list(ws.merged_cells.ranges):
        ws.unmerge_cells(str(merged_range))

    for col_idx in range(ws.max_column, 0, -1):
        has_value = False
        for row_idx in range(1, ws.max_row + 1):
            value = ws.cell(row_idx, col_idx).value
            if value is not None and str(value).strip():
                has_value = True
                break
        if not has_value:
            ws.delete_cols(col_idx)

    header_row = 1
    best_score = -1
    for row_idx in range(1, min(ws.max_row, 10) + 1):
        labels = [
            str(ws.cell(row_idx, col_idx).value or "").strip().upper()
            for col_idx in range(1, ws.max_column + 1)
        ]
        if sum(1 for label in labels if label) < 3:
            continue
        score = sum(
            1
            for keyword in ("CUSTOMER", "INVOICE", "DATE", "AMOUNT", "BALANCE", "BUCKET", "CURRENCY")
            if any(keyword in label for label in labels)
        )
        if score > best_score:
            best_score = score
            header_row = row_idx

    header_fill = PatternFill("solid", fgColor="1F4E78")
    header_font = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
    body_font = Font(name="Calibri", size=10, color="111827")
    thin = Side(style="thin", color="9CA3AF")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    numeric_keywords = ("AMOUNT", "BALANCE", "BUCKET_", "DAYS", "INSTALLMENT")
    money_keywords = ("AMOUNT", "BALANCE", "BUCKET_")

    headers: dict[int, str] = {}
    for col_idx in range(1, ws.max_column + 1):
        header_cell = ws.cell(header_row, col_idx)
        label = str(header_cell.value or "").strip()
        headers[col_idx] = label.upper().replace(" ", "_").replace("-", "_")
        header_cell.font = header_font
        header_cell.fill = header_fill
        header_cell.border = border
        header_cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)

    for row in ws.iter_rows(min_row=header_row + 1, max_row=ws.max_row, min_col=1, max_col=ws.max_column):
        for cell in row:
            header = headers.get(cell.column, "")
            value = cell.value
            if value is not None and any(keyword in header for keyword in numeric_keywords):
                text = str(value).strip().replace(",", "")
                if re.fullmatch(r"-?\d+(\.\d+)?", text):
                    number = float(text)
                    cell.value = int(number) if number.is_integer() else number
            cell.font = body_font
            cell.border = border
            cell.alignment = Alignment(
                horizontal="right" if any(keyword in header for keyword in numeric_keywords) else "left",
                vertical="top",
                wrap_text=True,
            )
            if any(keyword in header for keyword in money_keywords):
                cell.number_format = "#,##0.00"
            elif any(keyword in header for keyword in ("DAYS", "INSTALLMENT")):
                cell.number_format = "0"

    for col_idx in range(1, ws.max_column + 1):
        letter = get_column_letter(col_idx)
        max_len = 0
        for row_idx in range(header_row, min(ws.max_row, header_row + 250) + 1):
            value = ws.cell(row_idx, col_idx).value
            max_len = max(max_len, len(str(value)) if value is not None else 0)
        ws.column_dimensions[letter].width = min(max(max_len + 2, 10), 36)

    ws.row_dimensions[header_row].height = 28
    ws.freeze_panes = f"A{header_row + 1}"
    ws.auto_filter.ref = f"A{header_row}:{ws.cell(ws.max_row, ws.max_column).coordinate}"

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def validate_sql_with_probe(
    endpoint: str,
    report_path: str,
    sql_parameter_name: str,
    sql_text: str,
    soap_version: str,
    include_credentials_in_body: bool,
    username: str,
    password: str,
) -> str | None:
    candidate = normalize_sql(sql_text)
    probe_sql = f"SELECT * FROM (\n{candidate}\n) FIH_SQL_VALIDATE WHERE 1 = 0"
    try:
        execute_bip_report(
            endpoint=endpoint,
            report_path=report_path,
            parameter_values={sql_parameter_name: [encode_sql_to_base64(probe_sql)]},
            soap_version=soap_version,
            include_credentials_in_body=include_credentials_in_body,
            username=username,
            password=password,
            output_format="xml",
        )
        return None
    except ReportExecutionError as exc:
        return exc.fault or str(exc)


def run_sql_debug(
    sql_text: str,
    endpoint: str,
    report_path: str,
    sql_parameter_name: str,
    soap_version: str,
    include_credentials_in_body: bool,
    username: str,
    password: str,
) -> None:
    parsed = _extract_debug_conditions(sql_text)
    if not parsed:
        print("Debug analysis skipped: SQL shape is not supported for condition-by-condition debug.")
        print("Tip: use a single SELECT with a WHERE clause joined by top-level AND conditions.")
        return
    base_prefix, conditions = parsed
    debug_rows: list[tuple[str, str, str]] = []
    first_zero_idx = None

    for i, cond in enumerate(conditions, start=1):
        single_sql = f"SELECT COUNT(*) AS ROW_COUNT FROM ({base_prefix} WHERE {cond}) DBG"
        cumulative_where = " AND ".join(conditions[:i])
        cumulative_sql = f"SELECT COUNT(*) AS ROW_COUNT FROM ({base_prefix} WHERE {cumulative_where}) DBG"

        single_xml = execute_bip_sql(
            single_sql,
            endpoint,
            report_path,
            sql_parameter_name,
            soap_version,
            include_credentials_in_body,
            username,
            password,
        )
        cumulative_xml = execute_bip_sql(
            cumulative_sql,
            endpoint,
            report_path,
            sql_parameter_name,
            soap_version,
            include_credentials_in_body,
            username,
            password,
        )
        single_count = _extract_row_count(single_xml)
        cumulative_count = _extract_row_count(cumulative_xml)
        single_disp = str(single_count) if single_count is not None else "N/A"
        cum_disp = str(cumulative_count) if cumulative_count is not None else "N/A"
        debug_rows.append((str(i), cond, f"{single_disp} / {cum_disp}"))
        if cumulative_count == 0 and first_zero_idx is None:
            first_zero_idx = i

    print("SQL Debug Analysis")
    print("Condition index | Condition text | Single-count / Cumulative-count")
    for idx, cond, cnt in debug_rows:
        print(f"{idx.rjust(15)} | {cond} | {cnt}")
    if first_zero_idx is not None:
        print(f"Likely break condition starts at index: {first_zero_idx}")
    else:
        print("No break condition found in cumulative sequence.")


def build_get_report_definition_envelope(
    report_path: str,
    soap_version: str,
    include_credentials_in_body: bool,
    username: str,
    password: str,
) -> bytes:
    soap_ns = SOAP_NS_12 if soap_version == "1.2" else SOAP_NS_11
    envelope = ET.Element(f"{{{soap_ns}}}Envelope")
    ET.SubElement(envelope, f"{{{soap_ns}}}Header")
    body = ET.SubElement(envelope, f"{{{soap_ns}}}Body")
    op = ET.SubElement(body, f"{{{PUB_NS}}}getReportDefinition")
    ET.SubElement(op, f"{{{PUB_NS}}}reportAbsolutePath").text = report_path
    if include_credentials_in_body:
        ET.SubElement(op, f"{{{PUB_NS}}}userID").text = username
        ET.SubElement(op, f"{{{PUB_NS}}}password").text = password
    return ET.tostring(envelope, encoding="utf-8", xml_declaration=True)


def build_catalog_get_object_envelope(object_path: str, username: str, password: str) -> bytes:
    envelope = ET.Element("{http://schemas.xmlsoap.org/soap/envelope/}Envelope")
    ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Header")
    body = ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Body")
    op = ET.SubElement(body, "{http://xmlns.oracle.com/oxp/service/v2}getObject")
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}objectAbsolutePath").text = object_path
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}userID").text = username
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}password").text = password
    return ET.tostring(envelope, encoding="utf-8", xml_declaration=True)


def build_catalog_download_object_envelope(object_path: str, username: str, password: str) -> bytes:
    envelope = ET.Element("{http://schemas.xmlsoap.org/soap/envelope/}Envelope")
    ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Header")
    body = ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Body")
    op = ET.SubElement(body, "{http://xmlns.oracle.com/oxp/service/v2}downloadObject")
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}reportAbsolutePath").text = object_path
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}userID").text = username
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}password").text = password
    return ET.tostring(envelope, encoding="utf-8", xml_declaration=True)


def build_catalog_upload_object_envelope(
    object_path_without_extension: str,
    object_type: str,
    zipped_data: bytes,
    username: str,
    password: str,
) -> bytes:
    envelope = ET.Element("{http://schemas.xmlsoap.org/soap/envelope/}Envelope")
    ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Header")
    body = ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Body")
    op = ET.SubElement(body, "{http://xmlns.oracle.com/oxp/service/v2}uploadObject")
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}reportObjectAbsolutePathURL").text = (
        object_path_without_extension
    )
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}objectType").text = object_type
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}objectZippedData").text = base64.b64encode(
        zipped_data
    ).decode("ascii")
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}userID").text = username
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}password").text = password
    return ET.tostring(envelope, encoding="utf-8", xml_declaration=True)


def build_catalog_create_object_envelope(
    folder_path: str,
    object_name: str,
    object_type: str,
    description: str,
    object_text: str,
    username: str,
    password: str,
) -> bytes:
    envelope = ET.Element("{http://schemas.xmlsoap.org/soap/envelope/}Envelope")
    ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Header")
    body = ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Body")
    op = ET.SubElement(body, "{http://xmlns.oracle.com/oxp/service/v2}createObject")
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}folderAbsolutePathURL").text = folder_path
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}objectName").text = object_name
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}objectType").text = object_type
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}objectDescription").text = description
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}objectData").text = base64.b64encode(
        object_text.encode("utf-8")
    ).decode("ascii")
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}userID").text = username
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}password").text = password
    return ET.tostring(envelope, encoding="utf-8", xml_declaration=True)


def build_catalog_update_object_envelope(
    object_path: str,
    object_text: str,
    username: str,
    password: str,
) -> bytes:
    envelope = ET.Element("{http://schemas.xmlsoap.org/soap/envelope/}Envelope")
    ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Header")
    body = ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Body")
    op = ET.SubElement(body, "{http://xmlns.oracle.com/oxp/service/v2}updateObject")
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}objectAbsolutePath").text = object_path
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}objectData").text = base64.b64encode(
        object_text.encode("utf-8")
    ).decode("ascii")
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}userID").text = username
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}password").text = password
    return ET.tostring(envelope, encoding="utf-8", xml_declaration=True)


def build_catalog_update_object_data_envelope(
    object_path: str,
    object_data: bytes,
    username: str,
    password: str,
) -> bytes:
    envelope = ET.Element("{http://schemas.xmlsoap.org/soap/envelope/}Envelope")
    ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Header")
    body = ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Body")
    op = ET.SubElement(body, "{http://xmlns.oracle.com/oxp/service/v2}updateObject")
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}objectAbsolutePath").text = object_path
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}objectData").text = base64.b64encode(object_data).decode(
        "ascii"
    )
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}userID").text = username
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}password").text = password
    return ET.tostring(envelope, encoding="utf-8", xml_declaration=True)


def build_catalog_get_object_info_envelope(object_path: str, username: str, password: str) -> bytes:
    envelope = ET.Element("{http://schemas.xmlsoap.org/soap/envelope/}Envelope")
    ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Header")
    body = ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Body")
    op = ET.SubElement(body, "{http://xmlns.oracle.com/oxp/service/v2}getObjectInfo")
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}objectAbsolutePath").text = object_path
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}userID").text = username
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}password").text = password
    return ET.tostring(envelope, encoding="utf-8", xml_declaration=True)


def build_catalog_delete_object_envelope(object_path: str, username: str, password: str) -> bytes:
    envelope = ET.Element("{http://schemas.xmlsoap.org/soap/envelope/}Envelope")
    ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Header")
    body = ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Body")
    op = ET.SubElement(body, "{http://xmlns.oracle.com/oxp/service/v2}deleteObject")
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}objectAbsolutePath").text = object_path
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}userID").text = username
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}password").text = password
    return ET.tostring(envelope, encoding="utf-8", xml_declaration=True)


def build_upload_template_for_report_envelope(
    report_path: str,
    template_name: str,
    template_type: str,
    locale: str,
    template_data: bytes,
    username: str,
    password: str,
    *,
    update_existing: bool = False,
) -> bytes:
    envelope = ET.Element("{http://schemas.xmlsoap.org/soap/envelope/}Envelope")
    ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Header")
    body = ET.SubElement(envelope, "{http://schemas.xmlsoap.org/soap/envelope/}Body")
    op_name = "updateTemplateForReport" if update_existing else "uploadTemplateForReport"
    op = ET.SubElement(body, f"{{http://xmlns.oracle.com/oxp/service/v2}}{op_name}")
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}reportAbsolutePath").text = report_path
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}templateName").text = template_name
    if not update_existing:
        ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}templateType").text = template_type
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}locale").text = locale
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}templateData").text = base64.b64encode(template_data).decode(
        "ascii"
    )
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}userID").text = username
    ET.SubElement(op, "{http://xmlns.oracle.com/oxp/service/v2}password").text = password
    return ET.tostring(envelope, encoding="utf-8", xml_declaration=True)


def _run_catalog_soap(
    instance_base_url: str,
    payload: bytes,
    soap_action: str,
    username: str,
    password: str,
) -> bytes | None:
    catalog_endpoint = normalize_instance(instance_base_url, "/xmlpserver/services/v2/CatalogService")
    auth = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    headers = {
        "Content-Type": "text/xml; charset=utf-8",
        "SOAPAction": soap_action,
        "Authorization": f"Basic {auth}",
    }
    req = urllib.request.Request(catalog_endpoint, data=payload, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.read()
    except Exception:
        return None


def _decode_catalog_fault_body(raw: bytes) -> str:
    try:
        return gzip.decompress(raw).decode("utf-8", errors="ignore")
    except Exception:
        return raw.decode("utf-8", errors="ignore")


def _run_catalog_soap_required(
    instance_base_url: str,
    payload: bytes,
    soap_action: str,
    username: str,
    password: str,
) -> bytes:
    catalog_endpoint = normalize_instance(instance_base_url, "/xmlpserver/services/v2/CatalogService")
    auth = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    headers = {
        "Content-Type": "text/xml; charset=utf-8",
        "SOAPAction": soap_action,
        "Authorization": f"Basic {auth}",
        "Accept-Encoding": "identity",
    }
    req = urllib.request.Request(catalog_endpoint, data=payload, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            return resp.read()
    except urllib.error.HTTPError as exc:
        body = _decode_catalog_fault_body(exc.read())
        fault = ""
        try:
            root = ET.fromstring(body)
            fault = find_first_text(root, "faultstring") or find_first_text(root, "Text") or ""
        except ET.ParseError:
            fault = body[:1000]
        raise ReportExecutionError(
            f"CatalogService {soap_action} failed with HTTP {exc.code}.",
            fault=fault,
            raw_body=body,
        ) from exc


def _run_report_service_soap_required(
    instance_base_url: str,
    payload: bytes,
    soap_action: str,
    username: str,
    password: str,
) -> bytes:
    report_service_endpoint = normalize_instance(instance_base_url, "/xmlpserver/services/v2/ReportService")
    auth = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    headers = {
        "Content-Type": "text/xml; charset=utf-8",
        "SOAPAction": soap_action,
        "Authorization": f"Basic {auth}",
        "Accept-Encoding": "identity",
    }
    req = urllib.request.Request(report_service_endpoint, data=payload, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            return resp.read()
    except urllib.error.HTTPError as exc:
        body = _decode_catalog_fault_body(exc.read())
        fault = ""
        try:
            root = ET.fromstring(body)
            fault = find_first_text(root, "faultstring") or find_first_text(root, "Text") or ""
        except ET.ParseError:
            fault = body[:1000]
        raise ReportExecutionError(
            f"ReportService {soap_action} failed with HTTP {exc.code}.",
            fault=fault,
            raw_body=body,
        ) from exc


def strip_catalog_extension(object_name: str, object_type: str) -> str:
    suffix = f".{object_type.strip().lower().lstrip('.')}"
    name = object_name.strip().strip("/")
    if name.lower().endswith(suffix):
        return name[: -len(suffix)]
    return name


def normalize_catalog_folder(folder_path: str) -> str:
    return "/" + folder_path.strip().strip("/")


def catalog_object_base_path(folder_path: str, object_name: str, content_type: str) -> tuple[str, str, str]:
    clean_folder = normalize_catalog_folder(folder_path)
    clean_type = content_type.strip().lower().lstrip(".")
    base_name = strip_catalog_extension(object_name.strip(), clean_type)
    object_path_without_extension = f"{clean_folder}/{base_name}"
    object_path = f"{object_path_without_extension}.{clean_type}"
    return object_path_without_extension, object_path, base_name


def run_catalog_get_object(
    instance_base_url: str,
    object_path: str,
    username: str,
    password: str,
) -> str | None:
    payload = build_catalog_get_object_envelope(object_path, username, password)
    raw = _run_catalog_soap(instance_base_url, payload, "getObject", username, password)
    if raw is None:
        return None
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return None
    b64_data = find_first_text(root, "getObjectReturn")
    if not b64_data:
        return None
    try:
        return base64.b64decode(b64_data.encode("utf-8"), validate=False).decode("utf-8", errors="ignore")
    except Exception:
        return None


def run_catalog_download_object(
    instance_base_url: str,
    object_path: str,
    username: str,
    password: str,
) -> bytes | None:
    payload = build_catalog_download_object_envelope(object_path, username, password)
    raw = _run_catalog_soap(instance_base_url, payload, "downloadObject", username, password)
    if raw is None:
        return None
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return None
    b64_data = find_first_text(root, "downloadObjectReturn")
    if not b64_data:
        return None
    try:
        return base64.b64decode(b64_data.encode("utf-8"), validate=False)
    except Exception:
        return None


def catalog_object_exists(
    instance_base_url: str,
    object_path: str,
    username: str,
    password: str,
) -> bool:
    payload = build_catalog_get_object_info_envelope(object_path, username, password)
    try:
        raw = _run_catalog_soap_required(instance_base_url, payload, "getObjectInfo", username, password)
    except ReportExecutionError:
        return False
    text = raw.decode("utf-8", errors="ignore")
    return "<objectAbsolutePath>" in text or "<objectName>" in text


def run_catalog_delete_object(
    instance_base_url: str,
    object_path: str,
    username: str,
    password: str,
) -> None:
    payload = build_catalog_delete_object_envelope(object_path, username, password)
    try:
        raw = _run_catalog_soap_required(instance_base_url, payload, "deleteObject", username, password)
    except ReportExecutionError as exc:
        fault_l = (exc.fault or str(exc)).lower()
        if (
            "not found" in fault_l
            or "does not exist" in fault_l
            or "doesn't exist" in fault_l
            or "doesn't exisit" in fault_l
            or "no such" in fault_l
        ):
            return
        raise
    text = raw.decode("utf-8", errors="ignore")
    try:
        returned = find_first_text(ET.fromstring(text), "deleteObjectReturn")
    except ET.ParseError:
        returned = ""
    if returned and returned.strip().lower() == "false":
        raise ReportExecutionError(f"CatalogService deleteObject returned false for {object_path}.")


def run_catalog_create_or_update_object(
    instance_base_url: str,
    folder_path: str,
    object_name: str,
    object_type: str,
    object_text: str,
    description: str,
    username: str,
    password: str,
) -> tuple[str, bool]:
    clean_folder = "/" + folder_path.strip().strip("/")
    clean_type = object_type.strip().lower().lstrip(".")
    base_name = strip_catalog_extension(object_name.strip(), clean_type)
    object_path = f"{clean_folder}/{base_name}.{clean_type}"
    if catalog_object_exists(instance_base_url, object_path, username, password):
        payload = build_catalog_update_object_envelope(object_path, object_text, username, password)
        raw = _run_catalog_soap_required(instance_base_url, payload, "updateObject", username, password)
        text = raw.decode("utf-8", errors="ignore")
        if "<updateObjectReturn>true</updateObjectReturn>" not in text:
            raise ReportExecutionError(f"CatalogService updateObject returned false for {object_path}.")
        return object_path, False

    payload = build_catalog_create_object_envelope(
        folder_path=clean_folder,
        object_name=base_name,
        object_type=clean_type,
        description=description,
        object_text=object_text,
        username=username,
        password=password,
    )
    raw = _run_catalog_soap_required(instance_base_url, payload, "createObject", username, password)
    text = raw.decode("utf-8", errors="ignore")
    returned = find_first_text(ET.fromstring(text), "createObjectReturn")
    return returned or object_path, True


def run_catalog_upload_object_package(
    instance_base_url: str,
    object_path_without_extension: str,
    object_path_with_extension: str,
    object_type: str,
    zipped_data: bytes,
    username: str,
    password: str,
) -> tuple[str, bool]:
    existed = catalog_object_exists(instance_base_url, object_path_with_extension, username, password)
    run_catalog_delete_object(instance_base_url, object_path_with_extension, username, password)
    payload = build_catalog_upload_object_envelope(
        object_path_without_extension=object_path_without_extension,
        object_type=object_type,
        zipped_data=zipped_data,
        username=username,
        password=password,
    )
    raw = _run_catalog_soap_required(instance_base_url, payload, "uploadObject", username, password)
    text = raw.decode("utf-8", errors="ignore")
    try:
        root = ET.fromstring(text)
        returned = find_first_text(root, "uploadObjectReturn")
    except ET.ParseError:
        returned = ""
    if returned and returned.strip().lower() == "false":
        raise ReportExecutionError(f"CatalogService uploadObject returned false for {object_path_with_extension}.")
    return object_path_with_extension, not existed


def run_upload_template_for_report(
    instance_base_url: str,
    report_path: str,
    template_file: pathlib.Path,
    template_name: str,
    template_type: str,
    locale: str,
    username: str,
    password: str,
) -> str:
    data = template_file.read_bytes()
    try:
        payload = build_upload_template_for_report_envelope(
            report_path=report_path,
            template_name=template_name,
            template_type=template_type,
            locale=locale,
            template_data=data,
            username=username,
            password=password,
            update_existing=False,
        )
        _run_report_service_soap_required(instance_base_url, payload, "uploadTemplateForReport", username, password)
        return "uploaded"
    except ReportExecutionError as exc:
        fault_l = (exc.fault or str(exc)).lower()
        if "already" not in fault_l and "exist" not in fault_l and "duplicate" not in fault_l:
            raise
    payload = build_upload_template_for_report_envelope(
        report_path=report_path,
        template_name=template_name,
        template_type=template_type,
        locale=locale,
        template_data=data,
        username=username,
        password=password,
        update_existing=True,
    )
    _run_report_service_soap_required(instance_base_url, payload, "updateTemplateForReport", username, password)
    return "updated"


def extract_data_model_path_from_report_xml(report_xml: str) -> str | None:
    try:
        root = ET.fromstring(report_xml)
    except ET.ParseError:
        m = re.search(r'<dataModel[^>]*url="([^"]+\.xdm)"', report_xml, re.I)
        return m.group(1) if m else None
    for elem in root.iter():
        if elem.tag.split("}")[-1] == "dataModel":
            url = elem.attrib.get("url")
            if url:
                return url
    m = re.search(r'<dataModel[^>]*url="([^"]+\.xdm)"', report_xml, re.I)
    return m.group(1) if m else None


def resolve_report_data_model_path(
    instance_base_url: str,
    report_path: str,
    username: str,
    password: str,
) -> str | None:
    report_xml = run_catalog_get_object(
        instance_base_url=instance_base_url,
        object_path=report_path,
        username=username,
        password=password,
    )
    if not report_xml:
        return None
    return extract_data_model_path_from_report_xml(report_xml)


def _sql_without_comments(sql_text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", sql_text, flags=re.S)
    text = re.sub(r"--.*?$", " ", text, flags=re.M)
    return text


def _sql_without_literals_and_comments(sql_text: str) -> str:
    text = _sql_without_comments(sql_text)
    text = re.sub(r"'(?:''|[^'])*'", "''", text)
    text = re.sub(r'"(?:""|[^"])*"', '""', text)
    return text


def infer_bind_parameters(sql_text: str) -> list[str]:
    cleaned = _sql_without_literals_and_comments(sql_text)
    names: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(r"(?<!:):([A-Za-z][A-Za-z0-9_]*)", cleaned):
        name = match.group(1).upper()
        if name not in seen:
            seen.add(name)
            names.append(name)
    return names


def sql_probe_literal(value: str | None) -> str:
    if value is None:
        return "NULL"
    return "'" + value.replace("'", "''") + "'"


def substitute_binds_for_probe(
    sql_text: str,
    parameter_values: dict[str, list[str | None]],
) -> tuple[str, list[str]]:
    values_by_name = {name.upper(): values for name, values in parameter_values.items()}
    missing: list[str] = []
    seen_missing: set[str] = set()
    out: list[str] = []
    i = 0
    n = len(sql_text)
    in_single = False
    in_double = False
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = sql_text[i]
        nxt = sql_text[i + 1] if i + 1 < n else ""

        if in_line_comment:
            out.append(ch)
            if ch in "\r\n":
                in_line_comment = False
            i += 1
            continue

        if in_block_comment:
            out.append(ch)
            if ch == "*" and nxt == "/":
                out.append(nxt)
                i += 2
                in_block_comment = False
            else:
                i += 1
            continue

        if in_single:
            out.append(ch)
            if ch == "'" and nxt == "'":
                out.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue

        if in_double:
            out.append(ch)
            if ch == '"' and nxt == '"':
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue

        if ch == "-" and nxt == "-":
            out.extend([ch, nxt])
            i += 2
            in_line_comment = True
            continue
        if ch == "/" and nxt == "*":
            out.extend([ch, nxt])
            i += 2
            in_block_comment = True
            continue
        if ch == "'":
            out.append(ch)
            i += 1
            in_single = True
            continue
        if ch == '"':
            out.append(ch)
            i += 1
            in_double = True
            continue

        if ch == ":" and nxt and re.match(r"[A-Za-z]", nxt):
            j = i + 2
            while j < n and re.match(r"[A-Za-z0-9_]", sql_text[j]):
                j += 1
            bind_name = sql_text[i + 1 : j].upper()
            values = values_by_name.get(bind_name)
            if values:
                out.append(sql_probe_literal(values[0]))
            else:
                out.append(sql_text[i:j])
                if bind_name not in seen_missing:
                    seen_missing.add(bind_name)
                    missing.append(bind_name)
            i = j
            continue

        out.append(ch)
        i += 1

    return "".join(out), missing


def parse_catalog_parameter_specs(specs: list[str] | None, sql_text: str) -> list[tuple[str, str]]:
    labels = {name: name for name in infer_bind_parameters(sql_text)}
    for spec in specs or []:
        if "=" in spec:
            raw_name, label = spec.split("=", 1)
        elif ":" in spec:
            raw_name, label = spec.split(":", 1)
        else:
            raw_name, label = spec, spec
        name = raw_name.strip().upper()
        if not name:
            raise ValueError(f"Invalid catalog parameter spec '{spec}'.")
        labels[name] = label.strip() or name
    return [(name, labels[name]) for name in labels]


def infer_bip_output_elements(sample_xml: str | None, dataset_name: str) -> list[tuple[str, str]]:
    if not sample_xml:
        return []
    expected = re.sub(r"[^A-Za-z0-9_]", "_", dataset_name.strip() or "G_1").upper()
    try:
        root = ET.fromstring(sample_xml)
    except ET.ParseError:
        return []
    rows = [elem for elem in root.iter() if elem.tag.split("}")[-1].upper() == expected and list(elem)]
    if not rows:
        rows = _find_output_rows(root)
    if not rows:
        return []
    elements: list[tuple[str, str]] = []
    seen: set[str] = set()
    for child in list(rows[0]):
        name = re.sub(r"[^A-Za-z0-9_]", "_", child.tag.split("}")[-1]).upper()
        if not name or name in seen:
            continue
        seen.add(name)
        value = (child.text or "").strip()
        data_type = "xsd:string"
        if re.fullmatch(r"-?\d+(?:\.\d+)?", value):
            data_type = "xsd:double"
        elif re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:T.*)?", value):
            data_type = "xsd:date"
        elements.append((name, data_type))
    return elements


def build_bip_data_model_xml(
    sql_text: str,
    dataset_name: str,
    data_source: str,
    parameters: list[tuple[str, str]],
    sample_xml: str | None = None,
) -> str:
    sql = normalize_sql(sql_text)
    if "]]>" in sql:
        raise ValueError("SQL contains ']]>', which cannot be embedded in BI Publisher CDATA.")
    group_name = html.escape(dataset_name.strip() or "G_1", quote=True)
    source_dataset = "1"
    source = html.escape(data_source.strip() or "ApplicationDB_FSCM", quote=True)
    output_elements = []
    for idx, (name, data_type) in enumerate(infer_bip_output_elements(sample_xml, dataset_name), start=1):
        elem_name = html.escape(name, quote=True)
        elem_type = html.escape(data_type, quote=True)
        output_elements.append(
            f'               <element name="{elem_name}" value="{elem_name}" label="{elem_name}" '
            f'dataType="{elem_type}" breakOrder="" fieldOrder="{idx}"/>'
        )
    elements_block = "\n".join(output_elements)
    params_xml = []
    for name, label in parameters:
        p_name = html.escape(name, quote=True)
        p_label = html.escape(label, quote=True)
        params_xml.append(
            f'      <parameter name="{p_name}" dataType="xsd:string" rowPlacement="1">\n'
            f'         <input label="{p_label}"/>\n'
            f"      </parameter>"
        )
    parameter_block = "\n".join(params_xml)
    return f"""<?xml version = '1.0' encoding = 'utf-8'?>
<dataModel xmlns="http://xmlns.oracle.com/oxp/xmlp" version="2.1" xmlns:xdm="http://xmlns.oracle.com/oxp/xmlp" xmlns:xsd="http://wwww.w3.org/2001/XMLSchema" defaultDataSourceRef="Oracle BI EE">
   <dataProperties>
      <property name="include_parameters" value="true"/>
      <property name="include_null_Element" value="false"/>
      <property name="include_rowsettag" value="false"/>
      <property name="exclude_tags_for_lob" value="false"/>
      <property name="EXCLUDE_LINE_FEED_AND_CARRIAGE_RETURN_FOR_LOB" value="false"/>
      <property name="xml_tag_case" value="upper"/>
      <property name="generate_output_format" value="xml"/>
      <property name="enforce_validation_status" value="true"/>
      <property name="optimize_query_executions" value="false"/>
      <property name="enable_xml_chunks" value=""/>
      <property name="sql_monitor_report_generated" value="false"/>
   </dataProperties>
   <dataSets>
      <dataSet name="{source_dataset}" type="complex">
         <sql dataSourceRef="{source}"><![CDATA[{sql}]]></sql>
      </dataSet>
   </dataSets>
   <output rootName="DATA_DS" uniqueRowName="false">
      <nodeList name="data-structure">
         <dataStructure tagName="DATA_DS">
            <group name="{group_name}" label="{group_name}" source="{source_dataset}">
{elements_block}
            </group>
         </dataStructure>
      </nodeList>
   </output>
   <eventTriggers/>
   <lexicals/>
   <parameters>
{parameter_block}
   </parameters>
   <valueSets/>
   <bursting/>
   <validations>
      <validation>N</validation>
   </validations>
   <display>
      <layouts>
         <layout name="{source_dataset}" left="280px" top="323px"/>
         <layout name="DATA_DS" left="0px" top="34px"/>
      </layouts>
      <groupLinks/>
   </display>
</dataModel>
"""


def build_bip_report_xml(
    data_model_path: str,
    description: str,
    template_name: str | None = None,
    template_type: str = "rtf",
    template_locale: str = "en_US",
    template_output_format: str = "xlsx",
) -> str:
    model_path = html.escape(data_model_path, quote=True)
    desc = html.escape(description or "Created by Fusion Insight Hub.", quote=False)
    templates_xml = ""
    if template_name:
        label = html.escape(template_name, quote=True)
        template_ext = html.escape(template_type.strip().lower() or "rtf", quote=True)
        locale = html.escape(template_locale.strip() or "en_US", quote=True)
        output_format = html.escape(template_output_format.strip().lower() or "xlsx", quote=True)
        templates_xml = (
            f'   <templates default="{label}">\n'
            f'      <template label="{label}" url="{label}.{template_ext}" type="{template_ext}" '
            f'outputFormat="{output_format}" defaultFormat="{output_format}" locale="{locale}" '
            f'active="true" viewOnline="true"/>\n'
            f"   </templates>\n"
        )
    return f"""<?xml version = '1.0' encoding = 'utf-8'?>
<report xmlns="http://xmlns.oracle.com/oxp/xmlp" xmlns:xsd="http://wwww.w3.org/2001/XMLSchema" version="2.0" dataModel="true" useBipParameters="true" producerName="fin-financialCommon" parameterVOName="" parameterTaskFlow="" customDataControl="" cachePerUser="false" cacheSmartRefresh="false" cacheUserRefresh="false">
   <dataModel url="{model_path}"/>
   <description>{desc}</description>
   <property name="showControls" value="true"/>
   <property name="online" value="true"/>
   <property name="openLinkInNewWindow" value="true"/>
   <property name="autoRun" value="false"/>
   <property name="cacheDocument" value="false"/>
   <property name="showReportLinks" value="true"/>
   <property name="asynchronousRun" value="false"/>
   <property name="priority" value="normal"/>
   <property name="sendOutputAsUrl" value="insLevel"/>
   <property name="cacheDuration" value="0"/>
   <property name="controledByExtApp" value="false"/>
   <property name="ignoreEmailDomainRestrictions" value="false"/>
   <property name="saveXMLForRepublishing" value="true"/>
   <property name="disableMakeOutputPublic" value="false"/>
   <parameters paramPerLine="3" style="parameterLocation:in-horizontal;promptLocation:side;"/>
{templates_xml.rstrip()}
</report>
"""


def build_catalog_metadata_xml(object_path: str, display_name: str, description: str = "") -> str:
    encoded_path = urllib.parse.quote_plus(object_path)
    desc = description or ""
    return f"""<?xml version="1.0" encoding="UTF-8" standalone="yes" ?>
<metadata>
  <entries>
    <entry>
      <key><![CDATA[bip:DisplayName]]></key>
      <value><![CDATA[{display_name}]]></value>
    </entry>
    <entry>
      <key><![CDATA[DESCRIPTION]]></key>
      <value><![CDATA[{desc}]]></value>
    </entry>
    <entry>
      <key><![CDATA[propertyMap]]></key>
      <value><![CDATA[1]]></value>
    </entry>
    <entry>
      <key><![CDATA[path]]></key>
      <value><![CDATA[{encoded_path}]]></value>
    </entry>
  </entries>
</metadata>
"""


def build_catalog_security_xml(object_path: str) -> str:
    path = html.escape(object_path, quote=True)
    return f"""<?xml version = '1.0' encoding = 'UTF-8'?>
<security>
   <policy rolename="BIAuthor" roleGUID="BIAuthor" roleDisplayName="BI Author Role">
      <folderPermission>
         <allow path="{path}" recursive="false" permissions="oracle.bi.publisher.fullControl,;&#x9; "/>
      </folderPermission>
   </policy>
   <policy rolename="BIAdministrator" roleGUID="BIAdministrator" roleDisplayName="BI Administrator Role">
      <folderPermission>
         <allow path="{path}" recursive="false" permissions="oracle.bi.publisher.fullControl,;&#x9; "/>
      </folderPermission>
   </policy>
   <policy rolename="BIConsumer" roleGUID="BIConsumer" roleDisplayName="BI Consumer Role">
      <folderPermission>
         <allow path="{path}" recursive="false" permissions="oracle.bi.publisher.read,;&#x9; oracle.bi.publisher.traverse,;&#x9; "/>
      </folderPermission>
   </policy>
</security>
"""


def build_data_model_sample_xml(dataset_name: str, parameters: list[tuple[str, str]]) -> str:
    dataset = re.sub(r"[^A-Za-z0-9_]", "_", dataset_name.strip() or "G_1").upper()
    param_nodes = "".join(f"<{name}/>" for name, _label in parameters if re.match(r"^[A-Za-z][A-Za-z0-9_]*$", name))
    return (
        "<?xml version = '1.0' encoding = 'utf-8'?>\n"
        "<!--Generated by Fusion Insight Hub package builder-->\n"
        f"<DATA_DS>{param_nodes}\n"
        f"<{dataset}/>\n"
        "</DATA_DS>\n"
    )


def build_data_model_sample_xml_from_output(
    dataset_name: str,
    parameters: list[tuple[str, str]],
    output_xml: str,
) -> str:
    dataset = re.sub(r"[^A-Za-z0-9_]", "_", dataset_name.strip() or "G_1").upper()
    root = ET.fromstring(output_xml)
    rows = _find_output_rows(root)
    if not rows:
        return build_data_model_sample_xml(dataset_name, parameters)
    param_nodes = "".join(f"<{name}/>" for name, _label in parameters if re.match(r"^[A-Za-z][A-Za-z0-9_]*$", name))
    lines = [
        "<?xml version = '1.0' encoding = 'utf-8'?>",
        "<!--Generated by Fusion Insight Hub package builder-->",
        f"<DATA_DS>{param_nodes}",
    ]
    for row in rows[:5]:
        lines.append(f"<{dataset}>")
        for child in list(row):
            tag = re.sub(r"[^A-Za-z0-9_]", "_", child.tag.split("}")[-1]).upper()
            lines.append(f"<{tag}>{html.escape(child.text or '')}</{tag}>")
        lines.append(f"</{dataset}>")
    lines.append("</DATA_DS>")
    return "\n".join(lines) + "\n"


def build_default_xdo_cfg() -> str:
    return """<config version="1.0.0" xmlns="http://xmlns.oracle.com/oxp/config/">
<properties>
   <property name="xdk-secure-io-mode">true</property>
</properties>
<fonts/>
</config>
"""


def build_placeholder_png() -> bytes:
    return base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAFgwJ/lVq7xQAAAABJRU5ErkJggg=="
    )


def build_zip_package(files: dict[str, bytes | str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            payload = data.encode("utf-8") if isinstance(data, str) else data
            zf.writestr(name, payload)
    return buffer.getvalue()


def build_data_model_xdmz_package(
    data_model_xml: str,
    object_path: str,
    display_name: str,
    description: str,
    dataset_name: str,
    parameters: list[tuple[str, str]],
    sample_xml: str | None = None,
) -> bytes:
    return build_zip_package(
        {
            "_datamodel.xdm": data_model_xml,
            "sample.xml": sample_xml or build_data_model_sample_xml(dataset_name, parameters),
            "~metadata.meta": build_catalog_metadata_xml(object_path, display_name, description),
            "~security.sec": build_catalog_security_xml(object_path),
        }
    )


def build_report_xdoz_package(
    report_xml: str,
    object_path: str,
    display_name: str,
    description: str,
    *,
    template_file: pathlib.Path | None,
    template_name: str | None,
    template_type: str,
    template_locale: str,
) -> bytes:
    files: dict[str, bytes | str] = {
        "_report.xdo": report_xml,
        "xdo.cfg": build_default_xdo_cfg(),
        "~metadata.meta": build_catalog_metadata_xml(object_path, display_name, description),
        "~security.sec": build_catalog_security_xml(object_path),
    }
    if template_file is not None and template_name:
        template_ext = template_type.strip().lower().lstrip(".") or "rtf"
        template_stem = template_name.strip()
        base_template_name = f"{template_stem}.{template_ext}"
        localized_template_name = f"{template_stem}_{template_locale.strip() or 'en_US'}.{template_ext}"
        template_data = template_file.read_bytes()
        files[base_template_name] = template_data
        files[localized_template_name] = template_data
        if template_ext == "rtf":
            files[f"{base_template_name}.png"] = build_placeholder_png()
    return build_zip_package(files)


def extract_dataset_sql_from_xdm(xdm_xml: str) -> list[tuple[str, str]]:
    datasets: list[tuple[str, str]] = []
    try:
        root = ET.fromstring(xdm_xml)
        for elem in root.iter():
            if elem.tag.split("}")[-1] == "dataSet":
                name = elem.attrib.get("name", "UNKNOWN")
                sql_text = ""
                for child in elem.iter():
                    if child.tag.split("}")[-1] == "sql":
                        sql_text = (child.text or "").strip()
                        break
                datasets.append((name, sql_text))
        if datasets:
            return datasets
    except ET.ParseError:
        pass
    return _extract_dataset_blocks(xdm_xml)


def fetch_report_definition_xml(
    endpoint: str,
    report_path: str,
    soap_version: str,
    include_credentials_in_body: bool,
    username: str,
    password: str,
) -> str | None:
    # Fallback path kept for compatibility; preferred path is CatalogService getObject.
    payload = build_get_report_definition_envelope(
        report_path=report_path,
        soap_version=soap_version,
        include_credentials_in_body=include_credentials_in_body,
        username=username,
        password=password,
    )
    try:
        raw = run_report(endpoint, payload, soap_version, username, password)
    except Exception:
        return None
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return None
    text = find_first_text(root, "reportData")
    if not text:
        text = find_first_text(root, "reportDefinition")
    if not text:
        return None
    try:
        decoded = base64.b64decode(text.encode("utf-8"), validate=False)
        return decoded.decode("utf-8", errors="ignore")
    except Exception:
        return text


def detect_problem_dataset_from_definition(report_xml: str) -> list[str]:
    hints: list[str] = []
    for tag in ("sqlStatement", "dataSet", "dataModel", "query"):
        if f"<{tag}" in report_xml or f":{tag}" in report_xml:
            hints.append(f"Found element '{tag}' in report definition.")
    return hints


def _extract_dataset_blocks(report_xml: str) -> list[tuple[str, str]]:
    blocks: list[tuple[str, str]] = []
    text = html.unescape(report_xml)
    pat = re.compile(
        r"<[^>]*dataSet\b[^>]*(?:name|id)\s*=\s*['\"]([^'\"]+)['\"][^>]*>(.*?)</[^>]*dataSet>",
        re.I | re.S,
    )
    for m in pat.finditer(text):
        name = m.group(1).strip()
        body = m.group(2)
        sql_chunks = re.findall(r"<[^>]*(?:sql|sqlStatement)\b[^>]*>(.*?)</[^>]*(?:sql|sqlStatement)>", body, re.I | re.S)
        sql_text = "\n".join(html.unescape(x).strip() for x in sql_chunks if x and x.strip())
        if not sql_text:
            # fallback: any SELECT-looking block
            select_hits = re.findall(r"(select\b.*?)(?:(?:</)|$)", body, re.I | re.S)
            sql_text = "\n".join(x.strip() for x in select_hits if x.strip())
        blocks.append((name, sql_text))
    return blocks


def _probe_dataset_sql(name: str, sql_text: str, provided_params: set[str]) -> DatasetProbeResult:
    scalar_subqueries = len(re.findall(r"\(\s*select\b", sql_text or "", re.I))
    refs = sorted(set(x.upper() for x in re.findall(r":([A-Za-z_][A-Za-z0-9_]*)", sql_text or "")))
    notes: list[str] = []
    missing = [p for p in refs if p not in provided_params]
    if missing:
        notes.append(f"Missing params: {', '.join(missing)}")
    if scalar_subqueries > 0:
        notes.append(f"Contains {scalar_subqueries} scalar subquery pattern(s)")
    if re.search(r"\bexists\s*\(", sql_text or "", re.I):
        notes.append("Contains EXISTS filter(s)")
    if not notes:
        notes.append("No obvious risk signal found")
    return DatasetProbeResult(name=name, scalar_subqueries=scalar_subqueries, param_refs=refs, notes=notes)


def run_dataset_probe(
    fault_text: str,
    report_xml: str | None,
    parameter_values: dict[str, list[str | None]],
) -> None:
    print("")
    print("Dataset Probe")
    print("-------------")
    if not report_xml:
        print("Could not read report definition. Dataset-level probe unavailable.")
        return
    blocks = _extract_dataset_blocks(report_xml)
    if not blocks:
        print("No dataset SQL blocks could be extracted from report definition.")
        return
    provided_params = {k.upper() for k in parameter_values.keys()}
    probes = [_probe_dataset_sql(name, sql, provided_params) for name, sql in blocks]
    fault_l = (fault_text or "").lower()
    if "ora-01427" in fault_l or "single-row subquery returns more than one row" in fault_l:
        probes.sort(key=lambda p: (p.scalar_subqueries, p.name), reverse=True)
    else:
        probes.sort(key=lambda p: p.name)
    for p in probes:
        print(f"- Dataset: {p.name}")
        print(f"  Scalar subqueries: {p.scalar_subqueries}")
        if p.param_refs:
            print(f"  Param refs: {', '.join(p.param_refs)}")
        for n in p.notes:
            print(f"  Note: {n}")
    print("")
    print("Probe Recommendation:")
    if "ora-01427" in fault_l:
        print("- Prioritize datasets above with scalar subquery patterns; enforce single-row logic (MAX/MIN/FETCH FIRST 1).")
    else:
        print("- Start with datasets that show missing params or complex EXISTS/subquery patterns.")


def extract_scalar_subquery_blocks(sql_text: str, limit: int = 3) -> list[tuple[str, str | None]]:
    blocks: list[tuple[str, str | None]] = []
    if not sql_text:
        return blocks
    # Prefer true scalar projections: (SELECT ... ) AS ALIAS
    pat = re.compile(r"(\(\s*SELECT\b.*?\))\s+AS\s+([A-Za-z_][A-Za-z0-9_]*)", re.I | re.S)
    for m in pat.finditer(sql_text):
        subq = m.group(1).strip()
        alias = m.group(2)
        # Guard against very large non-scalar captures (e.g. CTE blocks).
        if len(subq) > 3000:
            continue
        # Keep only true scalar subqueries (single SELECT block).
        if len(re.findall(r"\bselect\b", subq, re.I)) != 1:
            continue
        blocks.append((subq, alias))
        if len(blocks) >= limit:
            break
    return blocks


def suggest_fixed_scalar_subquery(subq: str) -> str:
    q = " ".join(subq.split())
    # Keep existing FROM/WHERE but force deterministic single row.
    # This is intentionally conservative and compatible with Fusion SQL patterns.
    fixed = q
    fixed = re.sub(r"^\(\s*select\s+", "(SELECT MAX(", fixed, flags=re.I)
    fixed = re.sub(r"\s+from\s+", ") FROM ", fixed, count=1, flags=re.I)
    if fixed == q:
        fixed = (
            "(SELECT MAX(target_column) FROM (\n"
            f"  {q[1:-1]}\n"
            ") src)"
        )
    return fixed


REVIEW_FUNCTIONS = (
    "TRUNC",
    "NVL",
    "COALESCE",
    "UPPER",
    "LOWER",
    "TO_CHAR",
    "TO_DATE",
    "SUBSTR",
    "CAST",
)

HCM_DATE_TRACKED_TABLES = {
    "PER_ALL_PEOPLE_F",
    "PER_PERSON_NAMES_F",
    "PER_ALL_ASSIGNMENTS_M",
    "PER_ASSIGNMENT_SUPERVISORS_F",
    "HR_ORGANIZATION_UNITS_F_TL",
    "HR_ALL_ORGANIZATION_UNITS_F",
    "HR_ALL_POSITIONS_F",
    "PER_JOBS_F",
    "PER_GRADES_F",
}

SQL_REVIEW_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _review_text(sql_text: str) -> str:
    return _sql_without_literals_and_comments(sql_text or "").upper()


def _is_sql_identifier(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z][A-Za-z0-9_$#]*", value or ""))


def _table_leaf_name(table_name: str) -> str:
    return table_name.split(".")[-1].strip().upper()


def _sql_literal_list(values: set[str]) -> str:
    clean = sorted({v.upper() for v in values if _is_sql_identifier(v)})
    return ", ".join("'" + v.replace("'", "''") + "'" for v in clean)


def _extract_table_aliases(sql_text: str) -> dict[str, str]:
    cleaned = _sql_without_literals_and_comments(sql_text or "")
    aliases: dict[str, str] = {}
    stop_words = {
        "WHERE",
        "JOIN",
        "LEFT",
        "RIGHT",
        "FULL",
        "INNER",
        "OUTER",
        "CROSS",
        "ON",
        "GROUP",
        "ORDER",
        "HAVING",
        "FETCH",
        "CONNECT",
        "START",
        "UNION",
        "MINUS",
        "INTERSECT",
    }
    pat = re.compile(
        r"\b(?:FROM|JOIN)\s+([A-Za-z][A-Za-z0-9_$#]*(?:\.[A-Za-z][A-Za-z0-9_$#]*)?)"
        r"(?:\s+(?:AS\s+)?([A-Za-z][A-Za-z0-9_$#]*))?",
        re.I,
    )
    for match in pat.finditer(cleaned):
        table_token = match.group(1)
        alias_token = match.group(2)
        table_name = _table_leaf_name(table_token)
        if table_name.upper() in {"SELECT", "WITH"}:
            continue
        alias = (alias_token or table_name).upper()
        if alias in stop_words:
            alias = table_name
        aliases[alias] = table_name

    from_idx = _find_keyword_top_level(cleaned, "from")
    if from_idx >= 0:
        tail_idx = -1
        for marker in ("where", "group by", "having", "order by", "fetch", "offset", "union", "minus", "intersect"):
            idx = _find_keyword_top_level(cleaned, marker, start=from_idx + 4)
            if idx >= 0 and (tail_idx < 0 or idx < tail_idx):
                tail_idx = idx
        from_clause = cleaned[from_idx + 4 : tail_idx if tail_idx >= 0 else len(cleaned)]
        comma_pat = re.compile(
            r"(?:^|,)\s*([A-Za-z][A-Za-z0-9_$#]*(?:\.[A-Za-z][A-Za-z0-9_$#]*)?)"
            r"(?:\s+(?:AS\s+)?([A-Za-z][A-Za-z0-9_$#]*))?",
            re.I,
        )
        for match in comma_pat.finditer(from_clause):
            table_token = match.group(1)
            alias_token = match.group(2)
            table_name = _table_leaf_name(table_token)
            alias = (alias_token or table_name).upper()
            if alias in stop_words:
                alias = table_name
            aliases[alias] = table_name
    return aliases


def _extract_alias_column_refs(sql_text: str, aliases: dict[str, str]) -> dict[str, set[str]]:
    refs: dict[str, set[str]] = {alias: set() for alias in aliases}
    for match in re.finditer(r"\b([A-Za-z][A-Za-z0-9_$#]*)\.([A-Za-z][A-Za-z0-9_$#]*)\b", sql_text or "", re.I):
        alias = match.group(1).upper()
        col = match.group(2).upper()
        if alias in aliases:
            refs.setdefault(alias, set()).add(col)
    return refs


def _extract_predicate_sql(sql_text: str) -> str:
    sql = sql_text or ""
    chunks: list[str] = []
    where_idx = _find_keyword_top_level(sql, "where")
    if where_idx >= 0:
        tail_idx = -1
        for marker in ("group by", "having", "order by", "fetch", "offset", "union", "minus", "intersect"):
            idx = _find_keyword_top_level(sql, marker, start=where_idx + 5)
            if idx >= 0 and (tail_idx < 0 or idx < tail_idx):
                tail_idx = idx
        chunks.append(sql[where_idx : tail_idx if tail_idx >= 0 else len(sql)])

    cleaned = _sql_without_literals_and_comments(sql)
    on_pat = re.compile(
        r"\bON\b(.*?)(?=\b(?:LEFT|RIGHT|FULL|INNER|OUTER|CROSS)?\s*JOIN\b|\bWHERE\b|\bGROUP\s+BY\b|\bORDER\s+BY\b|\bHAVING\b|$)",
        re.I | re.S,
    )
    chunks.extend(m.group(1) for m in on_pat.finditer(cleaned))
    return "\n".join(chunks)


def _metadata_query_rows(
    sql_query: str,
    endpoint: str,
    report_path: str,
    sql_parameter_name: str,
    soap_version: str,
    include_credentials_in_body: bool,
    username: str,
    password: str,
) -> list[dict[str, str]]:
    xml = execute_bip_sql(
        sql_query,
        endpoint,
        report_path,
        sql_parameter_name,
        soap_version,
        include_credentials_in_body,
        username,
        password,
    )
    return _xml_rows_as_dicts(xml)


def load_sql_review_metadata(
    table_names: set[str],
    endpoint: str,
    report_path: str,
    sql_parameter_name: str,
    soap_version: str,
    include_credentials_in_body: bool,
    username: str,
    password: str,
) -> tuple[dict[str, object], str]:
    names_sql = _sql_literal_list(table_names)
    metadata: dict[str, object] = {
        "tables": set(),
        "columns": {},
        "indexed_columns": {},
    }
    if not names_sql:
        return metadata, "No table references were detected for metadata checks."
    try:
        table_rows = _metadata_query_rows(
            f"SELECT table_name FROM all_tables WHERE table_name IN ({names_sql})",
            endpoint,
            report_path,
            sql_parameter_name,
            soap_version,
            include_credentials_in_body,
            username,
            password,
        )
        metadata["tables"] = {r.get("TABLE_NAME", "").upper() for r in table_rows if r.get("TABLE_NAME")}

        column_rows = _metadata_query_rows(
            "SELECT table_name, column_name FROM all_tab_columns "
            f"WHERE table_name IN ({names_sql})",
            endpoint,
            report_path,
            sql_parameter_name,
            soap_version,
            include_credentials_in_body,
            username,
            password,
        )
        columns: dict[str, set[str]] = {}
        for row in column_rows:
            table = row.get("TABLE_NAME", "").upper()
            column = row.get("COLUMN_NAME", "").upper()
            if table and column:
                columns.setdefault(table, set()).add(column)
        metadata["columns"] = columns

        index_rows = _metadata_query_rows(
            "SELECT table_name, column_name, index_name, column_position FROM all_ind_columns "
            f"WHERE table_name IN ({names_sql})",
            endpoint,
            report_path,
            sql_parameter_name,
            soap_version,
            include_credentials_in_body,
            username,
            password,
        )
        indexed: dict[tuple[str, str], list[str]] = {}
        for row in index_rows:
            table = row.get("TABLE_NAME", "").upper()
            column = row.get("COLUMN_NAME", "").upper()
            index_name = row.get("INDEX_NAME", "").upper()
            position = row.get("COLUMN_POSITION", "")
            if table and column:
                label = f"{index_name}:{position}" if index_name else position
                indexed.setdefault((table, column), []).append(label)
        metadata["indexed_columns"] = indexed
        return metadata, "Metadata checks used ALL_TABLES, ALL_TAB_COLUMNS, and ALL_IND_COLUMNS."
    except Exception as exc:
        return metadata, f"Metadata checks unavailable: {exc}"


def _add_sql_validation_review(
    findings: list[SQLReviewFinding],
    dataset: str,
    sql_text: str,
    parameter_values: dict[str, list[str | None]],
    endpoint: str,
    report_path: str,
    sql_parameter_name: str,
    soap_version: str,
    include_credentials_in_body: bool,
    username: str,
    password: str,
) -> SQLValidationReviewResult:
    validation_sql, missing = substitute_binds_for_probe(sql_text, parameter_values)
    if missing:
        findings.append(
            SQLReviewFinding(
                "MEDIUM",
                dataset,
                "SQL validation",
                "Runtime parse validation was skipped because sample values are missing for "
                + ", ".join(f":{name}" for name in missing)
                + ".",
                "Pass sample values with --param or --params-json so the zero-row validation can resolve binds.",
            )
        )
        return SQLValidationReviewResult("SKIPPED", missing_params=missing)
    validation_error = validate_sql_with_probe(
        endpoint=endpoint,
        report_path=report_path,
        sql_parameter_name=sql_parameter_name,
        sql_text=validation_sql,
        soap_version=soap_version,
        include_credentials_in_body=include_credentials_in_body,
        username=username,
        password=password,
    )
    if validation_error:
        findings.append(
            SQLReviewFinding(
                "CRITICAL",
                dataset,
                "SQL validation",
                f"Oracle rejected the SQL during zero-row validation: {validation_error}",
                "Fix syntax, table/column names, joins, and parameter types before deployment.",
            )
        )
        return SQLValidationReviewResult("FAILED", error=validation_error)
    return SQLValidationReviewResult("PASSED")


def review_dataset_sql(
    dataset: str,
    sql_text: str,
    metadata: dict[str, object],
    metadata_status: str,
    validation_status: str = "",
) -> list[SQLReviewFinding]:
    findings: list[SQLReviewFinding] = []
    aliases = _extract_table_aliases(sql_text)
    alias_refs = _extract_alias_column_refs(sql_text, aliases)
    cleaned_upper = _review_text(sql_text)
    sql_with_literals_upper = _sql_without_comments(sql_text or "").upper()
    existing_tables = metadata.get("tables", set())
    columns_by_table = metadata.get("columns", {})
    indexed_columns = metadata.get("indexed_columns", {})

    if not aliases:
        findings.append(
            SQLReviewFinding(
                "LOW",
                dataset,
                "SQL shape",
                "No table aliases could be detected from FROM/JOIN clauses.",
                "Use explicit table aliases to make review, tuning, and maintenance easier.",
            )
        )

    if isinstance(existing_tables, set) and existing_tables:
        for alias, table in aliases.items():
            if table not in existing_tables:
                findings.append(
                    SQLReviewFinding(
                        "HIGH",
                        dataset,
                        "Table metadata",
                        f"Table {table} referenced by alias {alias} was not found in ALL_TABLES for this user.",
                        "Confirm the table name, synonym visibility, and reporting role access.",
                    )
                )

    if validation_status != "PASSED" and isinstance(columns_by_table, dict) and columns_by_table:
        for alias, refs in alias_refs.items():
            table = aliases.get(alias)
            table_columns = columns_by_table.get(table, set()) if table else set()
            for col in sorted(refs):
                if table_columns and col not in table_columns:
                    findings.append(
                        SQLReviewFinding(
                            "HIGH",
                            dataset,
                            "Column metadata",
                            f"{alias}.{col} does not appear in ALL_TAB_COLUMNS for {table}.",
                            "Correct the column name or alias before report deployment.",
                        )
                    )

    predicate_sql = _extract_predicate_sql(sql_text)
    function_pat = re.compile(
        r"\b(" + "|".join(REVIEW_FUNCTIONS) + r")\s*\(\s*([A-Za-z][A-Za-z0-9_$#]*)\.([A-Za-z][A-Za-z0-9_$#]*)",
        re.I,
    )
    for func, alias, column in function_pat.findall(predicate_sql):
        alias_u = alias.upper()
        column_u = column.upper()
        table = aliases.get(alias_u)
        index_hits = []
        if table and isinstance(indexed_columns, dict):
            index_hits = indexed_columns.get((table, column_u), [])
        severity = "HIGH" if index_hits else "MEDIUM"
        index_note = f" Indexed by {', '.join(index_hits)}." if index_hits else ""
        findings.append(
            SQLReviewFinding(
                severity,
                dataset,
                "Index usability",
                f"{func.upper()} is applied to {alias_u}.{column_u}.{index_note}",
                "Avoid functions on indexed columns in WHERE/JOIN predicates; rewrite to preserve raw column comparison or use a function-based index if approved.",
            )
        )

    scalar_blocks = extract_scalar_subquery_blocks(sql_text, limit=20)
    if re.search(r"\(\s*SELECT\b", sql_text or "", re.I) and not scalar_blocks:
        findings.append(
            SQLReviewFinding(
                "MEDIUM",
                dataset,
                "Scalar subquery",
                "Subquery pattern detected; automated extraction could not isolate each scalar expression.",
                "Review each subquery for uniqueness, deterministic filters, and row-count behavior.",
            )
        )
    for frag, alias in scalar_blocks:
        frag_u = _review_text(frag)
        label = alias or "scalar subquery"
        has_aggregate = bool(re.search(r"\b(MAX|MIN|COUNT|SUM|AVG)\s*\(", frag_u))
        has_row_limit = bool(re.search(r"\b(FETCH\s+FIRST\s+1\s+ROW|ROWNUM\s*(=|<=)\s*1)\b", frag_u))
        if "ROWNUM" in frag_u:
            findings.append(
                SQLReviewFinding(
                    "MEDIUM",
                    dataset,
                    "Scalar subquery",
                    f"{label} uses ROWNUM to force a single row.",
                    "ROWNUM prevents ORA-01427 but can return arbitrary data; prefer a unique predicate, aggregate, or deterministic ORDER BY with FETCH FIRST 1 ROW ONLY.",
                )
            )
        elif not has_aggregate and not has_row_limit:
            findings.append(
                SQLReviewFinding(
                    "HIGH",
                    dataset,
                    "Scalar subquery",
                    f"{label} may return more than one row.",
                    "Guarantee one row using a unique key predicate, join rewrite, aggregate such as MAX/MIN, or deterministic FETCH FIRST 1 ROW ONLY.",
                )
            )

    if re.search(r"\bEXISTS\s*\(", cleaned_upper) and re.search(r"\bROWNUM\s*=\s*1\b", cleaned_upper):
        findings.append(
            SQLReviewFinding(
                "LOW",
                dataset,
                "EXISTS predicate",
                "EXISTS block includes ROWNUM = 1.",
                "ROWNUM is usually redundant inside EXISTS; verify the join predicates and remove it unless there is a documented reason.",
            )
        )

    if "FND_LOOKUP_VALUES" in {t for t in aliases.values()} or "FND_LOOKUP_VALUES" in cleaned_upper:
        enabled_flag_pat = (
            r"\b(?:[A-Z][A-Z0-9_$#]*\.)?ENABLED_FLAG\s*=\s*'Y'"
            r"|"
            r"'Y'\s*=\s*(?:[A-Z][A-Z0-9_$#]*\.)?ENABLED_FLAG\b"
        )
        if not re.search(enabled_flag_pat, sql_with_literals_upper):
            findings.append(
                SQLReviewFinding(
                    "HIGH",
                    dataset,
                    "Lookup validation",
                    "FND_LOOKUP_VALUES is used without ENABLED_FLAG = 'Y'.",
                    "Filter active lookup rows with ENABLED_FLAG = 'Y'.",
                )
            )
        if "START_DATE_ACTIVE" not in cleaned_upper or "END_DATE_ACTIVE" not in cleaned_upper:
            findings.append(
                SQLReviewFinding(
                    "MEDIUM",
                    dataset,
                    "Lookup validation",
                    "FND_LOOKUP_VALUES is used without a clear active-date filter.",
                    "Apply START_DATE_ACTIVE / END_DATE_ACTIVE logic so expired or future lookup values are excluded.",
                )
            )
        if "LANGUAGE" not in cleaned_upper:
            findings.append(
                SQLReviewFinding(
                    "MEDIUM",
                    dataset,
                    "Lookup validation",
                    "FND_LOOKUP_VALUES is used without a LANGUAGE predicate.",
                    "Filter lookup meaning/description rows by LANGUAGE, commonly USERENV('LANG') or the report language requirement.",
                )
            )

    for alias, table in aliases.items():
        table_columns = columns_by_table.get(table, set()) if isinstance(columns_by_table, dict) else set()
        is_effective_dated = table in HCM_DATE_TRACKED_TABLES or (
            table_columns and {"EFFECTIVE_START_DATE", "EFFECTIVE_END_DATE"}.issubset(table_columns)
        ) or (
            table.startswith(("PER_", "HR_", "CMP_"))
            and (table.endswith("_F") or table.endswith("_M") or "_F_" in table)
        )
        if not is_effective_dated:
            continue
        alias_start = f"{alias}.EFFECTIVE_START_DATE"
        alias_end = f"{alias}.EFFECTIVE_END_DATE"
        table_start = f"{table}.EFFECTIVE_START_DATE"
        table_end = f"{table}.EFFECTIVE_END_DATE"
        if (
            alias_start not in cleaned_upper
            or alias_end not in cleaned_upper
        ) and (
            table_start not in cleaned_upper
            or table_end not in cleaned_upper
        ):
            findings.append(
                SQLReviewFinding(
                    "HIGH",
                    dataset,
                    "HCM effective dating",
                    f"{table} appears date-effective but no complete effective-start/effective-end predicate was found for alias {alias}.",
                    "Add an as-of-date condition such as :P_AS_OF_DATE BETWEEN alias.EFFECTIVE_START_DATE AND alias.EFFECTIVE_END_DATE.",
                )
            )

    if "Metadata checks unavailable:" in metadata_status and any(aliases.values()):
        findings.append(
            SQLReviewFinding(
                "INFO",
                dataset,
                "Metadata coverage",
                metadata_status,
                "Grant access to ALL_* dictionary views through the reporting path, or review metadata manually.",
            )
        )

    return findings


def print_sql_static_review(
    scope: str,
    data_model_path: str | None,
    datasets: list[tuple[str, str]],
    findings: list[SQLReviewFinding],
    metadata_status: str,
    validation_results: dict[str, SQLValidationReviewResult],
) -> None:
    findings = sorted(findings, key=lambda f: (SQL_REVIEW_SEVERITY_ORDER.get(f.severity, 9), f.dataset, f.rule))
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    actionable = [f for f in findings if f.rule not in {"Column metadata", "Table metadata", "Metadata coverage"}]
    validation_counts: dict[str, int] = {}
    for result in validation_results.values():
        validation_counts[result.status] = validation_counts.get(result.status, 0) + 1

    print("SQL Static Code Review")
    print("----------------------")
    print(f"Scope          : {scope}")
    if data_model_path:
        print(f"Data Model Path: {data_model_path}")
    print(f"Datasets       : {len(datasets)}")
    print(f"Metadata       : {metadata_status}")
    if validation_counts:
        print(
            "SQL Validation : "
            + ", ".join(f"{k}={validation_counts[k]}" for k in ("PASSED", "FAILED", "SKIPPED") if k in validation_counts)
        )
    if counts:
        print(
            "Findings       : "
            + ", ".join(f"{sev}={counts[sev]}" for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") if sev in counts)
        )
    else:
        print("Findings       : 0")

    print("")
    if not findings:
        print("No static review findings were detected by the configured checks.")
        return

    print("Executive Summary")
    print("-----------------")
    if any(f.severity == "CRITICAL" for f in findings):
        print("- Critical SQL validation issue found. Fix parse/runtime validation failures before deployment.")
    elif any(f.severity == "HIGH" for f in actionable):
        print("- High-priority SQL review findings were detected. Review scalar subqueries and predicate/index risks first.")
    elif actionable:
        print("- No critical findings detected; medium/low review observations remain for tuning and maintainability.")
    else:
        print("- No high-signal functional or performance findings detected by the configured checks.")
    if any(f.rule == "Scalar subquery" for f in findings):
        datasets_with_scalar = sorted({f.dataset for f in findings if f.rule == "Scalar subquery"})
        print("- Scalar/subquery review needed in: " + ", ".join(datasets_with_scalar[:8]) + (" ..." if len(datasets_with_scalar) > 8 else ""))
    if any(f.rule == "Index usability" for f in findings):
        datasets_with_index = sorted({f.dataset for f in findings if f.rule == "Index usability"})
        print("- Predicate functions may affect index usage in: " + ", ".join(datasets_with_index[:8]) + (" ..." if len(datasets_with_index) > 8 else ""))
    if any(f.rule in {"Column metadata", "Table metadata"} for f in findings):
        print("- Metadata warnings are shown only when SQL validation did not prove the dataset parses successfully.")

    top_findings = [f for f in actionable if f.severity in {"CRITICAL", "HIGH", "MEDIUM"}]
    if top_findings:
        print("")
        print("Top Observations")
        print("----------------")
        for idx, f in enumerate(top_findings[:10], start=1):
            print(f"{idx}. [{f.severity}] {f.dataset} - {f.rule}: {f.finding}")
            print(f"   Recommendation: {f.recommendation}")

    print("")
    print("Detailed Findings")
    print("-----------------")
    print("| Severity | Dataset | Rule | Finding | Recommendation |")
    print("|---|---|---|---|---|")
    for f in findings:
        vals = [f.severity, f.dataset, f.rule, f.finding, f.recommendation]
        safe_vals = [v.replace("|", "\\|").replace("\n", " ") for v in vals]
        print("| " + " | ".join(safe_vals) + " |")


def run_sql_static_review(
    scope: str,
    data_model_path: str | None,
    datasets: list[tuple[str, str]],
    parameter_values: dict[str, list[str | None]],
    endpoint: str,
    report_path: str,
    sql_parameter_name: str,
    soap_version: str,
    include_credentials_in_body: bool,
    username: str,
    password: str,
) -> None:
    all_tables: set[str] = set()
    for _, sql_text in datasets:
        all_tables.update(_extract_table_aliases(sql_text).values())
    metadata, metadata_status = load_sql_review_metadata(
        all_tables,
        endpoint,
        report_path,
        sql_parameter_name,
        soap_version,
        include_credentials_in_body,
        username,
        password,
    )

    findings: list[SQLReviewFinding] = []
    validation_results: dict[str, SQLValidationReviewResult] = {}
    for name, sql_text in datasets:
        if not sql_text.strip():
            findings.append(
                SQLReviewFinding(
                    "HIGH",
                    name,
                    "Dataset SQL",
                    "Dataset SQL is empty or could not be extracted.",
                    "Open the BI Publisher data model and confirm the SQL dataset definition.",
                )
            )
            validation_results[name] = SQLValidationReviewResult("SKIPPED")
            continue
        validation_result = _add_sql_validation_review(
            findings,
            name,
            sql_text,
            parameter_values,
            endpoint,
            report_path,
            sql_parameter_name,
            soap_version,
            include_credentials_in_body,
            username,
            password,
        )
        validation_results[name] = validation_result
        findings.extend(review_dataset_sql(name, sql_text, metadata, metadata_status, validation_result.status))

    print_sql_static_review(scope, data_model_path, datasets, findings, metadata_status, validation_results)


def analyze_report_failure(
    fault_text: str,
    report_path: str,
    parameter_values: dict[str, list[str | None]],
    instance_base_url: str,
    endpoint: str,
    soap_version: str,
    include_credentials_in_body: bool,
    username: str,
    password: str,
) -> str | None:
    report_xml = run_catalog_get_object(
        instance_base_url=instance_base_url,
        object_path=report_path,
        username=username,
        password=password,
    )
    data_model_path = extract_data_model_path_from_report_xml(report_xml) if report_xml else None
    xdm_xml = (
        run_catalog_get_object(
            instance_base_url=instance_base_url,
            object_path=data_model_path,
            username=username,
            password=password,
        )
        if data_model_path
        else None
    )
    datasets = extract_dataset_sql_from_xdm(xdm_xml) if xdm_xml else []

    fault_l = (fault_text or "").lower()
    issue = "Unable to map error to a single category."
    fix = "Re-run report with minimal parameter set and inspect data-model datasets one by one."
    prevent = "Add dataset-level validation tests for common and edge-case parameter values."
    best_practice = "Use strongly typed parameters and enforce deterministic SQL for scalar subqueries."
    causing_value = "Could not be identified automatically."

    if parameter_values:
        vals = []
        for k, arr in parameter_values.items():
            rendered = ",".join("(NULL)" if v is None else v for v in arr)
            vals.append(f"{k}={rendered}")
        causing_value = "; ".join(vals)

    if "ora-01427" in fault_l or "single-row subquery returns more than one row" in fault_l:
        issue = "A scalar subquery in one dataset returned multiple rows."
        fix = (
            "In failing dataset SQL, enforce single-row result using MAX/MIN, "
            "FETCH FIRST 1 ROW ONLY, or tighter join/filter predicates."
        )
        prevent = "Avoid scalar subqueries unless uniqueness is guaranteed by keys/constraints."
        best_practice = "Prefer joins + aggregation over scalar subqueries for multi-row source data."
    elif "not all variables bound" in fault_l or "ora-01008" in fault_l:
        issue = "Required data-model/report parameters are missing or not bound."
        fix = "Pass all required parameter names exactly as defined in BI data model."
        prevent = "Validate incoming parameter map before report execution."
        best_practice = "Keep parameter naming centralized and enforce required/optional schema."
    elif "invalid identifier" in fault_l or "ora-00904" in fault_l:
        issue = "Dataset SQL references an invalid column/table identifier."
        fix = "Correct alias/column names in dataset SQL and revalidate against target schema."
        prevent = "Run schema-compatibility checks before deployment."
        best_practice = "Use explicit aliases and code review for every dataset query change."
    elif "http 500" in fault_l:
        issue = (
            "A dataset query path is failing at runtime for the supplied parameter scope; "
            "this commonly indicates multi-row scalar subquery or parameter-type mismatch."
        )
        fix = (
            "Identify failing dataset SQL and enforce deterministic scalar logic "
            "(MAX/MIN/FETCH FIRST 1 ROW ONLY) and explicit parameter handling for NULL/ALL."
        )
        prevent = "Add parameterized dataset-level regression tests for ALL/NULL and high-volume ranges."
        best_practice = "Design each dataset SQL to be deterministic for every allowed parameter path."

    dataset_name = "Could not identify dataset name."
    dataset_sql = ""
    if datasets:
        provided = set(k.upper() for k in parameter_values.keys())
        probes = [_probe_dataset_sql(n, s, provided) for n, s in datasets]
        # Prefer SUPPLIER when present because this data model's primary dataset is SUPPLIER.
        supplier = [p for p in probes if p.name.upper() == "SUPPLIER"]
        if supplier:
            pick = supplier[0]
        else:
            probes.sort(key=lambda p: (p.scalar_subqueries, len(p.param_refs)), reverse=True)
            pick = probes[0]
        dataset_name = pick.name
        for n, s in datasets:
            if n == dataset_name:
                dataset_sql = s
                break

    print("Report Failure Analysis")
    print("-----------------------")
    print(f"Report Path: {report_path}")
    if data_model_path:
        print(f"Data Model Path: {data_model_path}")
    print(f"Error: {fault_text or 'Unknown fault'}")
    print_rca_section(
        dataset_name=dataset_name,
        issue=issue,
        causing_value=causing_value,
        fix=fix,
        prevent=prevent,
        best_practice=best_practice,
    )
    if dataset_sql:
        scalar_blocks = extract_scalar_subquery_blocks(dataset_sql, limit=2)
        if scalar_blocks and ("ora-01427" in fault_l or "http 500" in fault_l):
            print("")
            print("```text")
            print("ACTUAL SQL ISSUE AND FIX")
            print("========================")
            for idx, (frag, alias) in enumerate(scalar_blocks, start=1):
                label = alias or f"SCALAR_SUBQUERY_{idx}"
                print("")
                print(f"Failing SQL ({label})")
                print("---------------------")
                f = frag.strip()
                if len(f) > 1200:
                    f = f[:1200] + "\n... [truncated]"
                print(f)
                print("")
                print(f"Fix SQL ({label})")
                print("---------------")
                fix_sql = suggest_fixed_scalar_subquery(frag)
                if len(fix_sql) > 1200:
                    fix_sql = fix_sql[:1200] + "\n... [truncated]"
                print(fix_sql)
            print("```")
        print("")
        print("```text")
        print("FAILING DATASET SQL (EXCERPT)")
        print("=============================")
        snippet = dataset_sql.strip()
        if len(snippet) > 2500:
            snippet = snippet[:2500] + "\n... [truncated]"
        print(snippet)
        print("```")
    return xdm_xml or report_xml


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Execute SQL through Fusion BI Publisher report web service using instance profile."
    )
    parser.add_argument("--instance-name", help="Instance key from config file")
    parser.add_argument("--sql", help="SQL statement to execute")
    parser.add_argument("--report-path", help="Report absolute path override (/Custom/.../*.xdo).")
    parser.add_argument("--data-model-path", help="Data model absolute path (/Custom/.../*.xdm) for static SQL review.")
    parser.add_argument(
        "--param",
        action="append",
        help="Report parameter in NAME=VALUE format. Repeat for multiple values.",
    )
    parser.add_argument(
        "--output-format",
        help="Report output format for --report-path execution (for example xml, pdf, xlsx). Defaults to xml.",
    )
    parser.add_argument(
        "--params-json",
        help='Report parameters as JSON object, e.g. \'{"P_VENDOR_ID":"ALL"}\'.',
    )
    parser.add_argument(
        "--analyze-failure",
        action="store_true",
        help="When report execution fails, run root-cause analysis and suggested fix output.",
    )
    parser.add_argument(
        "--dataset-probe",
        action="store_true",
        help="After failure analysis, inspect report datasets and highlight likely failing dataset SQL.",
    )
    parser.add_argument(
        "--static-sql-review",
        "--sql-review",
        dest="static_sql_review",
        action="store_true",
        help="Perform static SQL code review for --sql, --report-path, or --data-model-path.",
    )
    parser.add_argument(
        "--fetch-dataset-sql",
        help="Fetch SQL for a specific dataset name from report's attached data model via CatalogService.",
    )
    parser.add_argument(
        "--create-catalog-report",
        action="store_true",
        help="Create or update BI Publisher data model/report packages through CatalogService uploadObject.",
    )
    parser.add_argument(
        "--catalog-folder",
        help="Target catalog folder for --create-catalog-report, for example /Custom/ALD Reports.",
    )
    parser.add_argument(
        "--data-model-folder",
        help="Target catalog folder for the data model. Defaults to '<catalog-folder>/Data Model'.",
    )
    parser.add_argument(
        "--data-model-name",
        help="Data model object name for --create-catalog-report. Extension .xdm is optional.",
    )
    parser.add_argument(
        "--new-report-name",
        help="Report object name for --create-catalog-report. Extension .xdo is optional.",
    )
    parser.add_argument(
        "--dataset-name",
        default="G_1",
        help="Dataset name inside the generated data model (default: G_1).",
    )
    parser.add_argument(
        "--data-source",
        default="ApplicationDB_FSCM",
        help="BI Publisher dataSourceRef for the generated SQL dataset (default: ApplicationDB_FSCM).",
    )
    parser.add_argument(
        "--catalog-param",
        action="append",
        help="Parameter definition for generated data model as NAME=Label. Repeats allowed. SQL binds are inferred.",
    )
    parser.add_argument("--template-file", help="RTF/XPT template file to include in the created report package.")
    parser.add_argument("--template-name", help="Template name to register on the created report.")
    parser.add_argument("--template-type", default="rtf", help="Template type to register in the report package (default: rtf).")
    parser.add_argument("--template-locale", default="en_US", help="Template locale for uploadTemplateForReport.")
    parser.add_argument(
        "--template-output-format",
        default="xlsx",
        help="Template output/default format in the report package (default: xlsx).",
    )
    parser.add_argument(
        "--verify-format",
        default="xml",
        help="Output format to use during create-mode verification (default: xml; example: xlsx).",
    )
    parser.add_argument(
        "--report-description",
        default="Created by Fusion Insight Hub.",
        help="Description to store on the generated report object.",
    )
    parser.add_argument(
        "--skip-create-verify",
        action="store_true",
        help="Skip execution verification after creating/updating the catalog report.",
    )
    parser.add_argument(
        "--download-object-path",
        help="Catalog object absolute path to download via CatalogService downloadObject.",
    )
    parser.add_argument(
        "--download-object-output",
        help="Local output file path for downloaded catalog object package.",
    )
    parser.add_argument(
        "--config",
        default=str(default_config_path()),
        help="Path to JSON file storing instance details",
    )
    parser.add_argument(
        "--output",
        help="Optional output file path. If omitted, output is shown on screen only.",
    )
    parser.add_argument(
        "--style-xlsx-output",
        action="store_true",
        help="Apply workbook styling to XLSX report output before saving with --output.",
    )
    parser.add_argument(
        "--columns",
        help="Optional comma-separated list of columns to display (example: SEGMENT1,VENDOR_ID).",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="Show full attribute list for each row.",
    )
    parser.add_argument(
        "--hide-empty",
        action="store_true",
        help="Hide blank/null values in on-screen output.",
    )
    parser.add_argument(
        "--show-empty",
        action="store_true",
        help="Show blank/null values in on-screen output (overrides hide-empty defaults).",
    )
    parser.add_argument(
        "--max-rows",
        type=int,
        default=20,
        help="Maximum number of rows to show on screen (default: 20).",
    )
    parser.add_argument(
        "--show-template",
        action="store_true",
        help="Print a user input template with possible values and exit.",
    )
    parser.add_argument(
        "--guided",
        action="store_true",
        help="Run guided prompts so users can enter values without technical flags.",
    )
    parser.add_argument(
        "--allow-non-select",
        action="store_true",
        help="Allow non-SELECT SQL statements",
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Prompt for missing arguments",
    )
    parser.add_argument(
        "--list-instances",
        action="store_true",
        help="List configured instance names and exit",
    )
    parser.add_argument(
        "--debug-sql",
        action="store_true",
        help="Run condition-by-condition WHERE debug analysis.",
    )
    parser.add_argument(
        "--set-wincred",
        action="store_true",
        help="Create or update Windows Credential Manager entry for an instance password.",
    )
    parser.add_argument(
        "--credential-key",
        help="Credential Manager target name (optional; defaults from config).",
    )
    parser.add_argument(
        "--credential-username",
        help="Credential Manager username (optional; defaults to instance username).",
    )
    args = parser.parse_args()

    config_path = pathlib.Path(args.config).expanduser().resolve()
    try:
        instances = load_instances(config_path)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"Unable to load config: {exc}", file=sys.stderr)
        print(
            "Create or fix the config file and retry. "
            "Example path: skills/fusion-sql-runner/config/instances.json",
            file=sys.stderr,
        )
        return 2

    if args.list_instances:
        for name in sorted(instances.keys()):
            print(name)
        return 0

    if args.show_template:
        print_template(sorted(instances.keys()))
        return 0

    if args.set_wincred:
        if not args.instance_name:
            print("Missing required argument: --instance-name", file=sys.stderr)
            return 2
        profile = instances.get(args.instance_name)
        if not isinstance(profile, dict):
            print(f"Unknown instance-name '{args.instance_name}'.", file=sys.stderr)
            print("Use --list-instances to see valid names.", file=sys.stderr)
            return 2
        default_key = str(profile.get("password_key") or f"fusion/{args.instance_name}")
        target = (args.credential_key or default_key).strip()
        cred_user = (
            args.credential_username
            or str(profile.get("username") or "").strip()
            or f"{args.instance_name}_user"
        )
        p1 = getpass.getpass(f"Enter password for credential '{target}': ")
        p2 = getpass.getpass("Re-enter password: ")
        if p1 != p2:
            print("Passwords do not match.", file=sys.stderr)
            return 2
        try:
            write_windows_credential_password(target, cred_user, p1)
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print(f"Credential saved: {target}")
        print(
            "Tip: Ensure instance config uses "
            f"\"password_source\": \"wincred\" and \"password_key\": \"{target}\"."
        )
        return 0

    if args.interactive:
        prompt_if_missing(args, sorted(instances.keys()))
    if args.guided:
        run_guided_input(args, sorted(instances.keys()))
    prompt_instance_if_missing_for_request(args, sorted(instances.keys()))

    if not args.instance_name:
        print("Missing required arguments: instance-name", file=sys.stderr)
        print(f"Available instances: {', '.join(sorted(instances.keys()))}", file=sys.stderr)
        print("Tip: use --interactive or --guided to be prompted for values.", file=sys.stderr)
        return 2
    if (
        not args.sql
        and not args.report_path
        and not args.data_model_path
        and not args.download_object_path
        and not args.fetch_dataset_sql
        and not args.create_catalog_report
    ):
        print(
            "Provide --sql, --report-path, --data-model-path, --download-object-path, "
            "--fetch-dataset-sql, or --create-catalog-report.",
            file=sys.stderr,
        )
        return 2
    if args.sql and args.report_path:
        print("Use either --sql or --report-path, not both.", file=sys.stderr)
        return 2
    if args.data_model_path and not args.static_sql_review:
        print("--data-model-path is currently supported with --static-sql-review.", file=sys.stderr)
        return 2
    if args.static_sql_review and not (args.sql or args.report_path or args.data_model_path):
        print("--static-sql-review requires --sql, --report-path, or --data-model-path.", file=sys.stderr)
        return 2
    if args.create_catalog_report:
        missing_create_args = [
            flag
            for flag, value in (
                ("--sql", args.sql),
                ("--catalog-folder", args.catalog_folder),
                ("--data-model-name", args.data_model_name),
                ("--new-report-name", args.new_report_name),
            )
            if not value
        ]
        if missing_create_args:
            print(
                "--create-catalog-report requires " + ", ".join(missing_create_args) + ".",
                file=sys.stderr,
            )
            return 2

    if args.sql and (not args.allow_non_select and not is_select_sql(args.sql)):
        print(
            "Only SELECT/WITH queries are allowed by default. "
            "Use --allow-non-select to override.",
            file=sys.stderr,
        )
        return 2

    profile = instances.get(args.instance_name)
    if not isinstance(profile, dict):
        print(f"Unknown instance-name '{args.instance_name}'.", file=sys.stderr)
        print("Use --list-instances to see valid names.", file=sys.stderr)
        return 2

    try:
        instance_url = get_required_string(profile, "instance_url", args.instance_name)
        username = get_required_string(profile, "username", args.instance_name)
        password = resolve_instance_password(profile, args.instance_name)
        report_path = get_required_string(profile, "report_path", args.instance_name)
    except (ValueError, RuntimeError) as exc:
        print(str(exc), file=sys.stderr)
        return 2

    service_path = str(profile.get("service_path") or "/xmlpserver/services/ExternalReportWSSService")
    sql_parameter_name = str(profile.get("sql_parameter_name") or "P_SQL_TEXT")
    soap_version = str(profile.get("soap_version") or "1.2").strip()
    if soap_version not in {"1.1", "1.2"}:
        print("Invalid soap_version in config. Use '1.1' or '1.2'.", file=sys.stderr)
        return 2
    include_credentials_in_body = bool(profile.get("send_credentials_in_body", False))
    selected_columns = parse_columns(args.columns)
    effective_report_path = (args.report_path or report_path).strip()
    try:
        parameter_values = parse_params_input(args.param, args.params_json)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"Invalid parameters: {exc}", file=sys.stderr)
        return 2
    if args.max_rows is not None and args.max_rows < 1:
        print("--max-rows must be >= 1", file=sys.stderr)
        return 2

    try:
        endpoint = normalize_instance(instance_url, service_path)
    except ValueError as exc:
        print(f"Invalid URL: {exc}", file=sys.stderr)
        return 2

    if args.static_sql_review:
        review_scope = ""
        review_data_model_path = args.data_model_path
        datasets: list[tuple[str, str]] = []
        if args.sql:
            review_scope = "SQL input"
            datasets = [("SQL_INPUT", args.sql)]
        elif args.data_model_path:
            review_scope = f"Data model {args.data_model_path}"
            xdm_xml = run_catalog_get_object(
                instance_base_url=instance_url,
                object_path=args.data_model_path,
                username=username,
                password=password,
            )
            if not xdm_xml:
                print("Unable to fetch data model object from CatalogService.", file=sys.stderr)
                return 1
            datasets = extract_dataset_sql_from_xdm(xdm_xml)
        elif args.report_path:
            review_scope = f"Report {args.report_path}"
            report_xml = run_catalog_get_object(
                instance_base_url=instance_url,
                object_path=args.report_path,
                username=username,
                password=password,
            )
            if not report_xml:
                print("Unable to fetch report definition from CatalogService.", file=sys.stderr)
                return 1
            review_data_model_path = extract_data_model_path_from_report_xml(report_xml)
            if not review_data_model_path:
                print("Could not resolve data model path from report definition.", file=sys.stderr)
                return 1
            xdm_xml = run_catalog_get_object(
                instance_base_url=instance_url,
                object_path=review_data_model_path,
                username=username,
                password=password,
            )
            if not xdm_xml:
                print("Unable to fetch data model object from CatalogService.", file=sys.stderr)
                return 1
            datasets = extract_dataset_sql_from_xdm(xdm_xml)

        if not datasets:
            print("No dataset SQL blocks could be extracted for static review.", file=sys.stderr)
            return 1
        run_sql_static_review(
            scope=review_scope,
            data_model_path=review_data_model_path,
            datasets=datasets,
            parameter_values=parameter_values,
            endpoint=endpoint,
            report_path=report_path,
            sql_parameter_name=sql_parameter_name,
            soap_version=soap_version,
            include_credentials_in_body=include_credentials_in_body,
            username=username,
            password=password,
        )
        return 0

    if args.create_catalog_report:
        validation_sql, missing_probe_params = substitute_binds_for_probe(args.sql, parameter_values)
        if missing_probe_params:
            print("SQL validation failed before catalog creation:", file=sys.stderr)
            print(
                "Sample values are required for bind parameters: "
                + ", ".join(f":{name}" for name in missing_probe_params),
                file=sys.stderr,
            )
            print("Provide values with --param NAME=VALUE or --params-json.", file=sys.stderr)
            print("Catalog objects were not created or updated.", file=sys.stderr)
            return 2

        validation_error = validate_sql_with_probe(
            endpoint=endpoint,
            report_path=effective_report_path,
            sql_parameter_name=sql_parameter_name,
            sql_text=validation_sql,
            soap_version=soap_version,
            include_credentials_in_body=include_credentials_in_body,
            username=username,
            password=password,
        )
        if validation_error:
            print("SQL validation failed before catalog creation:", file=sys.stderr)
            print(validation_error, file=sys.stderr)
            print("Catalog objects were not created or updated.", file=sys.stderr)
            return 2

        try:
            catalog_params = parse_catalog_parameter_specs(args.catalog_param, args.sql)
            data_model_folder = args.data_model_folder or f"{normalize_catalog_folder(args.catalog_folder)}/Data Model"
            dm_base_path, data_model_path, dm_display_name = catalog_object_base_path(
                data_model_folder,
                args.data_model_name,
                "xdm",
            )
            report_base_path, created_report_path, report_display_name = catalog_object_base_path(
                args.catalog_folder,
                args.new_report_name,
                "xdo",
            )
            template_path: pathlib.Path | None = None
            template_name: str | None = None
            if args.template_file:
                template_path = pathlib.Path(args.template_file).expanduser().resolve()
                if not template_path.exists():
                    print(f"Template file not found: {template_path}", file=sys.stderr)
                    return 2
                template_name = (args.template_name or template_path.stem).strip()
            sample_xml = None
            sample_sql = f"SELECT * FROM (\n{normalize_sql(validation_sql)}\n) FIH_SAMPLE WHERE ROWNUM <= 5"
            try:
                sample_output_xml = execute_bip_sql(
                    sample_sql,
                    endpoint,
                    report_path,
                    sql_parameter_name,
                    soap_version,
                    include_credentials_in_body,
                    username,
                    password,
                )
                sample_xml = build_data_model_sample_xml_from_output(
                    args.dataset_name,
                    catalog_params,
                    sample_output_xml,
                )
            except (ET.ParseError, ReportExecutionError, urllib.error.URLError):
                sample_xml = None
            data_model_xml = build_bip_data_model_xml(
                sql_text=args.sql,
                dataset_name=args.dataset_name,
                data_source=args.data_source,
                parameters=catalog_params,
                sample_xml=sample_xml,
            )
            data_model_package = build_data_model_xdmz_package(
                data_model_xml=data_model_xml,
                object_path=data_model_path,
                display_name=dm_display_name,
                description=args.report_description,
                dataset_name=args.dataset_name,
                parameters=catalog_params,
                sample_xml=sample_xml,
            )
            data_model_path, dm_created = run_catalog_upload_object_package(
                instance_base_url=instance_url,
                object_path_without_extension=dm_base_path,
                object_path_with_extension=data_model_path,
                object_type="xdmz",
                zipped_data=data_model_package,
                username=username,
                password=password,
            )
            report_xml = build_bip_report_xml(
                data_model_path,
                args.report_description,
                template_name=template_name,
                template_type=args.template_type,
                template_locale=args.template_locale,
                template_output_format=args.template_output_format,
            )
            report_package = build_report_xdoz_package(
                report_xml=report_xml,
                object_path=created_report_path,
                display_name=report_display_name,
                description=args.report_description,
                template_file=template_path,
                template_name=template_name,
                template_type=args.template_type,
                template_locale=args.template_locale,
            )
            created_report_path, report_created = run_catalog_upload_object_package(
                instance_base_url=instance_url,
                object_path_without_extension=report_base_path,
                object_path_with_extension=created_report_path,
                object_type="xdoz",
                zipped_data=report_package,
                username=username,
                password=password,
            )
        except (ValueError, ReportExecutionError, ET.ParseError) as exc:
            print(f"Failed to create/update catalog report: {exc}", file=sys.stderr)
            if isinstance(exc, ReportExecutionError) and exc.fault:
                print(exc.fault, file=sys.stderr)
            return 1

        print(f"Data Model Path: {data_model_path} ({'created' if dm_created else 'updated'})")
        print(f"Report Path: {created_report_path} ({'created' if report_created else 'updated'})")
        if template_name:
            print(
                f"Template: {template_name} (packaged, type={args.template_type}, "
                f"locale={args.template_locale}, output={args.template_output_format})"
            )

        if args.skip_create_verify:
            return 0

        try:
            verify_xml = execute_bip_report(
                endpoint=endpoint,
                report_path=created_report_path,
                parameter_values=parameter_values,
                soap_version=soap_version,
                include_credentials_in_body=include_credentials_in_body,
                username=username,
                password=password,
                output_format=args.verify_format,
            )
        except (urllib.error.URLError, ReportExecutionError) as exc:
            print(f"Verification failed for created report: {exc}", file=sys.stderr)
            if isinstance(exc, ReportExecutionError) and exc.fault:
                print(exc.fault, file=sys.stderr)
            return 1
        if args.verify_format.lower() == "xml":
            try:
                row_count = len(_xml_rows_as_dicts(verify_xml))
            except ET.ParseError:
                row_count = verify_xml.count("<ROW>")
            print(f"Verification: OK ({row_count} rows)")
        else:
            print(f"Verification: OK ({args.verify_format}, {len(verify_xml.encode('utf-8'))} decoded characters)")
        return 0

    if args.download_object_path:
        data = run_catalog_download_object(
            instance_base_url=instance_url,
            object_path=args.download_object_path,
            username=username,
            password=password,
        )
        if data is None:
            print("Failed to download object from CatalogService.", file=sys.stderr)
            return 1
        out_path = args.download_object_output
        if not out_path:
            leaf = pathlib.PurePosixPath(args.download_object_path).name or "catalog_object"
            out_path = str(pathlib.Path.cwd() / f"{leaf}.zip")
        output_file = pathlib.Path(out_path).expanduser().resolve()
        output_file.write_bytes(data)
        print(f"Downloaded object package: {output_file}")
        return 0

    if args.fetch_dataset_sql:
        if not args.report_path:
            print("--fetch-dataset-sql requires --report-path.", file=sys.stderr)
            return 2
        report_xml = run_catalog_get_object(
            instance_base_url=instance_url,
            object_path=args.report_path,
            username=username,
            password=password,
        )
        if not report_xml:
            print("Unable to fetch report definition from CatalogService.", file=sys.stderr)
            return 1
        data_model_path = extract_data_model_path_from_report_xml(report_xml)
        if not data_model_path:
            print("Could not resolve data model path from report definition.", file=sys.stderr)
            return 1
        xdm_xml = run_catalog_get_object(
            instance_base_url=instance_url,
            object_path=data_model_path,
            username=username,
            password=password,
        )
        if not xdm_xml:
            print("Unable to fetch data model object from CatalogService.", file=sys.stderr)
            return 1
        datasets = extract_dataset_sql_from_xdm(xdm_xml)
        wanted = args.fetch_dataset_sql.strip().upper()
        match = next(((n, s) for n, s in datasets if n.upper() == wanted), None)
        if not match:
            names = ", ".join(n for n, _ in datasets) if datasets else "(none)"
            print(f"Dataset '{wanted}' not found. Available datasets: {names}", file=sys.stderr)
            return 1
        ds_name, ds_sql = match
        print(f"**Report Path**: *{args.report_path}*")
        print(f"**Data Model Path**: *{data_model_path}*")
        print(f"**DataSet Name**: *{ds_name}*")
        print("")
        print("**DataSet SQL**:")
        print("```sql")
        print(ds_sql.strip() or "-- Dataset SQL is empty --")
        print("```")
        return 0

    if args.sql:
        validation_error = validate_sql_with_probe(
            endpoint=endpoint,
            report_path=effective_report_path,
            sql_parameter_name=sql_parameter_name,
            sql_text=args.sql,
            soap_version=soap_version,
            include_credentials_in_body=include_credentials_in_body,
            username=username,
            password=password,
        )
        while validation_error:
            print("SQL validation failed:", file=sys.stderr)
            print(validation_error, file=sys.stderr)
            if not (args.interactive or args.guided):
                print("Please correct the SQL and try again.", file=sys.stderr)
                return 2
            print("Enter corrected SQL (end with an empty line). Type CANCEL to stop:")
            lines: list[str] = []
            try:
                while True:
                    line = input()
                    if not line.strip():
                        break
                    lines.append(line)
            except EOFError:
                print("No interactive input available to capture corrected SQL.", file=sys.stderr)
                print("Please rerun with corrected SQL.", file=sys.stderr)
                return 2
            corrected_sql = "\n".join(lines).strip()
            if corrected_sql.upper() == "CANCEL" or not corrected_sql:
                print("SQL execution cancelled by user.", file=sys.stderr)
                return 2
            args.sql = corrected_sql
            if not args.allow_non_select and not is_select_sql(args.sql):
                print(
                    "Only SELECT/WITH queries are allowed by default. "
                    "Use --allow-non-select to override.",
                    file=sys.stderr,
                )
                return 2
            validation_error = validate_sql_with_probe(
                endpoint=endpoint,
                report_path=effective_report_path,
                sql_parameter_name=sql_parameter_name,
                sql_text=args.sql,
                soap_version=soap_version,
                include_credentials_in_body=include_credentials_in_body,
                username=username,
                password=password,
            )
        parameter_values = {sql_parameter_name: [encode_sql_to_base64(args.sql)]}

    started_at = dt.datetime.now(dt.timezone.utc)
    t0 = time.monotonic()
    requested_output_format = "xml" if args.sql else (args.output_format or "xml").strip().lower()
    if requested_output_format != "xml":
        try:
            report_bytes = execute_bip_report_bytes(
                endpoint,
                effective_report_path,
                parameter_values,
                soap_version,
                include_credentials_in_body,
                username,
                password,
                output_format=requested_output_format,
            )
            if args.style_xlsx_output and requested_output_format == "xlsx":
                report_bytes = style_xlsx_output_bytes(report_bytes)
        except urllib.error.URLError as exc:
            print(f"Connection error: {exc.reason}", file=sys.stderr)
            return 1
        except ReportExecutionError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if args.output:
            output_path = pathlib.Path(args.output).expanduser().resolve()
            output_path.write_bytes(report_bytes)
            saved_msg = f"Output Saved  : {output_path}"
        else:
            saved_msg = "Output Saved  : (not requested; pass --output to save binary output)"
        print("Fusion Report Execution")
        print("-----------------------")
        print(f"Report Path   : {effective_report_path}")
        print(f"Output Format : {requested_output_format}")
        print(f"Status        : OK")
        print(f"Decoded Size  : {len(report_bytes)} bytes")
        print(f"Elapsed       : {elapsed_ms} ms")
        if args.style_xlsx_output and requested_output_format == "xlsx":
            print("XLSX Styling  : applied")
        print(saved_msg)
        return 0

    try:
        xml_text = execute_bip_report(
            endpoint,
            effective_report_path,
            parameter_values,
            soap_version,
            include_credentials_in_body,
            username,
            password,
            output_format=requested_output_format,
        )
    except urllib.error.URLError as exc:
        print(f"Connection error: {exc.reason}", file=sys.stderr)
        return 1
    except ReportExecutionError as exc:
        print(str(exc), file=sys.stderr)
        if args.analyze_failure or args.dataset_probe:
            report_xml = analyze_report_failure(
                fault_text=exc.fault or str(exc),
                report_path=effective_report_path,
                parameter_values=parameter_values,
                instance_base_url=instance_url,
                endpoint=endpoint,
                soap_version=soap_version,
                include_credentials_in_body=include_credentials_in_body,
                username=username,
                password=password,
            )
            if args.dataset_probe:
                run_dataset_probe(
                    fault_text=exc.fault or str(exc),
                    report_xml=report_xml,
                    parameter_values=parameter_values,
                )
        return 1
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    try:
        output_root = ET.fromstring(xml_text)
    except ET.ParseError:
        print("Report output is not valid XML:")
        print(xml_text)
        return 0

    # SQL mode defaults:
    # - show all attributes
    # - hide blank/null values
    # `--show-empty` explicitly overrides hidden-empty behavior.
    effective_full = bool(args.full or args.sql)
    effective_hide_empty = bool(args.hide_empty or args.sql)
    if args.show_empty:
        effective_hide_empty = False

    # Safety guard:
    # For normal SQL extraction, cap displayed rows to 10.
    # Debug mode is exempt so analysts can investigate without row-cap restrictions.
    effective_max_rows = args.max_rows
    sql_extraction_capped = False
    if args.sql and not args.debug_sql and args.max_rows > 10:
        effective_max_rows = 10
        sql_extraction_capped = True

    sql_data_model_path = None
    if args.sql:
        sql_data_model_path = resolve_report_data_model_path(
            instance_base_url=instance_url,
            report_path=effective_report_path,
            username=username,
            password=password,
        )
        print("Fusion SQL Execution Context")
        print("----------------------------")
        print(f"Report Path     : {effective_report_path}")
        print(f"Data Model Path : {sql_data_model_path or '(unable to resolve via CatalogService)'}")
        print("")

    rows = _find_output_rows(output_root)
    if rows:
        display_rows = rows[: effective_max_rows]
        print("Fusion SQL Result")
        print("-----------------")
        print(f"Instance      : {args.instance_name}")
        print(f"Executed At   : {started_at.astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')}")
        print(f"Rows Returned : {len(rows)}")
        print(f"Rows Shown    : {len(display_rows)}")
        print(f"Duration (ms) : {elapsed_ms}")
        if args.sql and effective_hide_empty:
            print("Display Note  : Empty/null attributes hidden by default in SQL mode. Use --show-empty to include all attributes.")
        if sql_extraction_capped:
            print("Safety Note   : SQL extraction output is capped to 10 rows. Use --debug-sql for unrestricted debugging flows.")
        for idx, row in enumerate(display_rows, start=1):
            row_pairs = [(col.tag.split("}")[-1], col.text or "") for col in list(row)]
            show_pairs = select_display_pairs(
                row_pairs=row_pairs,
                selected_columns=selected_columns,
                hide_empty=effective_hide_empty,
                full=effective_full,
            )
            if not show_pairs:
                show_pairs = [("INFO", "No values to show for selected filters.")]
            print_kv_table(
                show_pairs,
                title=f"ROW {idx}",
            )
        if len(rows) > len(display_rows):
            print(f"Note: {len(rows) - len(display_rows)} additional row(s) hidden. Use --max-rows to show more.")
    else:
        print("No ROW elements found in output. Full XML:")
        print(xml_text)
        causing_value = "; ".join(
            f"{k}={','.join('(NULL)' if v is None else v for v in vals)}"
            for k, vals in parameter_values.items()
        ) if parameter_values else "(none)"
        print("")
        print("RCA Summary")
        print("-----------")
        print_rca_section(
            dataset_name=effective_report_path,
            issue="Report executed but returned no rows for supplied parameters.",
            causing_value=causing_value,
            fix="Verify date range/vendor filter and test with broader parameters or known matching key.",
            prevent="Keep a baseline regression parameter set that is known to return rows.",
            best_practice="Add pre-check query for expected volume before running full extract report.",
        )

    if args.output:
        output_path = pathlib.Path(args.output).expanduser().resolve()
        output_path.write_text(xml_text, encoding="utf-8")
        print(f"Output also saved to: {output_path}")

    if args.debug_sql and args.sql:
        try:
            run_sql_debug(
                args.sql,
                endpoint,
                effective_report_path,
                sql_parameter_name,
                soap_version,
                include_credentials_in_body,
                username,
                password,
            )
        except Exception as exc:  # noqa: BLE001
            print(f"Debug analysis failed: {exc}", file=sys.stderr)
            return 1
    elif args.debug_sql and not args.sql:
        print("--debug-sql is available only in --sql mode.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
