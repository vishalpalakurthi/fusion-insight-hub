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
import html
import getpass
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
    v = value.strip()
    if v.upper() == "ALL":
        return None
    return v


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
        or args.fetch_dataset_sql
        or args.download_object_path
        or args.debug_sql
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
    row = root.find(".//ROW")
    if row is None:
        return []
    return [(col.tag.split("}")[-1], (col.text or "").strip()) for col in list(row)]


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
    content = base64.b64decode(report_bytes_b64)
    return content.decode("utf-8", errors="ignore")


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
    parser.add_argument(
        "--param",
        action="append",
        help="Report parameter in NAME=VALUE format. Repeat for multiple values.",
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
        "--fetch-dataset-sql",
        help="Fetch SQL for a specific dataset name from report's attached data model via CatalogService.",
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
    if not args.sql and not args.report_path and not args.download_object_path and not args.fetch_dataset_sql:
        print("Provide either --sql (SQL mode) or --report-path (report mode).", file=sys.stderr)
        return 2
    if args.sql and args.report_path:
        print("Use either --sql or --report-path, not both.", file=sys.stderr)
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
    try:
        xml_text = execute_bip_report(
            endpoint,
            effective_report_path,
            parameter_values,
            soap_version,
            include_credentials_in_body,
            username,
            password,
            output_format="xml",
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

    rows = list(output_root.findall(".//ROW"))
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
