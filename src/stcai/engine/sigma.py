"""Sigma v2 parser, ATT&CK v20.2 validator, evaluator, and injection-safe SPL/KQL transpiler."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime
import hashlib
from importlib import resources
import ipaddress
import json
from pathlib import Path
import re
from typing import Any, Literal

import yaml

from stcai.engine.models import (
    ATTACK_TACTIC_SLUGS,
    ATTACK_TECHNIQUE_RE,
    ATTACK_VERSION,
    DetectionMatch,
    MitreAttackMetadata,
    SigmaLogSourceV2,
    SigmaRuleV2,
    TranspiledQueryBundle,
)
from stcai.normalizer.ocsf import OcsfEvent
from stcai.normalizer.sanitization import sanitize_str_for_pg

MAX_RULE_BYTES = 64 * 1024
MAX_YAML_DEPTH = 8
MAX_YAML_NODES = 256
MAX_LIST_LENGTH = 256
MAX_STRING_LENGTH = 2048
MAX_CONDITION_LENGTH = 1024
MAX_CONDITION_TOKENS = 128
MAX_AST_DEPTH = 16
MAX_AST_NODES = 128
MAX_QUERY_LENGTH = 8192

_ALLOWED_MODIFIERS: frozenset[str] = frozenset({"exact", "contains", "startswith", "endswith", "all", "cidr"})
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")
_TAG_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_ATTACK_TECH_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_FIELD_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.|]{0,127}$")
_TOKEN_RE = re.compile(r"\s*(\(|\)|\*|[A-Za-z0-9_]+)\s*")

_CATEGORY_TO_CLASS_UID: dict[str, int] = {
    "process_creation": 1007,
    "network_connection": 4001,
    "file_event": 1001,
}
_PRODUCT_TO_OS_TYPE: dict[str, str] = {
    "windows": "Windows",
    "linux": "Linux",
}
_SPL_SOURCE_TEMPLATES: dict[tuple[str, str], str] = {
    ("windows", "process_creation"): 'source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1',
    ("windows", "network_connection"): 'source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3',
    ("windows", "file_event"): 'source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11',
    ("linux", "process_creation"): 'sourcetype="linux:audit" type=SYSCALL (syscall=59 OR syscall=322)',
    ("linux", "network_connection"): 'sourcetype="linux:audit" type=SYSCALL syscall=42',
    ("linux", "file_event"): 'sourcetype="linux:audit" type=SYSCALL (syscall=2 OR syscall=257)',
}
_SPL_TABLE_FIELDS: dict[tuple[str, str], str] = {
    ("windows", "process_creation"): "_time host User Image ParentImage CommandLine ProcessId ParentProcessId",
    ("windows", "network_connection"): "_time host User Image SourceIp DestinationIp DestinationPort Protocol",
    ("windows", "file_event"): "_time host User Image TargetFilename ProcessId",
    ("linux", "process_creation"): "_time host auid uid euid exe cmdline ppid pid",
    ("linux", "network_connection"): "_time host auid uid euid exe saddr ppid pid",
    ("linux", "file_event"): "_time host auid uid euid exe name nametype ppid pid",
}
_KQL_TABLES: dict[tuple[str, str], Literal["DeviceProcessEvents", "DeviceNetworkEvents", "DeviceFileEvents", "Syslog"]] = {
    ("windows", "process_creation"): "DeviceProcessEvents",
    ("windows", "network_connection"): "DeviceNetworkEvents",
    ("windows", "file_event"): "DeviceFileEvents",
    ("linux", "process_creation"): "Syslog",
    ("linux", "network_connection"): "Syslog",
    ("linux", "file_event"): "Syslog",
}
_KQL_PROJECT_FIELDS: dict[str, str] = {
    "DeviceProcessEvents": "TimeGenerated, DeviceName, AccountName, FolderPath, FileName, InitiatingProcessFileName, ProcessCommandLine",
    "DeviceNetworkEvents": "TimeGenerated, DeviceName, InitiatingProcessFileName, LocalIP, RemoteIP, RemotePort, Protocol",
    "DeviceFileEvents": "TimeGenerated, DeviceName, InitiatingProcessFileName, FolderPath, FileName, ActionType",
    "Syslog": "TimeGenerated, Computer, ProcessName, SeverityLevel, SyslogMessage",
}

# Explicit per-class field allowlist mapping OCSF v1.10.0 dotted paths to SPL/KQL targets.


@dataclass(frozen=True)
class _FieldSpec:
    spl_win: str
    spl_lnx: str
    kql_mde: str
    kql_syslog: str


_ALLOWED_FIELDS: dict[int, dict[str, _FieldSpec]] = {
    1007: {
        "activity_id": _FieldSpec("EventCode", "syscall", "ActionType", "SyslogMessage"),
        "severity_id": _FieldSpec("SeverityId", "SeverityId", "AdditionalFields", "SeverityLevel"),
        "device.hostname": _FieldSpec("host", "host", "DeviceName", "Computer"),
        "process.pid": _FieldSpec("ProcessId", "pid", "ProcessId", "SyslogMessage"),
        "process.name": _FieldSpec("Image", "comm", "FileName", "extract(@'comm=\"([^\"]+)\"', 1, SyslogMessage)"),
        "process.file.name": _FieldSpec("Image", "exe", "FileName", "extract(@'exe=\"([^\"]+)\"', 1, SyslogMessage)"),
        "process.file.path": _FieldSpec("Image", "exe", "FolderPath", "extract(@'exe=\"([^\"]+)\"', 1, SyslogMessage)"),
        "process.cmd_line": _FieldSpec("CommandLine", "cmdline", "ProcessCommandLine", "SyslogMessage"),
        "actor.process.pid": _FieldSpec("ParentProcessId", "ppid", "InitiatingProcessId", "SyslogMessage"),
        "actor.process.file.name": _FieldSpec("ParentImage", "parent_exe", "InitiatingProcessFileName", "SyslogMessage"),
        "actor.process.file.path": _FieldSpec("ParentImage", "parent_exe", "InitiatingProcessFolderPath", "SyslogMessage"),
        "actor.user.name": _FieldSpec("User", "euid", "AccountName", "SyslogMessage"),
        "actor.user.uid": _FieldSpec("LogonId", "auid", "AccountSid", "extract(@'auid=([0-9]+)', 1, SyslogMessage)"),
    },
    4001: {
        "activity_id": _FieldSpec("EventCode", "syscall", "ActionType", "SyslogMessage"),
        "severity_id": _FieldSpec("SeverityId", "SeverityId", "AdditionalFields", "SeverityLevel"),
        "device.hostname": _FieldSpec("host", "host", "DeviceName", "Computer"),
        "actor.process.pid": _FieldSpec("ProcessId", "pid", "InitiatingProcessId", "SyslogMessage"),
        "actor.process.file.name": _FieldSpec("Image", "exe", "InitiatingProcessFileName", "extract(@'exe=\"([^\"]+)\"', 1, SyslogMessage)"),
        "actor.process.file.path": _FieldSpec("Image", "exe", "InitiatingProcessFolderPath", "extract(@'exe=\"([^\"]+)\"', 1, SyslogMessage)"),
        "actor.user.name": _FieldSpec("User", "euid", "InitiatingProcessAccountName", "SyslogMessage"),
        "actor.user.uid": _FieldSpec("LogonId", "auid", "InitiatingProcessAccountSid", "extract(@'auid=([0-9]+)', 1, SyslogMessage)"),
        "src_endpoint.ip": _FieldSpec("SourceIp", "src_ip", "LocalIP", "extract(@'src=([0-9a-fA-F:.]+)', 1, SyslogMessage)"),
        "src_endpoint.port": _FieldSpec("SourcePort", "src_port", "LocalPort", "toint(extract(@'spt=([0-9]+)', 1, SyslogMessage))"),
        "dst_endpoint.ip": _FieldSpec("DestinationIp", "dest_ip", "RemoteIP", "extract(@'dst=([0-9a-fA-F:.]+)', 1, SyslogMessage)"),
        "dst_endpoint.port": _FieldSpec("DestinationPort", "dest_port", "RemotePort", "toint(extract(@'dpt=([0-9]+)', 1, SyslogMessage))"),
        "dst_endpoint.domain": _FieldSpec("DestinationHostname", "dest_host", "RemoteUrl", "SyslogMessage"),
        "connection_info.protocol_name": _FieldSpec("Protocol", "proto", "Protocol", "SyslogMessage"),
        "connection_info.direction_id": _FieldSpec("Initiated", "direction_id", "ActionType", "SyslogMessage"),
    },
    1001: {
        "activity_id": _FieldSpec("EventCode", "nametype", "ActionType", "SyslogMessage"),
        "severity_id": _FieldSpec("SeverityId", "SeverityId", "AdditionalFields", "SeverityLevel"),
        "device.hostname": _FieldSpec("host", "host", "DeviceName", "Computer"),
        "actor.process.pid": _FieldSpec("ProcessId", "pid", "InitiatingProcessId", "SyslogMessage"),
        "actor.process.file.name": _FieldSpec("Image", "exe", "InitiatingProcessFileName", "extract(@'exe=\"([^\"]+)\"', 1, SyslogMessage)"),
        "actor.process.file.path": _FieldSpec("Image", "exe", "InitiatingProcessFolderPath", "extract(@'exe=\"([^\"]+)\"', 1, SyslogMessage)"),
        "actor.user.name": _FieldSpec("User", "euid", "InitiatingProcessAccountName", "SyslogMessage"),
        "actor.user.uid": _FieldSpec("LogonId", "auid", "InitiatingProcessAccountSid", "extract(@'auid=([0-9]+)', 1, SyslogMessage)"),
        "file.name": _FieldSpec("TargetFilename", "file_name", "FileName", "extract(@'name=\"([^\"]+)\"', 1, SyslogMessage)"),
        "file.path": _FieldSpec("TargetFilename", "name", "FolderPath", "extract(@'name=\"([^\"]+)\"', 1, SyslogMessage)"),
        "file.parent_folder": _FieldSpec("TargetFilename", "cwd", "FolderPath", "extract(@'cwd=\"([^\"]+)\"', 1, SyslogMessage)"),
    },
}

_FORBIDDEN_SPL_COMMANDS: tuple[str, ...] = (
    "delete",
    "collect",
    "outputlookup",
    "inputlookup",
    "rest",
    "script",
    "map",
    "sendemail",
    "dbxquery",
    "eval",
    "rex",
    "lookup",
    "join",
    "append",
    "tstats",
    "multisearch",
    "makeresults",
)
_FORBIDDEN_KQL_KEYWORDS: tuple[str, ...] = (
    "let",
    "externaldata",
    "evaluate",
    "invoke",
    "print",
    "datatable",
    "union",
    "join",
    "cluster",
    "database",
    "workspace",
    "python",
    "http_request",
    "toscalar",
    "materialize",
    "declare",
    "restrict",
)


class _StrictSigmaLoader(yaml.SafeLoader):
    """SafeLoader rejecting duplicate mapping keys, anchors, aliases, and merge keys."""


def _construct_no_duplicates(loader: _StrictSigmaLoader, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str):
            raise ValueError(f"Sigma YAML mapping keys must be strings, got {type(key).__name__}")
        if key == "<<":
            raise ValueError("YAML merge keys ('<<') are forbidden in Sigma rules")
        if key in mapping:
            raise ValueError(f"Duplicate YAML mapping key detected: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_StrictSigmaLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_no_duplicates,
)


def _check_yaml_events(raw_text: str) -> None:
    node_count = 0
    depth = 0
    for event in yaml.parse(raw_text, Loader=_StrictSigmaLoader):
        if isinstance(event, yaml.AliasEvent):
            raise ValueError("YAML aliases are forbidden in Sigma rules")
        anchor = getattr(event, "anchor", None)
        if anchor is not None:
            raise ValueError("YAML anchors are forbidden in Sigma rules")
        if isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
            depth += 1
            node_count += 1
            if depth > MAX_YAML_DEPTH:
                raise ValueError(f"Sigma YAML nesting depth exceeded {MAX_YAML_DEPTH}")
        elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
            depth = max(0, depth - 1)
        elif isinstance(event, yaml.ScalarEvent):
            node_count += 1
            if len(event.value) > MAX_STRING_LENGTH:
                raise ValueError(f"Sigma YAML scalar exceeded {MAX_STRING_LENGTH} characters")
        if node_count > MAX_YAML_NODES:
            raise ValueError(f"Sigma YAML node count exceeded {MAX_YAML_NODES}")


def _validate_structure(value: Any, depth: int = 0) -> None:
    if depth > MAX_YAML_DEPTH:
        raise ValueError(f"Sigma YAML structure depth exceeded {MAX_YAML_DEPTH}")
    if isinstance(value, str):
        if _CONTROL_CHAR_RE.search(value):
            raise ValueError("Control characters or lone surrogates are forbidden in Sigma rule values")
        if len(value) > MAX_STRING_LENGTH:
            raise ValueError(f"Sigma string exceeded {MAX_STRING_LENGTH} characters")
    elif isinstance(value, dict):
        if len(value) > MAX_YAML_NODES:
            raise ValueError("Sigma mapping exceeded maximum key count")
        for key, item in value.items():
            if not isinstance(key, str) or _CONTROL_CHAR_RE.search(key):
                raise ValueError(f"Invalid Sigma mapping key: {key!r}")
            _validate_structure(item, depth + 1)
    elif isinstance(value, list):
        if len(value) > MAX_LIST_LENGTH:
            raise ValueError(f"Sigma list exceeded {MAX_LIST_LENGTH} entries")
        for item in value:
            _validate_structure(item, depth + 1)


def _safe_load_sigma_yaml(raw_yaml: str | bytes) -> tuple[str, dict[str, Any]]:
    raw_bytes = raw_yaml.encode("utf-8") if isinstance(raw_yaml, str) else raw_yaml
    if len(raw_bytes) > MAX_RULE_BYTES:
        raise ValueError(f"Sigma YAML exceeds maximum size ({MAX_RULE_BYTES} bytes)")
    if b"\x00" in raw_bytes:
        raise ValueError("Sigma YAML must not contain NUL bytes")
    text = raw_bytes.decode("utf-8")
    if _CONTROL_CHAR_RE.search(text.replace("\n", "").replace("\r", "").replace("\t", "")):
        raise ValueError("Sigma YAML contains forbidden control characters or lone surrogates")
    _check_yaml_events(text)
    loader = _StrictSigmaLoader(text)
    try:
        loaded = loader.get_single_data()
    finally:
        loader.dispose()
    if not isinstance(loaded, dict):
        raise ValueError("Sigma YAML document must parse to a mapping")
    _validate_structure(loaded)
    return text, loaded


def validate_mitre_attack_tags(tags: list[str] | tuple[str, ...]) -> MitreAttackMetadata:
    """Validate Sigma tags against MITRE ATT&CK v20.2 tactic slugs and Txxxx[.xxx] syntax."""
    tactics: list[str] = []
    techniques: list[str] = []
    subtechniques: list[str] = []
    normalized_tags: list[str] = []

    for raw_tag in tags:
        if not isinstance(raw_tag, str):
            raise ValueError(f"Tag must be a string, got {type(raw_tag).__name__}")
        tag = raw_tag.strip().lower()
        if not _TAG_SLUG_RE.match(tag):
            raise ValueError(f"Invalid Sigma tag format: {raw_tag!r}")
        normalized_tags.append(tag)
        if not tag.startswith("attack."):
            continue
        suffix = tag[7:]
        tech_match = _ATTACK_TECH_TAG_RE.match(tag)
        if tech_match:
            tech_id = tech_match.group(1).upper()
            if not ATTACK_TECHNIQUE_RE.match(tech_id):
                raise ValueError(f"Invalid MITRE ATT&CK technique ID: {tech_id!r}")
            if tech_id not in techniques:
                techniques.append(tech_id)
            if "." in tech_id and tech_id not in subtechniques:
                subtechniques.append(tech_id)
        elif suffix in ATTACK_TACTIC_SLUGS:
            if suffix not in tactics:
                tactics.append(suffix)
        else:
            raise ValueError(f"Unknown MITRE ATT&CK v20.2 tag: {raw_tag!r}")

    return MitreAttackMetadata(
        attack_version=ATTACK_VERSION,
        tactics=tuple(tactics),
        techniques=tuple(techniques),
        subtechniques=tuple(subtechniques),
        tags=tuple(normalized_tags),
    )


def _parse_field_and_modifiers(raw_field: str, class_uid: int) -> tuple[str, str, bool]:
    if not _FIELD_KEY_RE.match(raw_field):
        raise ValueError(f"Invalid Sigma field syntax: {raw_field!r}")
    parts = raw_field.split("|")
    base_field = parts[0]
    allowed_for_class = _ALLOWED_FIELDS.get(class_uid, {})
    if base_field not in allowed_for_class:
        raise ValueError(f"Field {base_field!r} is not allowlisted for OCSF class {class_uid}")

    modifiers = [p.lower() for p in parts[1:]]
    if len(modifiers) != len(set(modifiers)):
        raise ValueError(f"Duplicate modifiers in field key: {raw_field!r}")
    for mod in modifiers:
        if mod not in _ALLOWED_MODIFIERS:
            raise ValueError(f"Unsupported Sigma modifier {mod!r} in {raw_field!r}")

    require_all = "all" in modifiers
    match_mods = [m for m in modifiers if m != "all"]
    if len(match_mods) > 1:
        raise ValueError(f"Contradictory Sigma modifiers in field key: {raw_field!r}")
    match_mod = match_mods[0] if match_mods else "exact"
    return base_field, match_mod, require_all


def _validate_literal_value(value: Any, modifier: str, require_all: bool) -> None:
    if require_all and not isinstance(value, list):
        raise ValueError("Modifier 'all' requires a list of values")
    items = value if isinstance(value, list) else [value]
    if not items:
        raise ValueError("Sigma field predicate value list must not be empty")
    for item in items:
        if item is None:
            if modifier != "exact":
                raise ValueError("null literal is only supported with exact matching")
            continue
        if isinstance(item, bool):
            raise ValueError("Boolean literals are rejected in Sigma field predicates")
        if isinstance(item, int):
            if modifier == "cidr":
                raise ValueError("CIDR modifier requires string network literal")
            continue
        if isinstance(item, str):
            if _CONTROL_CHAR_RE.search(item):
                raise ValueError("Control characters or lone surrogates forbidden in Sigma predicate literal")
            if modifier == "cidr":
                ipaddress.ip_network(item.strip(), strict=False)
            continue
        raise ValueError(f"Unsupported Sigma predicate literal type: {type(item).__name__}")


# ---------------------------------------------------------------------------
# Safe Boolean Condition AST Parser (Zero eval / exec)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _AstIdent:
    name: str


@dataclass(frozen=True)
class _AstNot:
    operand: _AstNode


@dataclass(frozen=True)
class _AstBinOp:
    op: Literal["and", "or"]
    left: _AstNode
    right: _AstNode


@dataclass(frozen=True)
class _AstQuantifier:
    mode: Literal["1", "all"]
    pattern: str


_AstNode = _AstIdent | _AstNot | _AstBinOp | _AstQuantifier


def _tokenize_condition(condition: str) -> list[str]:
    if not isinstance(condition, str) or not condition.strip():
        raise ValueError("Sigma condition must be a non-empty string")
    if len(condition) > MAX_CONDITION_LENGTH:
        raise ValueError(f"Sigma condition exceeded {MAX_CONDITION_LENGTH} characters")
    if _CONTROL_CHAR_RE.search(condition):
        raise ValueError("Sigma condition contains forbidden control characters")

    tokens: list[str] = []
    pos = 0
    while pos < len(condition):
        match = _TOKEN_RE.match(condition, pos)
        if not match:
            raise ValueError(f"Unexpected character in Sigma condition at offset {pos}")
        tokens.append(match.group(1))
        pos = match.end()
        if len(tokens) > MAX_CONDITION_TOKENS:
            raise ValueError(f"Sigma condition exceeded {MAX_CONDITION_TOKENS} tokens")
    return tokens


class _ConditionParser:
    def __init__(self, tokens: list[str], selection_names: set[str]) -> None:
        self.tokens = tokens
        self.selection_names = selection_names
        self.pos = 0
        self.node_count = 0

    def _bump(self, depth: int) -> None:
        self.node_count += 1
        if depth > MAX_AST_DEPTH:
            raise ValueError(f"Sigma condition nesting exceeded depth {MAX_AST_DEPTH}")
        if self.node_count > MAX_AST_NODES:
            raise ValueError(f"Sigma condition AST exceeded {MAX_AST_NODES} nodes")

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        tok = self._peek()
        if tok is None:
            raise ValueError("Unexpected end of Sigma condition")
        self.pos += 1
        return tok

    def parse(self) -> _AstNode:
        node = self._parse_or(0)
        if self._peek() is not None:
            raise ValueError(f"Unexpected trailing token in Sigma condition: {self._peek()!r}")
        return node

    def _parse_or(self, depth: int) -> _AstNode:
        left = self._parse_and(depth + 1)
        while (self._peek() or "").lower() == "or":
            self._take()
            right = self._parse_and(depth + 1)
            self._bump(depth)
            left = _AstBinOp("or", left, right)
        return left

    def _parse_and(self, depth: int) -> _AstNode:
        left = self._parse_not(depth + 1)
        while (self._peek() or "").lower() == "and":
            self._take()
            right = self._parse_not(depth + 1)
            self._bump(depth)
            left = _AstBinOp("and", left, right)
        return left

    def _parse_not(self, depth: int) -> _AstNode:
        if (self._peek() or "").lower() == "not":
            self._take()
            operand = self._parse_not(depth + 1)
            self._bump(depth)
            return _AstNot(operand)
        return self._parse_primary(depth + 1)

    def _parse_primary(self, depth: int) -> _AstNode:
        tok = self._take()
        if tok == "(":
            expr = self._parse_or(depth + 1)
            if self._peek() != ")":
                raise ValueError("Unclosed '(' in Sigma condition")
            self._take()
            return expr
        if tok in ("1", "all") and (self._peek() or "").lower() == "of":
            self._take()
            target = self._take()
            if self._peek() == "*":
                self._take()
                pattern = f"{target}*"
            else:
                pattern = target
            matched = _expand_quantifier(pattern, self.selection_names)
            if not matched:
                raise ValueError(f"Quantifier pattern {pattern!r} matched zero selections")
            self._bump(depth)
            return _AstQuantifier("1" if tok == "1" else "all", pattern)
        if tok == "condition":
            raise ValueError("Sigma condition must not reference itself")
        if not _IDENT_RE.match(tok):
            raise ValueError(f"Invalid identifier in Sigma condition: {tok!r}")
        if tok not in self.selection_names:
            raise ValueError(f"Undeclared selection identifier in Sigma condition: {tok!r}")
        self._bump(depth)
        return _AstIdent(tok)


def _expand_quantifier(pattern: str, selection_names: set[str]) -> list[str]:
    if pattern == "them":
        return sorted(selection_names)
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        if not _IDENT_RE.match(prefix):
            raise ValueError(f"Invalid wildcard prefix in Sigma condition: {pattern!r}")
        return sorted(name for name in selection_names if name.startswith(prefix))
    if pattern in selection_names:
        return [pattern]
    raise ValueError(f"Invalid quantifier target in Sigma condition: {pattern!r}")


def _parse_condition(condition: str, selection_names: set[str]) -> _AstNode:
    tokens = _tokenize_condition(condition)
    return _ConditionParser(tokens, selection_names).parse()


def _eval_ast(node: _AstNode, results: dict[str, bool], selection_names: set[str]) -> bool:
    if isinstance(node, _AstIdent):
        return bool(results.get(node.name, False))
    if isinstance(node, _AstNot):
        return not _eval_ast(node.operand, results, selection_names)
    if isinstance(node, _AstBinOp):
        if node.op == "and":
            return _eval_ast(node.left, results, selection_names) and _eval_ast(node.right, results, selection_names)
        return _eval_ast(node.left, results, selection_names) or _eval_ast(node.right, results, selection_names)
    targets = _expand_quantifier(node.pattern, selection_names)
    if node.mode == "1":
        return any(results.get(name, False) for name in targets)
    return all(results.get(name, False) for name in targets)


# ---------------------------------------------------------------------------
# Rule Parsing & Validation
# ---------------------------------------------------------------------------


def parse_sigma_rule(raw_yaml: str | bytes) -> SigmaRuleV2:
    """Parse and strictly validate a Sigma v2 YAML rule with ATT&CK v20.2 tags."""
    raw_text, data = _safe_load_sigma_yaml(raw_yaml)
    logsource_raw = data.get("logsource")
    if not isinstance(logsource_raw, dict):
        raise ValueError("Sigma rule missing logsource mapping")
    logsource = SigmaLogSourceV2.model_validate(logsource_raw)

    class_uid = _CATEGORY_TO_CLASS_UID[logsource.category]
    detection = data.get("detection")
    if not isinstance(detection, dict):
        raise ValueError("Sigma rule missing detection mapping")
    condition = detection.get("condition")
    if not isinstance(condition, str):
        raise ValueError("Sigma rule detection missing condition string")

    selection_names: set[str] = set()
    for sel_name, sel_body in detection.items():
        if sel_name == "condition":
            continue
        if not _IDENT_RE.match(sel_name):
            raise ValueError(f"Invalid selection identifier: {sel_name!r}")
        if not isinstance(sel_body, dict) or not sel_body:
            raise ValueError(f"Selection {sel_name!r} must be a non-empty mapping")
        for raw_field, value in sel_body.items():
            _, match_mod, require_all = _parse_field_and_modifiers(raw_field, class_uid)
            _validate_literal_value(value, match_mod, require_all)
        selection_names.add(sel_name)

    if not selection_names:
        raise ValueError("Sigma rule must declare at least one selection")
    _parse_condition(condition, selection_names)

    raw_date = data.get("date")
    if isinstance(raw_date, datetime):
        date_str = raw_date.date().isoformat()
    elif isinstance(raw_date, date):
        date_str = raw_date.isoformat()
    elif isinstance(raw_date, str):
        date_str = raw_date.strip()
    else:
        raise ValueError("Sigma rule missing valid ISO date")

    tags_raw = data.get("tags", [])
    if not isinstance(tags_raw, list):
        raise ValueError("Sigma rule tags must be a list")
    mitre = validate_mitre_attack_tags(tags_raw)

    fp_raw = data.get("falsepositives", [])
    if not isinstance(fp_raw, list):
        raise ValueError("Sigma rule falsepositives must be a list")

    return SigmaRuleV2(
        id=str(data.get("id", "")).strip(),
        title=str(data.get("title", "")).strip(),
        version=str(data.get("version", "1.0.0")).strip(),
        status=data.get("status", "experimental"),
        description=str(data.get("description", "")).strip(),
        author=str(data.get("author", "unknown")).strip(),
        date=date_str,
        level=data.get("level"),
        logsource=logsource,
        detection=detection,
        tags=mitre.tags,
        falsepositives=tuple(str(item).strip() for item in fp_raw),
        mitre=mitre,
        raw_yaml=raw_text,
    )


# ---------------------------------------------------------------------------
# OCSF v1.10.0 Field Resolution & Matching
# ---------------------------------------------------------------------------


def _resolve_ocsf_field(event: OcsfEvent, dotted_field: str) -> Any:
    current: Any = event.model_dump(mode="python")
    for part in dotted_field.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _match_single_value(actual: Any, expected: Any, modifier: str) -> bool:
    if expected is None:
        return actual is None
    if actual is None:
        return False
    if modifier == "cidr":
        if not isinstance(actual, str) or not isinstance(expected, str):
            return False
        try:
            addr = ipaddress.ip_address(actual.strip())
            net = ipaddress.ip_network(expected.strip(), strict=False)
        except ValueError:
            return False
        return addr.version == net.version and addr in net
    if isinstance(expected, int) and not isinstance(expected, bool):
        if isinstance(actual, bool):
            return False
        try:
            return int(actual) == expected
        except (TypeError, ValueError):
            return False
    actual_str = str(actual).lower()
    expected_str = str(expected).lower()
    if modifier == "exact":
        return actual_str == expected_str
    if modifier == "contains":
        return expected_str in actual_str
    if modifier == "startswith":
        return actual_str.startswith(expected_str)
    if modifier == "endswith":
        return actual_str.endswith(expected_str)
    raise ValueError(f"Unsupported modifier: {modifier!r}")


def _matches_predicate(actual: Any, expected: Any, modifier: str, require_all: bool) -> bool:
    items = expected if isinstance(expected, list) else [expected]
    if require_all:
        return all(_match_single_value(actual, item, modifier) for item in items)
    return any(_match_single_value(actual, item, modifier) for item in items)


# ---------------------------------------------------------------------------
# Injection-Safe Multi-SIEM Transpiler (Splunk SPL & Microsoft Sentinel KQL)
# ---------------------------------------------------------------------------


def _escape_spl_literal(value: str) -> str:
    if _CONTROL_CHAR_RE.search(value):
        raise ValueError("Control characters or lone surrogates rejected in SPL literal")
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _escape_kql_verbatim(value: str) -> str:
    if _CONTROL_CHAR_RE.search(value):
        raise ValueError("Control characters or lone surrogates rejected in KQL literal")
    return f"@'{value.replace(chr(39), chr(39) * 2)}'"


def _strip_spl_quoted(query: str) -> str:
    out: list[str] = []
    in_quote = False
    escaped = False
    for ch in query:
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quote = False
                out.append(" ")
        else:
            if ch == '"':
                in_quote = True
                out.append(" ")
            else:
                out.append(ch)
    if in_quote:
        raise ValueError("Generated SPL query has unbalanced quotes")
    return "".join(out)


def _strip_kql_verbatim_and_single(query: str) -> str:
    out: list[str] = []
    idx = 0
    length = len(query)
    while idx < length:
        if query[idx] == "@" and idx + 1 < length and query[idx + 1] == "'":
            idx += 2
            closed = False
            while idx < length:
                if query[idx] == "'":
                    if idx + 1 < length and query[idx + 1] == "'":
                        idx += 2
                        continue
                    idx += 1
                    closed = True
                    out.append(" ")
                    break
                idx += 1
            if not closed:
                raise ValueError("Generated KQL query has unbalanced verbatim literal")
        elif query[idx] == "'":
            idx += 1
            closed = False
            while idx < length:
                if query[idx] == "'":
                    idx += 1
                    closed = True
                    out.append(" ")
                    break
                idx += 1
            if not closed:
                raise ValueError("Generated KQL query has unbalanced string literal")
        else:
            out.append(query[idx])
            idx += 1
    return "".join(out)


def _verify_spl_safe(query: str) -> None:
    if len(query) > MAX_QUERY_LENGTH:
        raise ValueError(f"Generated SPL query exceeded {MAX_QUERY_LENGTH} chars")
    if _CONTROL_CHAR_RE.search(query):
        raise ValueError("Generated SPL query contains control characters")
    unquoted = _strip_spl_quoted(query)
    parts = unquoted.split("|")
    if len(parts) != 2 or not parts[1].strip().startswith("table "):
        raise ValueError("Generated SPL query contains unexpected pipe structure")
    for ch in (";", "[", "]", "`"):
        if ch in unquoted:
            raise ValueError(f"Generated SPL query contains forbidden unquoted token {ch!r}")
    lower_unquoted = f" {unquoted.lower()} "
    for kw in _FORBIDDEN_SPL_COMMANDS:
        if re.search(rf"\b{re.escape(kw)}\b", lower_unquoted):
            raise ValueError(f"Generated SPL query contains forbidden command {kw!r}")


def _verify_kql_safe(query: str) -> None:
    if len(query) > MAX_QUERY_LENGTH:
        raise ValueError(f"Generated KQL query exceeded {MAX_QUERY_LENGTH} chars")
    if _CONTROL_CHAR_RE.search(query.replace("\n", "")):
        raise ValueError("Generated KQL query contains control characters")
    unquoted = _strip_kql_verbatim_and_single(query)
    for forbidden in (";", "//", "/*", "*/", "`", "[", "]"):
        if forbidden in unquoted:
            raise ValueError(f"Generated KQL query contains forbidden unquoted token {forbidden!r}")
    lower_unquoted = unquoted.lower()
    for kw in _FORBIDDEN_KQL_KEYWORDS:
        if re.search(rf"\b{re.escape(kw)}\b", lower_unquoted):
            raise ValueError(f"Generated KQL query contains forbidden keyword {kw!r}")


def _spl_predicate(field: str, modifier: str, require_all: bool, value: Any) -> str:
    items = value if isinstance(value, list) else [value]
    clauses: list[str] = []
    for item in items:
        if item is None:
            clauses.append(f"isnull({field})")
        elif modifier == "cidr":
            net = str(ipaddress.ip_network(str(item).strip(), strict=False))
            clauses.append(f'cidrmatch("{net}", {field})')
        elif isinstance(item, int) and not isinstance(item, bool) and modifier == "exact":
            clauses.append(f"{field}={item}")
        else:
            esc = _escape_spl_literal(str(item))
            if modifier == "contains":
                clauses.append(f'{field}="*{esc}*"')
            elif modifier == "startswith":
                clauses.append(f'{field}="{esc}*"')
            elif modifier == "endswith":
                clauses.append(f'{field}="*{esc}"')
            else:
                clauses.append(f'{field}="{esc}"')
    joiner = " AND " if require_all else " OR "
    return f"({joiner.join(clauses)})" if len(clauses) > 1 else clauses[0]


def _kql_predicate(col: str, modifier: str, require_all: bool, value: Any) -> str:
    items = value if isinstance(value, list) else [value]
    clauses: list[str] = []
    for item in items:
        if item is None:
            clauses.append(f"isempty({col})")
        elif modifier == "cidr":
            net = ipaddress.ip_network(str(item).strip(), strict=False)
            fn = "ipv6_is_in_range" if net.version == 6 else "ipv4_is_in_range"
            clauses.append(f"{fn}({col}, '{net}')")
        elif isinstance(item, int) and not isinstance(item, bool) and modifier == "exact":
            clauses.append(f"{col} == {item}")
        else:
            lit = _escape_kql_verbatim(str(item))
            if modifier == "contains":
                clauses.append(f"{col} contains {lit}")
            elif modifier == "startswith":
                clauses.append(f"{col} startswith {lit}")
            elif modifier == "endswith":
                clauses.append(f"{col} endswith {lit}")
            else:
                clauses.append(f"{col} =~ {lit}")
    joiner = " and " if require_all else " or "
    return f"({joiner.join(clauses)})" if len(clauses) > 1 else clauses[0]


def _render_ast_query(
    node: _AstNode,
    selection_exprs: dict[str, str],
    selection_names: set[str],
    dialect: Literal["spl", "kql"],
) -> str:
    if isinstance(node, _AstIdent):
        return f"({selection_exprs[node.name]})"
    if isinstance(node, _AstNot):
        inner = _render_ast_query(node.operand, selection_exprs, selection_names, dialect)
        return f"NOT {inner}" if dialect == "spl" else f"not({inner})"
    if isinstance(node, _AstBinOp):
        left = _render_ast_query(node.left, selection_exprs, selection_names, dialect)
        right = _render_ast_query(node.right, selection_exprs, selection_names, dialect)
        op_str = node.op.upper() if dialect == "spl" else node.op
        return f"({left} {op_str} {right})"
    targets = _expand_quantifier(node.pattern, selection_names)
    joiner = (" AND " if node.mode == "all" else " OR ") if dialect == "spl" else (" and " if node.mode == "all" else " or ")
    return "(" + joiner.join(f"({selection_exprs[t]})" for t in targets) + ")"


def transpile_to_splunk_spl(rule: SigmaRuleV2) -> str:
    """Transpile a validated Sigma v2 rule into an injection-safe Splunk SPL query."""
    ls = rule.logsource
    key = (ls.product, ls.category)
    source_prefix = _SPL_SOURCE_TEMPLATES[key]
    table_fields = _SPL_TABLE_FIELDS[key]
    class_uid = _CATEGORY_TO_CLASS_UID[ls.category]
    field_map = _ALLOWED_FIELDS[class_uid]

    sel_exprs: dict[str, str] = {}
    selection_names: set[str] = set()
    for sel_name, sel_body in rule.detection.items():
        if sel_name == "condition":
            continue
        selection_names.add(sel_name)
        parts: list[str] = []
        for raw_field, val in sel_body.items():
            base_field, mod, req_all = _parse_field_and_modifiers(raw_field, class_uid)
            spec = field_map[base_field]
            spl_field = spec.spl_win if ls.product == "windows" else spec.spl_lnx
            parts.append(_spl_predicate(spl_field, mod, req_all, val))
        sel_exprs[sel_name] = " AND ".join(parts)

    ast = _parse_condition(rule.detection["condition"], selection_names)
    where_expr = _render_ast_query(ast, sel_exprs, selection_names, "spl")
    query = f"index=* {source_prefix} {where_expr} | table {table_fields}"
    _verify_spl_safe(query)
    return query


def transpile_to_sentinel_kql(rule: SigmaRuleV2) -> str:
    """Transpile a validated Sigma v2 rule into an injection-safe Microsoft Sentinel KQL query."""
    ls = rule.logsource
    key = (ls.product, ls.category)
    table = _KQL_TABLES[key]
    project_cols = _KQL_PROJECT_FIELDS[table]
    class_uid = _CATEGORY_TO_CLASS_UID[ls.category]
    field_map = _ALLOWED_FIELDS[class_uid]

    sel_exprs: dict[str, str] = {}
    selection_names: set[str] = set()
    for sel_name, sel_body in rule.detection.items():
        if sel_name == "condition":
            continue
        selection_names.add(sel_name)
        parts: list[str] = []
        for raw_field, val in sel_body.items():
            base_field, mod, req_all = _parse_field_and_modifiers(raw_field, class_uid)
            spec = field_map[base_field]
            if table == "Syslog":
                if base_field == "connection_info.direction_id":
                    parts.append("SyslogMessage contains @'syscall=42'")
                    continue
                if base_field == "activity_id" and ls.category == "file_event":
                    parts.append("SyslogMessage contains @'nametype=CREATE'")
                    continue
                if base_field == "severity_id":
                    parts.append(_kql_predicate("SeverityLevel", mod, req_all, val))
                    continue
                col = spec.kql_syslog
            else:
                if base_field == "activity_id" and ls.category == "file_event":
                    parts.append("ActionType == @'FileCreated'")
                    continue
                if base_field == "activity_id" and ls.category == "network_connection":
                    parts.append("ActionType == @'ConnectionSuccess'")
                    continue
                if base_field == "connection_info.direction_id":
                    parts.append("ActionType == @'ConnectionSuccess'")
                    continue
                col = spec.kql_mde
            parts.append(_kql_predicate(col, mod, req_all, val))
        sel_exprs[sel_name] = " and ".join(parts)

    ast = _parse_condition(rule.detection["condition"], selection_names)
    where_expr = _render_ast_query(ast, sel_exprs, selection_names, "kql")
    if table == "Syslog":
        query = (
            f"{table}\n"
            "| where ProcessName =~ @'auditd' and SyslogMessage contains @'type=SYSCALL'\n"
            f"| where {where_expr}\n"
            f"| project {project_cols}"
        )
    else:
        query = (
            f"{table}\n"
            f"| where {where_expr}\n"
            f"| project {project_cols}"
        )
    _verify_kql_safe(query)
    return query


def transpile_rule(rule: SigmaRuleV2) -> TranspiledQueryBundle:
    """Produce a verified SPL + KQL query bundle for a validated Sigma v2 rule."""
    ls = rule.logsource
    key = (ls.product, ls.category)
    return TranspiledQueryBundle(
        rule_id=rule.id,
        splunk_spl=transpile_to_splunk_spl(rule),
        sentinel_kql=transpile_to_sentinel_kql(rule),
        sentinel_table=_KQL_TABLES[key],
        splunk_source=_SPL_SOURCE_TEMPLATES[key],
        mitre_attack_version=ATTACK_VERSION,
        escaping_verified=True,
    )


# ---------------------------------------------------------------------------
# Built-in Rule Loader & Deterministic Evaluator
# ---------------------------------------------------------------------------


def load_builtin_rules() -> list[SigmaRuleV2]:
    """Load built-in Sigma v2 YAML rules cleanly from package resources."""
    rules_dir = resources.files("stcai.engine").joinpath("rules")
    loaded: list[SigmaRuleV2] = []
    entries = sorted(rules_dir.iterdir(), key=lambda p: p.name)
    for entry in entries:
        if entry.name.endswith((".yml", ".yaml")):
            raw_bytes = entry.read_bytes()
            loaded.append(parse_sigma_rule(raw_bytes))
    return loaded


def load_rules_from_dir(directory: Path) -> list[SigmaRuleV2]:
    """Load and validate all Sigma v2 YAML rules from a filesystem directory."""
    loaded: list[SigmaRuleV2] = []
    for path in sorted(directory.iterdir(), key=lambda p: p.name):
        if path.is_file() and path.suffix.lower() in (".yml", ".yaml"):
            loaded.append(parse_sigma_rule(path.read_bytes()))
    return loaded


class SigmaEngine:
    """Deterministic Sigma v2 rule evaluator with MITRE ATT&CK v20.2 & SPL/KQL output."""

    def __init__(self, rules: list[SigmaRuleV2] | None = None) -> None:
        self.rules: tuple[SigmaRuleV2, ...] = tuple(load_builtin_rules() if rules is None else rules)
        self._compiled: list[tuple[SigmaRuleV2, int, str, _AstNode, set[str], TranspiledQueryBundle]] = []
        for rule in self.rules:
            class_uid = _CATEGORY_TO_CLASS_UID[rule.logsource.category]
            os_type = _PRODUCT_TO_OS_TYPE[rule.logsource.product]
            sel_names = {k for k in rule.detection if k != "condition"}
            ast = _parse_condition(rule.detection["condition"], sel_names)
            bundle = transpile_rule(rule)
            self._compiled.append((rule, class_uid, os_type, ast, sel_names, bundle))

    def evaluate_event(
        self,
        event: OcsfEvent,
        *,
        ocsf_event_id: int | None = None,
        matched_node_key: str = "",
        root_node_key: str = "",
        evidence_sha256s: tuple[str, ...] | None = None,
    ) -> list[DetectionMatch]:
        """Evaluate all loaded Sigma v2 rules against one OCSF v1.10.0 event."""
        hostname = sanitize_str_for_pg(event.device.hostname.strip().lower(), max_chars=255)
        event_evidence = evidence_sha256s if evidence_sha256s is not None else (event.raw_sha256,)
        eff_matched = matched_node_key or f"event:{hostname}:{event.raw_sha256[:16]}"
        eff_root = root_node_key or eff_matched
        matches: list[DetectionMatch] = []

        for rule, class_uid, os_type, ast, sel_names, bundle in self._compiled:
            if event.class_uid != class_uid:
                continue
            if event.device.os.type != os_type:
                continue
            if event.metadata.log_name.strip().lower() != rule.logsource.service:
                continue

            sel_results: dict[str, bool] = {}
            for sel_name in sel_names:
                sel_body = rule.detection[sel_name]
                matched_all = True
                for raw_field, expected in sel_body.items():
                    base_field, mod, req_all = _parse_field_and_modifiers(raw_field, class_uid)
                    actual = _resolve_ocsf_field(event, base_field)
                    if not _matches_predicate(actual, expected, mod, req_all):
                        matched_all = False
                        break
                sel_results[sel_name] = matched_all

            if _eval_ast(ast, sel_results, sel_names):
                fp_payload = json.dumps(
                    {
                        "rule_id": rule.id,
                        "rule_version": rule.version,
                        "hostname": hostname,
                        "event_ref": str(ocsf_event_id) if ocsf_event_id is not None else event.raw_sha256,
                        "root_node_key": eff_root,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
                fingerprint = hashlib.sha256(fp_payload.encode("utf-8")).hexdigest()
                matched_sels = tuple(sorted(name for name, ok in sel_results.items() if ok))
                matches.append(
                    DetectionMatch(
                        alert_fingerprint=fingerprint,
                        rule_id=rule.id,
                        rule_version=rule.version,
                        rule_title=rule.title,
                        severity=rule.level,
                        hostname=hostname,
                        ocsf_event_id=ocsf_event_id,
                        raw_sha256=event.raw_sha256,
                        root_node_key=eff_root,
                        matched_node_key=eff_matched,
                        event_time=event.event_time,
                        mitre=rule.mitre,
                        evidence_sha256s=event_evidence,
                        transpiled=bundle,
                        matched_selections=matched_sels,
                    )
                )

        return matches


__all__ = [
    "SigmaEngine",
    "load_builtin_rules",
    "load_rules_from_dir",
    "parse_sigma_rule",
    "transpile_rule",
    "transpile_to_sentinel_kql",
    "transpile_to_splunk_spl",
    "validate_mitre_attack_tags",
]
