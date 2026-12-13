"""Run Sigma rules for Microsoft 365, Entra ID and Okta offline, strictly.

Sigma is the community's shared rule format. Case Zero runs the subset that
the SigmaHQ cloud rules use, against the raw records in the evidence, and
refuses everything else by name: a rule that can't be evaluated exactly is
never evaluated approximately.

Supported:

* log sources ``product: m365`` (Unified Audit Log), ``product: azure`` with
  ``service: signinlogs`` or ``auditlogs`` (Entra ID), and ``product: okta``;
* search identifiers as a map, a list of maps, or a list of keywords;
* values with ``*`` and ``?`` wildcards, ``null``, numbers and booleans;
* modifiers ``contains``, ``startswith``, ``endswith``, ``all``, ``re``
  (patterns that can backtrack catastrophically are refused), ``cidr``,
  ``exists``, ``lt``, ``lte``, ``gt``, ``gte``;
* conditions with ``and``, ``or``, ``not``, parentheses, ``1 of``/``all of``
  a pattern or ``them``.

Refused, with the reason: other log sources, correlation and aggregation
(``|`` in a condition), any other modifier, YAML anchors, aliases, tags and
multi-document files.

Loading a rule never runs code, and a rule only reads records.
"""

from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

from casezero.detections import Detection, Finding
from casezero.model import Source
from casezero.safe_text import one_line

MAX_RULE_BYTES = 256 * 1024
LEVELS = {"informational": "low", "low": "low", "medium": "medium", "high": "high", "critical": "high"}
MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cidr", "exists", "lt", "lte", "gt", "gte"}
NESTED = re.compile(r"\((?:[^()\\]|\\.)*[+*}]\)\s*[+*{]")
TACTIC_PHASE = {
    "initial_access": "initial_access", "execution": "execution", "persistence": "persistence",
    "privilege_escalation": "privilege_escalation", "defense_evasion": "defense_evasion",
    "credential_access": "credential_access", "discovery": "discovery", "lateral_movement": "lateral_movement",
    "collection": "collection", "exfiltration": "exfiltration", "impact": "impact",
    "command_and_control": "command_and_control",
}


class SigmaError(ValueError):
    """The rule uses something Case Zero refuses to evaluate."""


# ------------------------------------------------------------------ strict YAML subset

_KEY = re.compile(r"^(?P<key>[^\s#'\"][^:#]*?|'[^']*'|\"[^\"]*\")\s*:(?:\s+(?P<rest>.*))?$")


def _scalar(text: str) -> Any:
    text = text.strip()
    if not text:
        return None
    if text[0] in "&*!":
        raise SigmaError(f"YAML anchors, aliases and tags are not supported: {one_line(text, 40)!r}")
    if text[0] == "'":
        if not text.endswith("'") or len(text) < 2:
            raise SigmaError(f"unterminated quoted string: {one_line(text, 40)!r}")
        return text[1:-1].replace("''", "'")
    if text[0] == '"':
        try:
            return json.loads(text)
        except ValueError:
            raise SigmaError(f"bad double-quoted string: {one_line(text, 40)!r}") from None
    if text[0] == "[":
        if not text.endswith("]"):
            raise SigmaError("multi-line flow sequences are not supported")
        inner = text[1:-1].strip()
        return [_scalar(part) for part in _split_flow(inner)] if inner else []
    if text[0] == "{":
        raise SigmaError("flow mappings are not supported")
    if text in ("null", "~", "Null", "NULL"):
        return None
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"-?\d+\.\d+", text):
        return float(text)
    return text


def _split_flow(inner: str) -> list[str]:
    parts, current, quote = [], "", ""
    for char in inner:
        if quote:
            current += char
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
            current += char
        elif char == ",":
            parts.append(current)
            current = ""
        elif char in "[]{}":
            raise SigmaError("nested flow collections are not supported")
        else:
            current += char
    parts.append(current)
    return parts


def _strip_comment(line: str) -> str:
    out, quote = "", ""
    for i, char in enumerate(line):
        if quote:
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
        elif char == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out += char
    return out.rstrip()


def load_yaml(text: str) -> Any:
    """Parse the block-style YAML that Sigma rules are written in; refuse anything else."""
    if "\t" in text.replace("\t#", ""):
        for line in text.splitlines():
            if line[: len(line) - len(line.lstrip())].count("\t"):
                raise SigmaError("tabs in indentation are not valid YAML")
    raw = text.splitlines()
    lines: list[tuple[int, str]] = []
    i = 0
    while i < len(raw):
        line = raw[i]
        stripped = _strip_comment(line)
        if stripped.strip() == "---":
            if lines:
                raise SigmaError("multi-document files are not supported")
            i += 1
            continue
        if stripped.strip() in ("", "..."):
            i += 1
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        content = stripped.strip()
        # Block scalars (| or >): gather the indented lines that follow.
        if re.search(r":\s+[|>][+-]?$", content) or content in ("|", ">") or re.match(r"^-\s+[|>][+-]?$", content):
            folded = content.rstrip("+-").endswith(">")
            block, j = [], i + 1
            while j < len(raw) and (not raw[j].strip() or len(raw[j]) - len(raw[j].lstrip(" ")) > indent):
                block.append(raw[j].strip())
                j += 1
            value = (" " if folded else "\n").join(b for b in block if b) if block else ""
            content = re.sub(r"[|>][+-]?$", "", content).rstrip() + " " + json.dumps(value)
            i = j
        else:
            i += 1
        lines.append((indent, content))
    value, rest = _block(lines, 0, lines[0][0] if lines else 0)
    if rest != len(lines):
        raise SigmaError("unexpected indentation")
    return value


def _block(lines: list[tuple[int, str]], start: int, indent: int) -> tuple[Any, int]:
    if start >= len(lines):
        return None, start
    if lines[start][1].startswith("- ") or lines[start][1] == "-":
        items, i = [], start
        while i < len(lines) and lines[i][0] == indent and (lines[i][1].startswith("- ") or lines[i][1] == "-"):
            body = lines[i][1][1:].strip()
            if not body:
                value, i = _block(lines, i + 1, lines[i + 1][0] if i + 1 < len(lines) else indent + 2)
                items.append(value)
                continue
            if _KEY.match(body) and not body.startswith(("'", '"')) or (_KEY.match(body) and body[0] in "'\""
                                                                         and ":" in body):
                # "- key: value" starts a mapping indented to the key.
                inner = indent + 2
                sub = [(inner, body)]
                j = i + 1
                while j < len(lines) and lines[j][0] >= inner:
                    sub.append(lines[j])
                    j += 1
                value, used = _block(sub, 0, inner)
                if used != len(sub):
                    raise SigmaError("unexpected indentation in a list item")
                items.append(value)
                i = j
            else:
                items.append(_scalar(body))
                i += 1
        return items, i
    mapping: dict[str, Any] = {}
    i = start
    while i < len(lines) and lines[i][0] == indent:
        match = _KEY.match(lines[i][1])
        if not match:
            raise SigmaError(f"expected 'key: value', got {one_line(lines[i][1], 60)!r}")
        key = match.group("key").strip()
        if key[0] in "'\"":
            key = _scalar(key)
        if key in mapping:
            raise SigmaError(f"duplicate key {key!r}")
        rest = match.group("rest")
        if rest is not None and rest.strip():
            mapping[key] = _scalar(rest)
            i += 1
        elif i + 1 < len(lines) and (lines[i + 1][0] > indent or
                                     (lines[i + 1][0] == indent and lines[i + 1][1].startswith("-"))):
            mapping[key], i = _block(lines, i + 1, lines[i + 1][0])
        else:
            mapping[key] = None
            i += 1
    if i < len(lines) and lines[i][0] > indent:
        raise SigmaError("unexpected indentation")
    return mapping, i


# ------------------------------------------------------------------ rules

@dataclass
class Rule:
    id: str
    title: str
    level: str
    source: Source
    description: str
    phase: str
    path: str
    match: Callable[[dict[str, Any]], bool]
    tags: list[str] = field(default_factory=list)
    sha256: str = ""


def _source(logsource: Any) -> Source:
    if not isinstance(logsource, dict):
        raise SigmaError("no logsource")
    product = str(logsource.get("product") or "").lower()
    service = str(logsource.get("service") or "").lower()
    category = logsource.get("category")
    if category:
        raise SigmaError(f"logsource category {category!r} is not supported")
    if product == "m365":
        return Source.UNIFIED_AUDIT_LOG
    if product == "azure" and service in ("signinlogs", "signin"):
        return Source.ENTRA_SIGNIN
    if product == "azure" and service in ("auditlogs", "audit"):
        return Source.ENTRA_AUDIT
    if product == "okta":
        return Source.OKTA
    if product == "gcp" and service.startswith("google_workspace"):
        raise SigmaError(f"logsource product=gcp service={service} expects Google Cloud Logging field names; Case Zero "
                         "reads the Workspace Reports API export, whose fields differ")
    raise SigmaError(f"logsource product={product or '?'} service={service or '?'} is not in the evidence Case Zero reads")


# ------------------------------------------------------------------ fields

# The fields each export really has (top-level names, compared without case). A rule that names any other
# field is refused: SigmaHQ's cloud rules are written against several schemas (Log Analytics columns, Azure
# Activity Log, Defender for Cloud Apps alerts), and evaluating one against records that don't have its
# fields would quietly never match, which reads as "nothing found".
FIELDS: dict[Source, frozenset[str]] = {
    Source.ENTRA_SIGNIN: frozenset(n.lower() for n in (
        "id", "createdDateTime", "userPrincipalName", "userDisplayName", "userId", "appDisplayName", "appId",
        "ipAddress", "clientAppUsed", "userAgent", "correlationId", "isInteractive", "authenticationRequirement",
        "conditionalAccessStatus", "status", "location", "deviceDetail", "mfaDetail", "riskLevelDuringSignIn",
        "riskLevelAggregated", "riskState", "riskDetail", "riskEventTypes", "riskEventTypes_v2",
        "uniqueTokenIdentifier", "resourceDisplayName", "resourceId", "autonomousSystemNumber",
        "networkLocationDetails", "authenticationDetails", "authenticationProtocol", "signInEventTypes",
        "appliedConditionalAccessPolicies", "crossTenantAccessType", "incomingTokenType", "originalTransferMethod",
        "tokenIssuerType", "signInIdentifier", "signInIdentifierType", "authenticationMethodsUsed",
        "servicePrincipalId", "servicePrincipalName", "homeTenantId", "resourceTenantId")),
    Source.ENTRA_AUDIT: frozenset(n.lower() for n in (
        "id", "category", "correlationId", "result", "resultReason", "activityDisplayName", "activityDateTime",
        "loggedByService", "operationType", "initiatedBy", "targetResources", "additionalDetails")),
    Source.UNIFIED_AUDIT_LOG: frozenset(n.lower() for n in (
        "CreationTime", "CreationDate", "Id", "Operation", "Operations", "OrganizationId", "RecordType",
        "ResultStatus", "UserKey", "UserType", "Version", "Workload", "UserId", "UserIds", "ClientIP",
        "ClientIPAddress", "ActorIpAddress", "ObjectId", "ApplicationId", "AppId", "ClientAppId", "Parameters",
        "ExtendedProperties", "ModifiedProperties", "DeviceProperties", "Actor", "Target", "Item", "Folders",
        "OperationProperties", "AffectedItems", "SessionId", "LogonType", "InternalLogonType", "MailboxOwnerUPN",
        "MailboxGuid", "ClientInfoString", "UserAgent", "SiteUrl", "SourceFileName", "SourceFileExtension",
        "SourceRelativeUrl", "ExternalAccess", "OriginatingServer", "CrossMailboxOperation", "DestFolder",
        "Directionality", "DeliveryAction", "RequestType", "Subject", "P1Sender", "P2Sender", "Recipients",
        "NetworkMessageId", "AppAccessContext", "AuditData")),
}
# Okta's System Log is one well-defined schema; any field path is taken as written.

# Log Analytics column names whose meaning in the Graph export is exactly one field.
ALIASES: dict[Source, dict[str, str]] = {
    Source.ENTRA_SIGNIN: {"resulttype": "status.errorCode", "resultdescription": "status.failureReason",
                          "clientapp": "clientAppUsed", "username": "userPrincipalName",
                          "ipaddress": "ipAddress", "useridentity": "userPrincipalName"},
    Source.ENTRA_AUDIT: {"activitydisplayname": "activityDisplayName", "operationname": "activityDisplayName",
                         "initiatedby": "initiatedBy", "resultreason": "resultReason"},
}
# Fields that are objects or lists in the export: comparing one whole to a single value can't match.
STRUCTURED: dict[Source, frozenset[str]] = {
    Source.ENTRA_SIGNIN: frozenset({"status", "location", "devicedetail", "mfadetail", "networklocationdetails",
                                    "appliedconditionalaccesspolicies", "authenticationdetails"}),
    Source.ENTRA_AUDIT: frozenset({"initiatedby", "targetresources", "additionaldetails"}),
}
SCHEMA_NAMES = {Source.ENTRA_SIGNIN: "Entra sign-in export", Source.ENTRA_AUDIT: "Entra audit export",
                Source.UNIFIED_AUDIT_LOG: "Unified Audit Log"}


def resolve_field(source: Source, name: str, where: str, whole_value: bool = True) -> str:
    """The field path to read in Case Zero's records, or SigmaError naming a field they don't have."""
    if name.lower().startswith("properties."):  # Log Analytics nests the export's fields under properties
        name = name[len("properties."):]
    lowered = name.lower()
    if whole_value and lowered in STRUCTURED.get(source, ()):
        raise SigmaError(f"{where}: field {name!r} is an object or list in the {SCHEMA_NAMES[source]}, and the rule "
                         "compares it to a single value (it was written for another log schema)")
    alias = ALIASES.get(source, {}).get(lowered)
    if alias:
        return alias
    known = FIELDS.get(source)
    if known is None or lowered.split(".", 1)[0] in known:
        return name
    raise SigmaError(f"{where}: field {name!r} is not in the {SCHEMA_NAMES[source]} records Case Zero reads "
                     "(the rule was written for another log schema)")


def _lookup(record: dict[str, Any], name: str) -> list[Any]:
    """Values of a Sigma field in a raw record: case-insensitive, dotted paths, Log Analytics 'properties.' too."""
    found: list[Any] = []
    for candidate in (name, name[len("properties."):] if name.lower().startswith("properties.") else None):
        if not candidate:
            continue
        current: list[Any] = [record]
        for part in candidate.split("."):
            nxt = []
            for item in current:
                if isinstance(item, dict):
                    if part in item:
                        nxt.append(item[part])
                    else:
                        lowered = part.lower()
                        nxt.extend(v for k, v in item.items() if isinstance(k, str) and k.lower() == lowered)
                elif isinstance(item, list):
                    for element in item:
                        if isinstance(element, dict):
                            nxt.extend(v for k, v in element.items() if isinstance(k, str) and k.lower() == part.lower())
            current = nxt
        found.extend(current)
        if found:
            break
    flat: list[Any] = []
    for value in found:
        flat.extend(value if isinstance(value, list) else [value])
    return flat


def _wildcard(pattern: str) -> re.Pattern[str]:
    out, i = "", 0
    while i < len(pattern):
        char = pattern[i]
        if char == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out += re.escape(pattern[i + 1])
            i += 2
            continue
        out += ".*" if char == "*" else "." if char == "?" else re.escape(char)
        i += 1
    return re.compile(out, re.IGNORECASE | re.DOTALL)


def _value_test(modifiers: list[str], expected: Any, where: str) -> Callable[[Any], bool]:
    kinds = [m for m in modifiers if m != "all"]
    if len(kinds) > 1:
        raise SigmaError(f"{where}: combined modifiers {'|'.join(kinds)} are not supported")
    kind = kinds[0] if kinds else None
    if kind in ("lt", "lte", "gt", "gte"):
        if not isinstance(expected, (int, float)) or isinstance(expected, bool):
            raise SigmaError(f"{where}: |{kind} needs a number")
        compare = {"lt": lambda a: a < expected, "lte": lambda a: a <= expected,
                   "gt": lambda a: a > expected, "gte": lambda a: a >= expected}[kind]

        def numeric(actual: Any) -> bool:
            try:
                return compare(float(actual))
            except (TypeError, ValueError):
                return False
        return numeric
    if kind == "cidr":
        try:
            network = ipaddress.ip_network(str(expected), strict=False)
        except ValueError:
            raise SigmaError(f"{where}: {expected!r} is not a CIDR range") from None

        def in_network(actual: Any) -> bool:
            try:
                return ipaddress.ip_address(str(actual).strip()) in network
            except ValueError:
                return False
        return in_network
    if kind == "re":
        if not isinstance(expected, str) or NESTED.search(expected) or len(expected) > 1000:
            raise SigmaError(f"{where}: regular expression refused (it could backtrack catastrophically)")
        try:
            pattern = re.compile(expected)
        except re.error as exc:
            raise SigmaError(f"{where}: bad regular expression: {exc}") from None
        return lambda actual: isinstance(actual, str) and bool(pattern.search(actual))
    if expected is None:
        return lambda actual: actual is None or actual == ""
    if isinstance(expected, bool) or isinstance(expected, (int, float)):
        return lambda actual: actual == expected or str(actual).lower() == str(expected).lower()
    if not isinstance(expected, str):
        raise SigmaError(f"{where}: values must be strings, numbers, booleans or null")
    body = expected
    if kind == "contains":
        body = f"*{expected}*"
    elif kind == "startswith":
        body = f"{expected}*"
    elif kind == "endswith":
        body = f"*{expected}"
    pattern = _wildcard(body)
    return lambda actual: actual is not None and not isinstance(actual, (dict, list)) and bool(
        pattern.fullmatch(str(actual).lower() if isinstance(actual, bool) else str(actual)))


def _field_test(key: str, expected: Any, where: str, source: Source) -> Callable[[dict[str, Any]], bool]:
    name, *modifiers = key.split("|")
    name = resolve_field(source, name, where, whole_value="exists" not in modifiers)
    unknown = [m for m in modifiers if m not in MODIFIERS]
    if unknown:
        raise SigmaError(f"{where}: modifier |{unknown[0]} is not supported")
    if "exists" in modifiers:
        if not isinstance(expected, bool):
            raise SigmaError(f"{where}: |exists needs true or false")
        return lambda record: bool(_lookup(record, name)) == expected
    values = expected if isinstance(expected, list) else [expected]
    if not values:
        raise SigmaError(f"{where}: empty value list")
    tests = [_value_test(modifiers, v, where) for v in values]
    every = "all" in modifiers

    def check(record: dict[str, Any]) -> bool:
        actual = _lookup(record, name)
        if not actual:
            actual = [None]
        hits = [any(test(a) for a in actual) for test in tests]
        return all(hits) if every else any(hits)
    return check


def _strings(value: Any, depth: int = 0) -> Iterator[str]:
    if depth > 8:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v, depth + 1)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v, depth + 1)


def _search(name: str, spec: Any, source: Source) -> Callable[[dict[str, Any]], bool]:
    where = f"selection {name!r}"
    if isinstance(spec, dict):
        tests = [_field_test(str(k), v, where, source) for k, v in spec.items()]
        return lambda record: all(t(record) for t in tests)
    if isinstance(spec, list) and spec and all(isinstance(item, dict) for item in spec):
        alternatives = [_search(name, item, source) for item in spec]
        return lambda record: any(t(record) for t in alternatives)
    if isinstance(spec, list) and spec and all(isinstance(item, (str, int)) for item in spec):
        patterns = [_wildcard(f"*{item}*") for item in spec]
        return lambda record: any(p.fullmatch(s) for p in patterns for s in _strings(record))
    if isinstance(spec, str):
        pattern = _wildcard(f"*{spec}*")
        return lambda record: any(pattern.fullmatch(s) for s in _strings(record))
    raise SigmaError(f"{where} has a shape Case Zero doesn't evaluate")


_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _condition(text: str, searches: dict[str, Callable[[dict[str, Any]], bool]]) -> Callable[[dict[str, Any]], bool]:
    if "|" in text:
        raise SigmaError("aggregations and correlations ('|' in the condition) are not supported")
    tokens, position = [], 0
    while position < len(text):
        match = _TOKEN.match(text, position)
        if not match:
            if text[position:].strip():
                raise SigmaError(f"can't read the condition near {one_line(text[position:], 30)!r}")
            break
        tokens.append(match.group(1))
        position = match.end()
    index = 0

    def peek() -> str | None:
        return tokens[index].lower() if index < len(tokens) else None

    def take() -> str:
        nonlocal index
        if index >= len(tokens):
            raise SigmaError("the condition ends too early")
        index += 1
        return tokens[index - 1]

    def group(pattern: str) -> list[Callable]:
        names = list(searches) if pattern == "them" else [n for n in searches if fnmatch.fnmatchcase(n, pattern)]
        if not names:
            raise SigmaError(f"condition refers to {pattern!r}, which matches no selection")
        return [searches[n] for n in names]

    def atom() -> Callable:
        token = take()
        low = token.lower()
        if low == "(":
            inner = expr()
            if take() != ")":
                raise SigmaError("unbalanced parentheses in the condition")
            return inner
        if low == "not":
            inner = atom()
            return lambda r: not inner(r)
        if low in ("1", "all") and peek() == "of":
            take()
            members = group(take())
            if low == "1":
                return lambda r: any(m(r) for m in members)
            return lambda r: all(m(r) for m in members)
        if re.fullmatch(r"\d+", low):
            raise SigmaError(f"'{token} of' is not supported; only '1 of' and 'all of'")
        if token not in searches:
            raise SigmaError(f"condition refers to {token!r}, which isn't defined")
        return searches[token]

    def conj() -> Callable:
        parts = [atom()]
        while peek() == "and":
            take()
            parts.append(atom())
        return parts[0] if len(parts) == 1 else (lambda r: all(p(r) for p in parts))

    def expr() -> Callable:
        parts = [conj()]
        while peek() == "or":
            take()
            parts.append(conj())
        return parts[0] if len(parts) == 1 else (lambda r: any(p(r) for p in parts))

    result = expr()
    if index != len(tokens):
        raise SigmaError(f"unexpected {tokens[index]!r} in the condition")
    return result


def compile_rule(text: str, path: str = "rule") -> Rule:
    if len(text.encode("utf-8")) > MAX_RULE_BYTES:
        raise SigmaError("rule file too large")
    doc = load_yaml(text)
    if not isinstance(doc, dict):
        raise SigmaError("not a Sigma rule")
    if "correlation" in doc or doc.get("action"):
        raise SigmaError("correlation rules and rule collections are not supported")
    title = doc.get("title")
    detection = doc.get("detection")
    if not isinstance(title, str) or not isinstance(detection, dict):
        raise SigmaError("a Sigma rule needs a title and a detection")
    source = _source(doc.get("logsource"))
    condition = detection.get("condition")
    if isinstance(condition, list):
        if len(condition) != 1:
            raise SigmaError("several conditions in one rule are not supported")
        condition = condition[0]
    if not isinstance(condition, str):
        raise SigmaError("detection has no condition")
    for key in ("timeframe",):
        if key in detection:
            raise SigmaError(f"detection {key} is not supported")
    searches = {str(name): _search(str(name), spec, source) for name, spec in detection.items() if name != "condition"}
    match = _condition(condition, searches)
    tags = [str(t) for t in doc.get("tags") or []]
    phase = next((TACTIC_PHASE[t.split(".", 1)[1].replace("-", "_")] for t in tags
                  if t.startswith("attack.") and t.split(".", 1)[1].replace("-", "_") in TACTIC_PHASE), "execution")
    rule_id = str(doc.get("id") or re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_"))
    level = LEVELS.get(str(doc.get("level") or "medium").lower(), "medium")
    return Rule(rule_id, title, level, source, str(doc.get("description") or title), phase, path, match, tags,
                hashlib.sha256(text.encode("utf-8")).hexdigest())


def load_rules(paths: list[Path]) -> tuple[list[Rule], list[dict[str, str]]]:
    """Every rule under the paths, compiled; and every rule refused, with the reason."""
    files: list[Path] = []
    for path in paths:
        path = Path(path)
        if path.is_dir():
            files += sorted(p for p in path.rglob("*") if p.suffix.lower() in (".yml", ".yaml") and p.is_file())
        elif path.is_file():
            files.append(path)
        else:
            raise SigmaError(f"{path} doesn't exist")
    rules, refused = [], []
    for file in files:
        try:
            rules.append(compile_rule(file.read_text(encoding="utf-8"), str(file)))
        except (SigmaError, UnicodeDecodeError, RecursionError) as exc:
            refused.append({"path": str(file), "reason": str(exc)})
    return rules, refused


# ------------------------------------------------------------------ running against evidence

def _record_view(source: Source, record: dict[str, Any]) -> dict[str, Any]:
    """The record as Sigma fields see it: UAL rules read AuditData's fields at the top level."""
    if source is Source.UNIFIED_AUDIT_LOG:
        audit = record.get("AuditData")
        if isinstance(audit, str):
            try:
                audit = json.loads(audit)
            except ValueError:
                audit = None
        if isinstance(audit, dict):
            return {**record, **audit}
    return record


def matches(rules: list[Rule], evidence: Path) -> dict[str, list[Rule]]:
    """Event ID to the rules each raw record matches."""
    from casezero.ingest import _candidate_files
    from casezero.model import canonical_hash
    from casezero.parsers import PARSERS
    from casezero.reader import InputLimitError, iter_records

    wanted = {rule.source for rule in rules}
    found: dict[str, list[Rule]] = {}
    for path in _candidate_files(Path(evidence)):
        try:
            for _, record in iter_records(path, path.name, []):
                parser = next((p for p in PARSERS if p.matches(record)), None)
                if parser is None or parser.SOURCE not in wanted:
                    continue
                view = _record_view(parser.SOURCE, record)
                hit = [rule for rule in rules if rule.source is parser.SOURCE and rule.match(view)]
                if hit:
                    found[f"{parser.SOURCE.value}:{canonical_hash(record)[:16]}"] = hit
        except InputLimitError:
            continue
    return found


class SigmaSet:
    """Sigma rules as Case Zero detections, matched against the evidence's raw records."""

    def __init__(self, rules: list[Rule], refused: list[dict[str, str]], evidence: Path):
        self.rules = rules
        self.refused = refused
        self.hits = matches(rules, evidence) if rules else {}

    def detections(self) -> list[Detection]:
        out = []
        for rule in self.rules:
            out.append(Detection(f"sigma.{rule.id}", rule.title, rule.phase, (rule.source,),
                                 self._runner(rule), f"Sigma rule ({rule.path}): {rule.description}"))
        return out

    def _runner(self, rule: Rule):
        def run(ctx):
            by_id = {event.event_id: event for event in ctx.events}
            for event_id, rules in sorted(self.hits.items()):
                if rule in rules and event_id in by_id:
                    event = by_id[event_id]
                    # Recorded as low whatever the rule's level: community rules are written for other tenants and
                    # are often noisy, so they point an analyst at records but never decide a verdict. A rule that
                    # should count becomes a custom check, tested against examples (case-zero checks test).
                    yield Finding(f"sigma.{rule.id}", f"Sigma: {rule.title}", "low", rule.phase, event.user,
                                  event.timestamp,
                                  f"Sigma rule '{rule.title}' (level {rule.level}) matched {event.operation}"
                                  + (f" from {event.ip}" if event.ip else "") + ".",
                                  [event_id], [],
                                  {"sigma_id": rule.id, "sigma_file": rule.path, "sigma_level": rule.level})
        return run

    @property
    def sha256(self) -> str:
        """One fingerprint for the rules that ran, so a case says exactly which rule set produced it."""
        digest = hashlib.sha256()
        for rule in sorted(self.rules, key=lambda r: r.path):
            digest.update(rule.path.encode() + b"\0" + rule.sha256.encode())
        return digest.hexdigest()

    def summary(self) -> dict[str, Any]:
        return {"rules": [r.id for r in self.rules], "refused": self.refused, "matched_records": len(self.hits),
                "sha256": self.sha256}
