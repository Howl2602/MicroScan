import asyncio
import hashlib
import html
import ipaddress
import inspect
import json
import math
import re
import socket
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, unquote, urljoin, urlsplit, urlunsplit

import httpx
import yaml
from yaml.events import AliasEvent


DEFAULT_WORDLIST = (
    "robots.txt\n"
    "sitemap.xml\n"
    "swagger\n"
    "swagger.json\n"
    "openapi.json\n"
    "openapi.yaml\n"
    "openapi.yml\n"
    "swagger.yaml\n"
    "swagger.yml\n"
    "api-docs\n"
    "docs\n"
    "static/\n"
    "assets/\n"
    "backup.zip\n"
    "backup.tar.gz\n"
    "config.bak\n"
    ".env.bak"
)
REMOTE_OPENAPI_DOCUMENT_PATHS = (
    "openapi.json",
    "openapi.yaml",
    "openapi.yml",
    "swagger.json",
    "swagger.yaml",
    "swagger.yml",
)
WORDLIST_DIRECTORY = Path(__file__).resolve().parent / "wordlist"
DEFAULT_WORDLIST_FILE = "httparchive_apiroutes_2026_02_27.txt"
DEFAULT_WORDLIST_LIMIT = 100
MAX_WORDLIST_ENTRIES = 1000
MAX_BODY_BYTES = 1024 * 1024
MAX_OPENAPI_DOCUMENT_BYTES = MAX_BODY_BYTES
MAX_OPENAPI_DOCUMENTS = 20
MAX_OPENAPI_ENDPOINTS = 500
MAX_OPENAPI_YAML_EVENTS = 100_000
MAX_OPENAPI_YAML_ALIASES = 100
MAX_OPENAPI_FIELDS = 100
MAX_SCRIPTS = 10
MAX_JS_ENDPOINTS = 100
MAX_HTML_ENDPOINTS = 100
MAX_EXECUTION_SECONDS = 60
MAX_CONFIGURABLE_EXECUTION_SECONDS = 300
MAX_EVIDENCE_CHARS = 180
MAX_KITERUNNER_SEEDS = 20
IPV6_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")
OPENAPI_METHODS = (
    "get",
    "put",
    "post",
    "delete",
    "options",
    "head",
    "patch",
    "trace",
)

SECRET_PATTERN = re.compile(
    r"(?i)(authorization|cookie|password|passwd|token|api[_-]?key|access[_-]?key|private[_-]?key|secret)"
    r"(\s*[:=]\s*|\s+)([\"']?)[^\"'\s,;}]+"
)
QUOTED_SECRET_PATTERN = re.compile(
    r"""(?i)(authorization|cookie|password|passwd|token|api[_-]?key|access[_-]?key|private[_-]?key|secret)"""
    r"""(\s*[:=]\s*)(["'])(.*?)\3"""
)
SCRIPT_PATTERN = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))""",
    re.IGNORECASE,
)
HTML_ENDPOINT_PATTERN = re.compile(
    r"""<\s*(a|form)\b[^>]*?\b(href|action)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))[^>]*>""",
    re.IGNORECASE,
)
JS_PATTERNS = (
    re.compile(r"""(?i)\bfetch\s*\(\s*["'`]([^"'`]+)["'`]"""),
    re.compile(r"""(?i)\baxios(?:\.\w+)?\s*\(\s*["'`]([^"'`]+)["'`]"""),
    re.compile(r"""(?i)\b(?:API_BASE|API_URL|BASE_URL|baseURL|baseUrl)\s*[:=]\s*["'`]([^"'`]+)["'`]"""),
    re.compile(r"""(?i)\.open\s*\(\s*["'`](?:GET|POST|PUT|PATCH|DELETE)["'`]\s*,\s*["'`]([^"'`]+)["'`]"""),
    re.compile(r"""["'`]((?:https?://[^"'`\s]+|/?(?:api|v\d+)(?:/[^"'`\s]*)?))["'`]"""),
)
JS_BASE_CONSTANT_PATTERN = re.compile(
    r"""(?i)\b(?:const|let|var)\s+([A-Z_$][\w$]*(?:API|BASE|URL)[A-Z_$\w]*)\s*=\s*(["'])([^"']+)\2"""
)
JS_BASE_ASSIGNMENT_PATTERN = re.compile(
    r"""(?i)\b(API_BASE|API_URL|BASE_URL|baseURL|baseUrl)\s*[:=]\s*(["'])([^"']+)\2"""
)
STATIC_TEMPLATE_CONSTANT_PATTERN = re.compile(r"\$\{([A-Z_$][\w$]*)\}")
DYNAMIC_TEMPLATE_PATTERN = re.compile(
    r"""\$\{[^}]*\}|\{[A-Za-z_$][\w$]*\}|(?<![\w]):[A-Za-z_$][\w$]*(?=/|$)"""
)


@dataclass(frozen=True)
class FetchResult:
    status_code: int | None
    content_type: str | None
    size: int
    elapsed_ms: float
    body: bytes
    error: str | None = None
    redirected: bool = False
    truncated: bool = False
    allow: str | None = None

    def signature_for(self, url: str):
        body = self.body.decode("utf-8", errors="replace")
        path = urlsplit(url).path or "/"
        for variant in {path, quote(path, safe="/"), quote(path, safe=""), unquote(path)}:
            if variant:
                body = body.replace(variant, "<PATH>")
        return (
            self.status_code,
            self.content_type,
            len(body),
            hashlib.sha256(body.encode("utf-8")).hexdigest(),
        )


def normalize_origin(target: str) -> str:
    candidate = target.strip()
    parsed = urlsplit(candidate if "://" in candidate else f"http://{candidate}")
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Target must be a valid HTTP or HTTPS URL.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in target URLs are not allowed.")

    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("Target must use a valid port.") from exc

    hostname = parsed.hostname.rstrip(".").lower()
    if not _is_loopback_target(parsed.hostname):
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            address = None
        if address is not None and not _is_public_address(address):
            raise ValueError("Remote targets must use public IP addresses.")

    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))


def _is_loopback_target(target: str) -> bool:
    candidate = target if "://" in target else f"http://{target}"
    hostname = (urlsplit(candidate).hostname or target).rstrip(".").lower()
    if hostname == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _is_public_address(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    if not address.is_global:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        return not (
            address not in IPV6_GLOBAL_UNICAST
            or address.ipv4_mapped is not None
            or address.sixtofour is not None
            or address.teredo is not None
        )
    return True


async def _resolve_public_address(hostname: str, port: int) -> str:
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is not None:
        if not _is_public_address(address):
            raise ValueError("Remote targets must resolve to public IP addresses.")
        return str(address)

    try:
        results = await asyncio.get_running_loop().getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM,
        )
    except OSError as exc:
        raise ValueError("Remote target hostname could not be resolved.") from exc

    addresses = []
    for result in results:
        raw_address = result[4][0]
        if "%" in raw_address:
            raise ValueError("Remote targets must resolve to public IP addresses.")
        try:
            resolved = ipaddress.ip_address(raw_address)
        except ValueError as exc:
            raise ValueError("Remote target hostname returned an invalid IP address.") from exc
        if not _is_public_address(resolved):
            raise ValueError("Remote targets must resolve to public IP addresses.")
        if resolved not in addresses:
            addresses.append(resolved)

    if not addresses:
        raise ValueError("Remote target hostname could not be resolved.")
    return str(addresses[0])


def _pinned_request_target(url: str, address: str):
    parsed = urlsplit(url)
    hostname = parsed.hostname or ""
    port = parsed.port
    pinned_address = ipaddress.ip_address(address)
    netloc = (
        f"[{pinned_address}]"
        if isinstance(pinned_address, ipaddress.IPv6Address)
        else str(pinned_address)
    )
    if port is not None:
        netloc = f"{netloc}:{port}"
    pinned_url = urlunsplit(
        (parsed.scheme, netloc, parsed.path or "/", parsed.query, "")
    )

    host_header = (
        f"[{hostname}]"
        if ":" in hostname
        else hostname.encode("idna").decode("ascii")
    )
    if port is not None:
        host_header = f"{host_header}:{port}"
    extensions = {}
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        if parsed.scheme == "https":
            extensions["sni_hostname"] = hostname.encode("idna").decode("ascii")
    return pinned_url, host_header, extensions


def _redact_evidence(value: str) -> str:
    value = html.unescape(value)
    value = QUOTED_SECRET_PATTERN.sub(r"\1\2\3[REDACTED]\3", value)
    value = SECRET_PATTERN.sub(r"\1\2[REDACTED]", value)
    value = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+", "Bearer [REDACTED]", value)
    return value[:MAX_EVIDENCE_CHARS]


def _same_origin(first: str, second: str) -> bool:
    left, right = urlsplit(first), urlsplit(second)
    return (left.scheme, left.hostname, left.port) == (
        right.scheme,
        right.hostname,
        right.port,
    )


def _canonical_endpoint(raw_url: str, page_url: str) -> str | None:
    candidate = raw_url.strip().rstrip(".,);")
    if not candidate or candidate.startswith(("data:", "javascript:", "#")):
        return None
    resolved = urljoin(page_url, candidate)
    parsed = urlsplit(resolved)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    if parsed.username or parsed.password:
        return None
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))


def extract_script_urls(page_url: str, document: str) -> list[str]:
    found = []
    for match in SCRIPT_PATTERN.finditer(document):
        raw = next((group for group in match.groups() if group), "").strip()
        url = _canonical_endpoint(raw, page_url)
        if url and _same_origin(page_url, url) and url not in found:
            found.append(url)
        if len(found) >= MAX_SCRIPTS:
            break
    return found


def extract_javascript_endpoints(
    source_url: str, script: str, base_url: str | None = None
) -> list[dict]:
    found = {}
    covered_spans = []
    resolution_base = base_url or source_url
    constants = {
        match.group(1): match.group(3).strip()
        for match in JS_BASE_CONSTANT_PATTERN.finditer(script)
    }
    constants.update(
        {
            match.group(1): match.group(3).strip()
            for match in JS_BASE_ASSIGNMENT_PATTERN.finditer(script)
        }
    )
    constants.update(
        {
            key.lower(): value
            for key, value in list(constants.items())
        }
    )
    for constant, value in constants.copy().items():
        constants.setdefault(constant.upper(), value)
    explicit_api_bases = {
        name: _canonical_endpoint(value, resolution_base)
        for name, value in constants.items()
    }
    explicit_api_bases = {
        name: value for name, value in explicit_api_bases.items() if value
    }
    unique_explicit_base = (
        next(iter(explicit_api_bases.values()))
        if len(set(explicit_api_bases.values())) == 1
        else None
    )
    for pattern_index, pattern in enumerate(JS_PATTERNS):
        for match in pattern.finditer(script):
            if pattern_index == len(JS_PATTERNS) - 1 and any(
                start <= match.start() < end for start, end in covered_spans
            ):
                continue
            raw = match.group(1).strip()
            resolved_raw = raw
            used_constant = None
            for _ in range(4):
                constant_match = next(
                    (
                        token.group(1)
                        for token in STATIC_TEMPLATE_CONSTANT_PATTERN.finditer(
                            resolved_raw
                        )
                        if token.group(1) in constants
                    ),
                    None,
                )
                if constant_match:
                    used_constant = constant_match
                replacement = STATIC_TEMPLATE_CONSTANT_PATTERN.sub(
                    lambda token: constants.get(token.group(1), token.group(0)),
                    resolved_raw,
                )
                if replacement == resolved_raw:
                    break
                resolved_raw = replacement
            unresolved_constant = any(
                token.group(1) not in constants
                for token in STATIC_TEMPLATE_CONSTANT_PATTERN.finditer(resolved_raw)
            )
            prefix = script[max(0, match.start() - 50):match.start()]
            suffix = script[match.end():match.end() + 120]
            has_dynamic_concat = bool(
                re.search(r"\+\s*$", prefix) or re.match(r"\s*\+", suffix)
            )
            is_template = (
                bool(DYNAMIC_TEMPLATE_PATTERN.search(resolved_raw))
                or unresolved_constant
                or has_dynamic_concat
            )
            normalized_raw = raw.lower()
            used_base = constants.get(used_constant) if used_constant else None
            if not used_constant and not is_template and unique_explicit_base:
                is_relative_reference = not normalized_raw.startswith(
                    ("http://", "https://", "//")
                )
                if is_relative_reference and pattern_index != 2:
                    used_base = unique_explicit_base
            endpoint_base = (
                used_base
                if used_base and used_constant
                else unique_explicit_base
                if used_base
                else resolution_base
            )
            endpoint = (
                None
                if is_template
                else _canonical_endpoint(
                    resolved_raw if used_constant else raw,
                    endpoint_base,
                )
            )
            if not endpoint and not is_template:
                continue

            context = script[
                max(0, match.start() - 50):min(len(script), match.end() + 120)
            ]
            invocation_start = script.rfind("api(", max(0, match.start() - 100), match.start())
            if (
                invocation_start >= 0
                and ")" in script[invocation_start:match.start()]
            ):
                invocation_start = -1
            invocation_context = (
                script[invocation_start:match.end() + 1000]
                if invocation_start >= 0
                else ""
            )
            method_match = re.search(
                r"""(?i)\baxios\.(get|post|put|patch|delete)\s*\(""",
                match.group(0),
            )
            xhr_method_match = re.search(
                r"""(?i)\.open\s*\(\s*["'](GET|POST|PUT|PATCH|DELETE)["']\s*,""",
                match.group(0),
            )
            option_match = re.search(
                r"""(?i)^\s*,\s*\{[^}]{0,500}\bmethod\s*:\s*["'](GET|POST|PUT|PATCH|DELETE)["']""",
                suffix,
            )
            method = (
                method_match.group(1).upper()
                if method_match
                else xhr_method_match.group(1).upper()
                if xhr_method_match
                else option_match.group(1).upper()
                if option_match
                else "GET"
            )
            json_body_match = re.search(
                r"""(?is)\bbody\s*:\s*JSON\.stringify\s*\(\s*\{([^{}]{0,700})\}""",
                invocation_context,
            )
            request_body_fields = (
                list(
                    dict.fromkeys(
                        re.findall(
                            r"""(?:^|,)\s*([A-Za-z_$][\w$]*)\s*(?::|(?=,|$))""",
                            json_body_match.group(1),
                        )
                    )
                )
                if json_body_match
                else []
            )
            request_content_type = None
            request_content_type_evidence = None
            if json_body_match:
                if re.search(
                    r"""(?i)["']Content-Type["']\s*:\s*["']application/json["']""",
                    invocation_context,
                ):
                    request_content_type = "application/json"
                    request_content_type_evidence = "javascript_request"
                elif re.search(
                    r"""(?is)\bfunction\s+api\s*\([^)]*\)\s*\{.{0,1600}?["']Content-Type["']\s*:\s*["']application/json["']""",
                    script,
                ):
                    request_content_type = "application/json"
                    request_content_type_evidence = "shared_api_helper"
            candidate_path = (
                urlsplit(endpoint).path
                if endpoint
                else resolved_raw.split("?", 1)[0].split("#", 1)[0]
            )
            observed_path = (
                urlsplit(resolved_raw).path
                if re.match(r"(?i)^https?://", resolved_raw)
                else resolved_raw.split("?", 1)[0].split("#", 1)[0]
            )
            has_api_path = bool(
                re.match(r"^/?api(?:/|$)", observed_path, re.IGNORECASE)
                or re.match(r"^/?api(?:/|$)", candidate_path, re.IGNORECASE)
            )
            is_api_endpoint = pattern_index in {0, 1, 3} and (
                has_api_path or bool(used_constant)
            )
            identity = ("template", raw, method) if is_template else (endpoint, method)
            record = {
                "url": endpoint,
                "discovered_url": raw,
                "original_observed_url": raw,
                "method": method,
                "relative_to_frontend": not is_template
                and not normalized_raw.startswith(("http://", "https://", "//")),
                "is_api_endpoint": is_api_endpoint,
                "classification": "api_endpoint" if is_api_endpoint else "unresolved",
                "is_template": is_template,
                "evidence": _redact_evidence(context),
                "request_body_fields": request_body_fields,
                "request_content_type": request_content_type,
                "request_content_type_evidence": request_content_type_evidence,
                "source_url": source_url,
                "resolution_base": endpoint_base,
                "resolution_rule": (
                    "static_constant_template"
                    if resolved_raw != raw
                    else "explicit_api_base"
                    if endpoint_base != resolution_base
                    else "urljoin"
                ),
            }
            if endpoint:
                endpoint_parts = urlsplit(endpoint)
                record["resolved_url"] = endpoint
                record["resolved_origin"] = urlunsplit(
                    (
                        endpoint_parts.scheme,
                        endpoint_parts.netloc,
                        "",
                        "",
                        "",
                    )
                )
            if is_template:
                if resolved_raw != raw:
                    record["resolved_template_url"] = resolved_raw
                template = (
                    resolved_raw
                    if DYNAMIC_TEMPLATE_PATTERN.search(resolved_raw)
                    else f"[dynamic] + {raw}"
                    if re.search(r"\+\s*$", prefix)
                    else f"{raw} + [dynamic]"
                )
                record["template"] = _redact_evidence(template)
            found.setdefault(identity, record)
            if pattern_index < len(JS_PATTERNS) - 1:
                covered_spans.append((match.start(), match.end()))
    return list(found.values())


def extract_html_endpoints(page_url: str, document: str) -> list[dict]:
    endpoints = {}
    for match in HTML_ENDPOINT_PATTERN.finditer(document):
        if len(endpoints) >= MAX_HTML_ENDPOINTS:
            break
        tag = match.group(1).lower()
        raw = next((group for group in match.groups()[2:] if group), "").strip()
        endpoint = _canonical_endpoint(raw, page_url)
        if not endpoint:
            continue
        method_match = re.search(
            r"""\bmethod\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))""",
            match.group(0),
            re.IGNORECASE,
        )
        method = (
            next((value for value in method_match.groups() if value), "GET").upper()
            if tag == "form" and method_match
            else "GET"
        )
        is_api_endpoint = bool(
            tag == "form"
            and re.match(
                r"^/api(?:/|$)",
                urlsplit(endpoint).path,
                re.IGNORECASE,
            )
        )
        endpoints.setdefault(
            (method, endpoint),
            {
                "url": endpoint,
                "method": method,
                "relative_to_frontend": not raw.lower().startswith(
                    ("http://", "https://", "//")
                ),
                "is_api_endpoint": is_api_endpoint,
                "classification": "api_endpoint" if is_api_endpoint else "frontend_route",
                "evidence": _redact_evidence(match.group(0)),
                "source_url": page_url,
            },
        )
    return list(endpoints.values())


def available_wordlists() -> list[dict[str, str | int]]:
    wordlists = []
    for path in sorted(WORDLIST_DIRECTORY.glob("*.txt")):
        if path.is_file() and path.resolve().parent == WORDLIST_DIRECTORY.resolve():
            display_name = {
                "api_wordlist.txt": "API Routes",
                "httparchive_apiroutes_2026_02_27.txt": "HTTP Archive API Routes",
            }.get(path.name, path.stem.replace("_", " "))
            with path.open(encoding="utf-8", errors="replace") as wordlist_file:
                line_count = sum(
                    1 for line in wordlist_file
                    if line.strip() and not line.lstrip().startswith("#")
                )
            wordlists.append(
                {"id": path.name, "name": display_name, "line_count": line_count}
            )
    return wordlists


def _wordlist_file_path(name: str) -> Path:
    if not name or Path(name).name != name or Path(name).suffix.lower() != ".txt":
        raise ValueError(f"Invalid wordlist name: {name}")
    path = (WORDLIST_DIRECTORY / name).resolve()
    if path.parent != WORDLIST_DIRECTORY.resolve() or not path.is_file():
        raise ValueError(f"Unknown wordlist: {name}")
    return path


def wordlist_path_count(name: str) -> int:
    if name == "builtin":
        return len(_wordlist_entries(DEFAULT_WORDLIST, MAX_WORDLIST_ENTRIES))
    path = _wordlist_file_path(name)
    with path.open(encoding="utf-8", errors="replace") as wordlist_file:
        return sum(
            1 for line in wordlist_file
            if line.strip() and not line.lstrip().startswith("#")
        )


def load_wordlist_file(name: str, limit: int) -> tuple[str, bool]:
    if name == "builtin":
        return DEFAULT_WORDLIST, False
    path = _wordlist_file_path(name)

    entries = []
    truncated = False
    with path.open(encoding="utf-8", errors="replace") as wordlist_file:
        for line in wordlist_file:
            path_entry = line.strip()
            if not path_entry or path_entry.startswith("#"):
                continue
            if len(entries) >= limit:
                truncated = True
                break
            entries.append(path_entry)
    return "\n".join(entries), truncated


def _wordlist_entries(wordlist: str | None, limit=DEFAULT_WORDLIST_LIMIT) -> list[str]:
    values = wordlist if wordlist is not None else DEFAULT_WORDLIST
    entries = []
    for line in values.splitlines():
        path = line.strip().lstrip("/")
        if not path or path.startswith("#") or "://" in path:
            continue
        if "?" in path or "#" in path or "\\" in path:
            raise ValueError("Wordlist entries must be plain paths without queries or fragments.")
        if DYNAMIC_TEMPLATE_PATTERN.search(path):
            continue
        entries.append(path)
        if len(entries) > limit:
            raise ValueError(f"Wordlists are limited to {limit} paths.")
    return list(dict.fromkeys(entries))


def _is_openapi_candidate(body: bytes, content_type: str | None, source_url: str) -> bool:
    if not body or len(body) > MAX_OPENAPI_DOCUMENT_BYTES:
        return False
    content_type = (content_type or "").lower()
    path = urlsplit(source_url).path.lower()
    if "yaml" in content_type or path.endswith((".yaml", ".yml")):
        return True
    prefix = body[:8192].lstrip()
    if path.endswith(".json"):
        return True
    return bool(
        re.search(
            rb'(?m)(?:"(?:openapi|swagger)"\s*:|^\s*(?:openapi|swagger)\s*:)',
            prefix,
            re.IGNORECASE,
        )
    )


def _load_openapi_document(
    body: bytes,
    content_type: str | None,
    source_url: str,
):
    if not _is_openapi_candidate(body, content_type, source_url):
        return None
    try:
        document = body.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None

    spec = None
    if (
        "json" in (content_type or "").lower()
        or urlsplit(source_url).path.lower().endswith(".json")
        or document.lstrip().startswith(("{", "["))
    ):
        try:
            spec = json.loads(document)
        except json.JSONDecodeError:
            pass

    if spec is None:
        alias_count = 0
        try:
            for event_count, event in enumerate(
                yaml.parse(document, Loader=yaml.SafeLoader),
                start=1,
            ):
                if event_count > MAX_OPENAPI_YAML_EVENTS:
                    return None
                if isinstance(event, AliasEvent):
                    alias_count += 1
                    if alias_count > MAX_OPENAPI_YAML_ALIASES:
                        return None
            spec = yaml.safe_load(document)
        except (yaml.YAMLError, RecursionError):
            return None

    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        return None
    version = spec.get("openapi")
    if isinstance(version, str) and re.fullmatch(r"3\.\d+(?:\.\d+)?", version):
        return spec, version
    if spec.get("swagger") == "2.0":
        return spec, "2.0"
    return None


def _resolve_openapi_ref(spec: dict, value, seen=()):
    if not isinstance(value, dict) or "$ref" not in value:
        return value
    reference = value.get("$ref")
    if (
        not isinstance(reference, str)
        or not reference.startswith("#/")
        or reference in seen
        or len(seen) >= 10
    ):
        return None
    target = spec
    for token in unquote(reference[2:]).split("/"):
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(target, dict):
            target = target.get(token)
        elif isinstance(target, list) and token.isdigit():
            index = int(token)
            target = target[index] if index < len(target) else None
        else:
            return None
        if target is None:
            return None
    return _resolve_openapi_ref(spec, target, (*seen, reference))


def _openapi_schema_fields(spec: dict, schema, seen=()):
    schema = _resolve_openapi_ref(spec, schema)
    if not isinstance(schema, dict) or id(schema) in seen:
        return []
    seen = (*seen, id(schema))
    fields = []
    properties = schema.get("properties")
    if isinstance(properties, dict):
        fields.extend(
            name for name in properties if isinstance(name, str) and name
        )
    for composition in ("allOf", "oneOf", "anyOf"):
        members = schema.get(composition)
        if isinstance(members, list):
            for member in members:
                fields.extend(_openapi_schema_fields(spec, member, seen))
    return list(dict.fromkeys(fields))[:MAX_OPENAPI_FIELDS]


def _openapi_parameters(spec: dict, path_item: dict, operation: dict):
    parameters = {}
    for source in (path_item.get("parameters"), operation.get("parameters")):
        if not isinstance(source, list):
            continue
        for raw_parameter in source:
            parameter = _resolve_openapi_ref(spec, raw_parameter)
            if not isinstance(parameter, dict):
                continue
            name = parameter.get("name")
            location = parameter.get("in")
            if not isinstance(name, str) or not name or not isinstance(location, str):
                continue
            schema = _resolve_openapi_ref(spec, parameter.get("schema"))
            schema_type = (
                schema.get("type")
                if isinstance(schema, dict)
                else parameter.get("type")
            )
            item = {
                "name": name[:128],
                "in": location[:32],
                "required": (
                    parameter.get("required") is True or location == "path"
                ),
            }
            if isinstance(schema_type, str):
                item["type"] = schema_type[:64]
            schema_format = (
                schema.get("format")
                if isinstance(schema, dict)
                else parameter.get("format")
            )
            if isinstance(schema_format, str):
                item["format"] = schema_format[:64]
            parameters[(name, location)] = item
    return list(parameters.values())[:MAX_OPENAPI_FIELDS]


def _openapi_request_contract(
    spec: dict,
    path_item: dict,
    operation: dict,
):
    request_content_types = []
    body_fields = []
    body_required = False

    if isinstance(spec.get("openapi"), str):
        request_body = _resolve_openapi_ref(spec, operation.get("requestBody"))
        content = request_body.get("content") if isinstance(request_body, dict) else None
        if isinstance(content, dict):
            for content_type, media_type in content.items():
                if not isinstance(content_type, str):
                    continue
                request_content_types.append(content_type[:128])
                if isinstance(media_type, dict):
                    body_fields.extend(
                        _openapi_schema_fields(spec, media_type.get("schema"))
                    )
        body_required = (
            isinstance(request_body, dict)
            and request_body.get("required") is True
        )
    else:
        consumes = operation.get("consumes", spec.get("consumes", []))
        if isinstance(consumes, list):
            request_content_types.extend(
                item[:128] for item in consumes if isinstance(item, str)
            )
        for source in (path_item.get("parameters"), operation.get("parameters")):
            if not isinstance(source, list):
                continue
            for raw_parameter in source:
                parameter = _resolve_openapi_ref(spec, raw_parameter)
                if not isinstance(parameter, dict):
                    continue
                location = parameter.get("in")
                if location == "body":
                    body_required = (
                        body_required or parameter.get("required") is True
                    )
                    body_fields.extend(
                        _openapi_schema_fields(spec, parameter.get("schema"))
                    )
                elif location == "formData":
                    name = parameter.get("name")
                    if isinstance(name, str) and name:
                        body_fields.append(name)

    return (
        list(dict.fromkeys(request_content_types))[:MAX_OPENAPI_FIELDS],
        list(dict.fromkeys(body_fields))[:MAX_OPENAPI_FIELDS],
        body_required,
    )


def _openapi_response_content_types(spec: dict, operation: dict, version: str):
    responses = operation.get("responses")
    if not isinstance(responses, dict):
        return {}

    produces = operation.get("produces", spec.get("produces", []))
    produces = (
        [
            item[:128]
            for item in produces[:MAX_OPENAPI_FIELDS]
            if isinstance(item, str)
        ]
        if isinstance(produces, list)
        else []
    )
    response_content_types = {}
    for status_code, raw_response in list(responses.items())[:MAX_OPENAPI_FIELDS]:
        if not isinstance(status_code, (str, int)) or isinstance(status_code, bool):
            continue
        content_types = []
        if version == "2.0":
            content_types = produces
        else:
            response = _resolve_openapi_ref(spec, raw_response)
            content = response.get("content") if isinstance(response, dict) else None
            if isinstance(content, dict):
                content_types = [
                    item[:128]
                    for item in list(content)[:MAX_OPENAPI_FIELDS]
                    if isinstance(item, str)
                ]
        if content_types:
            response_content_types[str(status_code)[:32]] = list(
                dict.fromkeys(content_types)
            )
    return response_content_types


def _openapi_auth_metadata(spec: dict, operation: dict):
    security = operation.get("security", spec.get("security"))
    requirements = []
    if isinstance(security, list):
        for requirement in security[:MAX_OPENAPI_FIELDS]:
            if not isinstance(requirement, dict):
                continue
            requirements.append(
                {
                    name[:128]: [
                        scope[:128]
                        for scope in scopes[:MAX_OPENAPI_FIELDS]
                        if isinstance(scope, str)
                    ]
                    if isinstance(scopes, list)
                    else []
                    for name, scopes in requirement.items()
                    if isinstance(name, str)
                }
            )

    components = spec.get("components")
    schemes = (
        components.get("securitySchemes")
        if isinstance(components, dict)
        else spec.get("securityDefinitions")
    )
    safe_schemes = []
    if isinstance(schemes, dict):
        for name, definition in list(schemes.items())[:MAX_OPENAPI_FIELDS]:
            definition = _resolve_openapi_ref(spec, definition)
            if not isinstance(name, str) or not isinstance(definition, dict):
                continue
            item = {"name": name[:128]}
            for field in ("type", "scheme", "in", "bearerFormat"):
                value = definition.get(field)
                if isinstance(value, str):
                    item[field] = value[:128]
            parameter_name = definition.get("name")
            if isinstance(parameter_name, str):
                item["parameter_name"] = parameter_name[:128]
            safe_schemes.append(item)

    if security is None and not safe_schemes:
        return None
    return {"requirements": requirements, "schemes": safe_schemes}


def _openapi_origin(url: str):
    try:
        parsed = urlsplit(url)
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
        ):
            return None
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname.lower()
    host = f"[{hostname}]" if ":" in hostname else hostname
    if port is not None and not (
        (scheme == "http" and port == 80)
        or (scheme == "https" and port == 443)
    ):
        host = f"{host}:{port}"
    return f"{scheme}://{host}"


def _openapi_server_bases(
    spec: dict,
    path_item: dict,
    operation: dict,
    source_url: str,
    version: str,
    authorized_origins: set[str],
):
    source_origin = _openapi_origin(source_url)
    if source_origin not in authorized_origins:
        return []
    source_parts = urlsplit(source_url)
    bases = {}

    if version == "2.0":
        host = spec.get("host") or source_parts.netloc
        if not isinstance(host, str) or not host or any(
            character in host for character in "/?#{}"
        ):
            return []
        schemes = spec.get("schemes")
        schemes = (
            [scheme for scheme in schemes if scheme in {"http", "https"}]
            if isinstance(schemes, list)
            else []
        )
        if not schemes:
            schemes = [source_parts.scheme]
        base_path = spec.get("basePath", "/")
        if not isinstance(base_path, str) or "?" in base_path or "#" in base_path:
            return []
        if not base_path.startswith("/"):
            base_path = f"/{base_path}"
        for scheme in schemes:
            candidate = urlunsplit((scheme, host, base_path, "", ""))
            origin = _openapi_origin(candidate)
            if origin in authorized_origins:
                base_url = f"{origin}{urlsplit(candidate).path.rstrip('/')}"
                bases.setdefault(base_url, None)
        return list(bases.items())

    if "servers" in operation:
        servers = operation.get("servers")
    elif "servers" in path_item:
        servers = path_item.get("servers")
    else:
        servers = spec.get("servers", [{"url": "/"}])
    if not isinstance(servers, list):
        return []
    if not servers:
        servers = [{"url": "/"}]

    for server in servers:
        if not isinstance(server, dict):
            continue
        server_url = server.get("url")
        if (
            not isinstance(server_url, str)
            or DYNAMIC_TEMPLATE_PATTERN.search(server_url)
        ):
            continue
        assumption = None
        try:
            if server_url == "":
                resolved_server = urljoin(source_url, "/")
                assumption = (
                    "empty_server_url_resolved_to_document_root_origin"
                )
            else:
                parsed_server = urlsplit(server_url)
                if (
                    parsed_server.username
                    or parsed_server.password
                    or parsed_server.query
                    or parsed_server.fragment
                ):
                    continue
                resolved_server = urljoin(source_url, server_url)
            origin = _openapi_origin(resolved_server)
            if origin not in authorized_origins:
                continue
            base_path = urlsplit(resolved_server).path.rstrip("/")
        except ValueError:
            continue
        base_url = f"{origin}{base_path}"
        if base_url not in bases or assumption is not None:
            bases[base_url] = assumption
    return list(bases.items())


def _openapi_endpoint_records(
    source_url: str,
    response: FetchResult,
    authorized_origins: set[str],
    limit: int,
):
    if (
        response.error
        or response.redirected
        or response.truncated
        or response.status_code is None
        or not 200 <= response.status_code < 300
        or len(response.body) > MAX_OPENAPI_DOCUMENT_BYTES
    ):
        return None
    loaded = _load_openapi_document(
        response.body,
        response.content_type,
        source_url,
    )
    if loaded is None:
        return None
    spec, version = loaded
    limit = min(max(int(limit), 0), MAX_OPENAPI_ENDPOINTS)
    output = []
    paths = spec.get("paths")
    for raw_path, raw_path_item in paths.items():
        if (
            len(output) >= limit
            or not isinstance(raw_path, str)
            or not raw_path.startswith("/")
            or raw_path.startswith("//")
            or any(character in raw_path for character in "?#\\")
        ):
            continue
        path_item = _resolve_openapi_ref(spec, raw_path_item)
        if not isinstance(path_item, dict):
            continue
        for method in OPENAPI_METHODS:
            if len(output) >= limit:
                break
            operation = _resolve_openapi_ref(spec, path_item.get(method))
            if not isinstance(operation, dict):
                continue
            parameters = _openapi_parameters(spec, path_item, operation)
            content_types, body_fields, body_required = _openapi_request_contract(
                spec,
                path_item,
                operation,
            )
            response_content_types = _openapi_response_content_types(
                spec,
                operation,
                version,
            )
            auth_metadata = _openapi_auth_metadata(spec, operation)
            for base_url, server_assumption in _openapi_server_bases(
                spec,
                path_item,
                operation,
                source_url,
                version,
                authorized_origins,
            ):
                base_parts = urlsplit(base_url)
                base_path = base_parts.path.rstrip("/")
                endpoint_path = f"{base_path}/{raw_path.lstrip('/')}"
                endpoint_url = f"{_openapi_origin(base_url)}{endpoint_path}"
                is_template = bool(DYNAMIC_TEMPLATE_PATTERN.search(endpoint_path))
                record = {
                    "url": endpoint_url,
                    "discovered_url": endpoint_url,
                    "resolved_url": endpoint_url,
                    "resolved_origin": _openapi_origin(base_url),
                    "method": method.upper(),
                    "path": endpoint_path,
                    "is_api_endpoint": True,
                    "classification": "api_endpoint",
                    "is_template": is_template,
                    "verification_status": "discovered",
                    "resolution_status": "resolved",
                    "sources": ["openapi"],
                    "openapi_version": version,
                    "parameters": parameters,
                    "request_body_fields": body_fields,
                    "request_content_types": content_types,
                    "request_content_type": content_types[0] if content_types else None,
                    "request_content_type_evidence": (
                        "openapi" if content_types else None
                    ),
                    "request_body_required": body_required,
                    "auth_metadata": auth_metadata,
                    "evidence": [
                        {
                            "source_url": source_url,
                            "snippet": f"{version} {method.upper()} {raw_path}",
                        }
                    ],
                }
                if response_content_types:
                    record["response_content_types"] = response_content_types
                if server_assumption:
                    record["server_resolution_assumption"] = server_assumption
                    record["evidence"][0][
                        "server_resolution_assumption"
                    ] = server_assumption
                if is_template:
                    record["template"] = endpoint_path
                operation_id = operation.get("operationId")
                if isinstance(operation_id, str):
                    record["operation_id"] = operation_id[:256]
                output.append(record)
                if len(output) >= limit:
                    break
    return output


class FileDiscovery:
    def __init__(self, transport=None):
        self.transport = transport

    @staticmethod
    async def _notify(progress_callback, stage, status, detail=None):
        if progress_callback is None:
            return
        result = progress_callback(
            {"stage": stage, "status": status, "detail": detail}
        )
        if inspect.isawaitable(result):
            await result

    async def _fetch(
        self,
        client,
        url: str,
        semaphore,
        request_timeout: float,
    ) -> FetchResult:
        start = time.perf_counter()
        try:
            async with semaphore:
                request_url = url
                request_headers = None
                request_extensions = None
                if not _is_loopback_target(url):
                    parsed = urlsplit(url)
                    hostname = parsed.hostname or ""
                    port = parsed.port or (443 if parsed.scheme == "https" else 80)
                    try:
                        async with asyncio.timeout(request_timeout):
                            address = await _resolve_public_address(hostname, port)
                    except asyncio.TimeoutError:
                        return FetchResult(
                            status_code=None,
                            content_type=None,
                            size=0,
                            elapsed_ms=(time.perf_counter() - start) * 1000,
                            body=b"",
                            error="TimeoutException",
                        )
                    request_url, host_header, request_extensions = _pinned_request_target(
                        url, address
                    )
                    request_headers = {"Host": host_header}
                async with client.stream(
                    "GET",
                    request_url,
                    follow_redirects=False,
                    headers=request_headers,
                    extensions=request_extensions,
                ) as response:
                    body = bytearray()
                    truncated = False
                    content_length = response.headers.get("content-length", "")
                    declared_size = (
                        int(content_length)
                        if content_length.isdigit() and len(content_length) <= 15
                        else None
                    )
                    async for chunk in response.aiter_bytes():
                        remaining = MAX_BODY_BYTES - len(body)
                        body.extend(chunk[:remaining])
                        if len(chunk) > remaining or len(body) >= MAX_BODY_BYTES:
                            truncated = len(chunk) > remaining or declared_size is None or declared_size > MAX_BODY_BYTES
                            break
                    location = response.headers.get("location")
                    redirected = response.status_code is not None and 300 <= response.status_code < 400
                    if location:
                        destination = urljoin(url, location)
                        redirected = redirected or not _same_origin(url, destination)
                    return FetchResult(
                        status_code=response.status_code,
                        content_type=response.headers.get("content-type", "").split(";", 1)[0].lower() or None,
                        size=declared_size if declared_size is not None else len(body),
                        elapsed_ms=(time.perf_counter() - start) * 1000,
                        body=bytes(body),
                        redirected=redirected,
                        truncated=truncated,
                        allow=response.headers.get("allow"),
                    )
        except (httpx.TimeoutException, httpx.NetworkError, httpx.ProtocolError) as exc:
            return FetchResult(
                status_code=None,
                content_type=None,
                size=0,
                elapsed_ms=(time.perf_counter() - start) * 1000,
                body=b"",
                error=type(exc).__name__,
            )

    async def scan(
        self,
        target: str,
        wordlist: str | None = None,
        requests_per_second: float = 2,
        timeout: float = 5,
        concurrency: int = 2,
        analyze_javascript: bool = True,
        verify_endpoints: bool = False,
        gateway_target: str | None = None,
        progress_callback=None,
        wordlist_limit: int = DEFAULT_WORDLIST_LIMIT,
        authorized_origins: list[str] | set[str] | None = None,
    ) -> dict:
        page_url = normalize_origin(target)
        is_local_target = _is_loopback_target(page_url)
        wordlist_limit = min(max(int(wordlist_limit), 1), MAX_WORDLIST_ENTRIES)
        rate = min(max(float(requests_per_second), 0.5), 5)
        timeout = min(max(float(timeout), 1), 15)
        concurrency = min(max(int(concurrency), 1), 5)
        entries = (
            _wordlist_entries(wordlist, wordlist_limit)
            if is_local_target
            else []
        )
        if verify_endpoints and not gateway_target:
            raise ValueError("A Gateway target is required when endpoint verification is enabled.")
        if verify_endpoints and not is_local_target:
            raise ValueError("Gateway endpoint verification is limited to loopback targets.")
        if verify_endpoints and gateway_target and not _is_loopback_target(gateway_target):
            raise ValueError("Gateway endpoint verification is limited to loopback targets.")
        gateway_origin = normalize_origin(gateway_target) if verify_endpoints and gateway_target else None
        authorized_openapi_origins = set()
        page_origin_identity = _openapi_origin(page_url)
        if page_origin_identity:
            authorized_openapi_origins.add(page_origin_identity)
        for authorized_origin in authorized_origins or []:
            origin = _openapi_origin(normalize_origin(authorized_origin))
            if origin:
                authorized_openapi_origins.add(origin)
        if gateway_origin:
            gateway_origin_identity = _openapi_origin(gateway_origin)
            if gateway_origin_identity:
                authorized_openapi_origins.add(gateway_origin_identity)
        limits = httpx.Limits(max_connections=concurrency, max_keepalive_connections=concurrency)
        async with httpx.AsyncClient(
            transport=self.transport,
            timeout=httpx.Timeout(timeout),
            limits=limits,
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": "MicroScan-FileDiscovery/1.0"},
        ) as client:
            semaphore = asyncio.Semaphore(concurrency)
            request_lock = asyncio.Lock()
            next_request = [0.0]
            execution_limit_seconds = MAX_EXECUTION_SECONDS
            if is_local_target and wordlist_limit > DEFAULT_WORDLIST_LIMIT:
                execution_limit_seconds = min(
                    MAX_CONFIGURABLE_EXECUTION_SECONDS,
                    max(MAX_EXECUTION_SECONDS, math.ceil(wordlist_limit / rate) + 10),
                )
            deadline = time.monotonic() + execution_limit_seconds
            requests_made = [0]
            requests_failed = [0]
            execution_limited = [False]
            openapi_documents_seen = set()
            openapi_documents_examined = 0
            openapi_documents_parsed = 0
            openapi_document_probe_count = 0
            openapi_records = {}

            def collect_openapi_response(url, response):
                nonlocal openapi_documents_examined, openapi_documents_parsed
                if (
                    len(openapi_records) >= MAX_OPENAPI_ENDPOINTS
                    or openapi_documents_examined >= MAX_OPENAPI_DOCUMENTS
                    or _openapi_origin(url) not in authorized_openapi_origins
                    or not _is_openapi_candidate(
                        response.body,
                        response.content_type,
                        url,
                    )
                    or url in openapi_documents_seen
                ):
                    return
                openapi_documents_seen.add(url)
                openapi_documents_examined += 1
                records = _openapi_endpoint_records(
                    url,
                    response,
                    authorized_openapi_origins,
                    MAX_OPENAPI_ENDPOINTS - len(openapi_records),
                )
                if records is None:
                    return
                openapi_documents_parsed += 1
                for record in records:
                    identity = (record["method"], record["url"])
                    existing = openapi_records.get(identity)
                    if existing is None:
                        openapi_records[identity] = record
                        continue
                    for status_code, content_types in record.get(
                        "response_content_types", {}
                    ).items():
                        existing_types = existing.setdefault(
                            "response_content_types", {}
                        )
                        merged_types = existing_types.setdefault(status_code, [])
                        for content_type in content_types:
                            if content_type not in merged_types:
                                merged_types.append(content_type)
                    assumption = record.get("server_resolution_assumption")
                    if assumption and not existing.get(
                        "server_resolution_assumption"
                    ):
                        existing["server_resolution_assumption"] = assumption
                    for evidence in record["evidence"]:
                        if evidence not in existing["evidence"]:
                            existing["evidence"].append(evidence)

            async def limited_fetch(url):
                async with request_lock:
                    delay = max(0.0, next_request[0] - time.monotonic())
                    if time.monotonic() + delay >= deadline:
                        execution_limited[0] = True
                        requests_failed[0] += 1
                        return FetchResult(None, None, 0, 0, b"", error="ExecutionLimitExceeded")
                    if delay:
                        await asyncio.sleep(delay)
                    if time.monotonic() >= deadline:
                        execution_limited[0] = True
                        requests_failed[0] += 1
                        return FetchResult(None, None, 0, 0, b"", error="ExecutionLimitExceeded")
                    next_request[0] = time.monotonic() + 1 / rate
                    requests_made[0] += 1
                try:
                    async with asyncio.timeout(max(0, deadline - time.monotonic())):
                        result = await self._fetch(
                            client,
                            url,
                            semaphore,
                            timeout,
                        )
                        collect_openapi_response(url, result)
                        if result.error:
                            requests_failed[0] += 1
                        return result
                except asyncio.TimeoutError:
                    execution_limited[0] = True
                    requests_failed[0] += 1
                    return FetchResult(None, None, 0, 0, b"", error="ExecutionLimitExceeded")

            if is_local_target:
                baseline_task = asyncio.create_task(limited_fetch(page_url))
                calibration_url = urljoin(
                    page_url, f".microscan-missing-{uuid.uuid4().hex}"
                )
                calibration_task = asyncio.create_task(limited_fetch(calibration_url))
                baseline, calibration = await asyncio.gather(
                    baseline_task, calibration_task
                )
                generic_signature = (
                    calibration.signature_for(calibration_url)
                    if calibration.status_code is not None
                    else None
                )
            else:
                baseline = await limited_fetch(page_url)
                generic_signature = None
            scripts = []
            endpoints = {}
            page_sources = []

            is_html_document = baseline.content_type and (
                "html" in baseline.content_type or baseline.body.lstrip().startswith(b"<")
            )
            if (
                is_html_document
                and baseline.status_code
                and 200 <= baseline.status_code < 300
            ):
                endpoints[("GET", page_url)] = {
                    "url": page_url,
                    "discovered_url": page_url,
                    "method": "GET",
                    "is_api_endpoint": False,
                    "classification": "frontend_page",
                    "sources": ["html"],
                    "verification_status": "verified",
                    "status_code": baseline.status_code,
                    "content_type": baseline.content_type,
                    "size": baseline.size,
                    "response_time_ms": round(baseline.elapsed_ms, 2),
                    "evidence": [],
                }

            if analyze_javascript and is_html_document:
                await self._notify(progress_callback, "JavaScript Analysis", "running")
                page_sources.append(page_url)
                document = baseline.body.decode("utf-8", errors="replace")
                for endpoint in extract_html_endpoints(page_url, document):
                    endpoints[(endpoint["method"], endpoint["url"])] = {
                        "url": endpoint["url"],
                        "discovered_url": endpoint["url"],
                        "method": endpoint["method"],
                        "relative_to_frontend": endpoint["relative_to_frontend"],
                        "is_api_endpoint": endpoint["is_api_endpoint"],
                        "classification": endpoint["classification"],
                        "sources": ["html"],
                        "verification_status": "discovered",
                        "status_code": None,
                        "content_type": None,
                        "size": None,
                        "response_time_ms": None,
                        "evidence": [
                            {
                                "source_url": page_url,
                                "snippet": endpoint["evidence"],
                            }
                        ],
                    }
                script_urls = extract_script_urls(page_url, document)
                script_results = await asyncio.gather(
                    *(limited_fetch(script_url) for script_url in script_urls)
                )
                for script_url, result in zip(script_urls, script_results):
                    if not result.status_code or not 200 <= result.status_code < 300 or result.redirected or result.error:
                        continue
                    scripts.append({"url": script_url, "status_code": result.status_code})
                    script = result.body.decode("utf-8", errors="replace")
                    for endpoint in extract_javascript_endpoints(
                        script_url, script, base_url=page_url
                    ):
                        if len(endpoints) >= MAX_JS_ENDPOINTS:
                            break
                        key = (
                            endpoint["method"],
                            endpoint["url"]
                            or f"template:{endpoint['template']}",
                        )
                        item = endpoints.setdefault(
                            key,
                            {
                                "url": endpoint["url"],
                                "discovered_url": endpoint["discovered_url"],
                                "original_observed_url": endpoint["original_observed_url"],
                                "method": endpoint["method"],
                                "relative_to_frontend": endpoint["relative_to_frontend"],
                                "is_api_endpoint": endpoint["is_api_endpoint"],
                                "classification": endpoint["classification"],
                                "is_template": endpoint["is_template"],
                                "resolved_url": endpoint.get("resolved_url"),
                                "resolved_origin": endpoint.get("resolved_origin"),
                                "resolution_base": endpoint.get("resolution_base"),
                                "resolution_rule": endpoint.get("resolution_rule"),
                                "resolution_status": (
                                    "unresolved"
                                    if endpoint["is_template"]
                                    or endpoint["relative_to_frontend"]
                                    else "resolved"
                                ),
                                "sources": [],
                                "verification_status": "discovered",
                                "status_code": None,
                                "content_type": None,
                                "request_body_fields": endpoint.get(
                                    "request_body_fields", []
                                ),
                                "request_content_type": endpoint.get(
                                    "request_content_type"
                                ),
                                "request_content_type_evidence": endpoint.get(
                                    "request_content_type_evidence"
                                ),
                                "size": None,
                                "response_time_ms": None,
                                "evidence": [],
                            },
                        )
                        if endpoint.get("request_body_fields"):
                            item["request_body_fields"] = endpoint[
                                "request_body_fields"
                            ]
                        if endpoint.get("request_content_type"):
                            item["request_content_type"] = endpoint[
                                "request_content_type"
                            ]
                            item["request_content_type_evidence"] = endpoint.get(
                                "request_content_type_evidence"
                            )
                        if endpoint.get("template"):
                            item["template"] = endpoint["template"]
                        if "javascript" not in item["sources"]:
                            item["sources"].append("javascript")
                        if len(item["evidence"]) < 5:
                            item["evidence"].append(
                                {"source_url": script_url, "snippet": endpoint["evidence"]}
                            )
                    if len(endpoints) >= MAX_JS_ENDPOINTS:
                        break
                await self._notify(
                    progress_callback,
                    "JavaScript Analysis",
                    "completed",
                    f"Analyzed {len(scripts)} JavaScript file(s).",
                )
            elif analyze_javascript:
                await self._notify(
                    progress_callback,
                    "JavaScript Analysis",
                    "skipped",
                    "The target did not return an HTML document.",
                )

            if (
                not is_local_target
                and baseline.status_code is not None
                and not baseline.error
                and not baseline.redirected
                and not openapi_records
            ):
                target_parts = urlsplit(page_url)
                origin_root = urlunsplit(
                    (target_parts.scheme, target_parts.netloc, "/", "", "")
                )
                for document_path in REMOTE_OPENAPI_DOCUMENT_PATHS:
                    document_url = urljoin(origin_root, document_path)
                    if document_url in openapi_documents_seen:
                        continue
                    requests_before_probe = requests_made[0]
                    await limited_fetch(document_url)
                    if requests_made[0] > requests_before_probe:
                        openapi_document_probe_count += 1
                    if execution_limited[0]:
                        break

            async def probe_path(path):
                url = urljoin(page_url, path)
                response = await limited_fetch(url)
                if response.error:
                    state = "inconclusive"
                elif response.redirected:
                    state = "blocked"
                elif response.status_code == 404:
                    state = "not_found"
                elif response.status_code in {401, 403}:
                    state = "blocked"
                elif generic_signature and response.signature_for(url) == generic_signature:
                    state = "not_found"
                elif (
                    response.content_type == "text/html"
                    and baseline.content_type == "text/html"
                ):
                    state = "inconclusive"
                elif response.status_code and 200 <= response.status_code < 300:
                    state = "verified"
                elif response.status_code and 300 <= response.status_code < 400:
                    state = "blocked"
                else:
                    state = "inconclusive"
                return {
                    "url": url,
                    "method": "GET",
                    "status_code": response.status_code,
                    "content_type": response.content_type,
                    "size": response.size,
                    "content_truncated": response.truncated,
                    "response_time_ms": round(response.elapsed_ms, 2),
                    "verification_status": state,
                    "sources": ["wordlist"],
                    "evidence": [],
                }

            probed = await asyncio.gather(*(probe_path(path) for path in entries))
            for item in probed:
                key = (item["method"], item["url"])
                prior = endpoints.get(key)
                if prior:
                    prior.update(
                        {
                            key: item[key]
                            for key in (
                                "status_code",
                                "content_type",
                                "size",
                                "content_truncated",
                                "response_time_ms",
                            )
                        }
                    )
                    prior["verification_status"] = item["verification_status"]
                    if "wordlist" not in prior["sources"]:
                        prior["sources"].append("wordlist")
                else:
                    endpoints[key] = item

            if gateway_origin:
                page_origin = urlunsplit(
                    (
                        urlsplit(page_url).scheme,
                        urlsplit(page_url).netloc,
                        "",
                        "",
                        "",
                    )
                )
                calibrations = {}
                for item in endpoints.values():
                    if (
                        "javascript" not in item["sources"]
                        or item.get("is_template")
                        or not item.get("url")
                    ):
                        continue
                    endpoint_url = item["url"]
                    try:
                        parsed_endpoint = urlsplit(endpoint_url)
                        candidate_origin = (
                            urlunsplit(
                                (
                                    parsed_endpoint.scheme,
                                    parsed_endpoint.netloc,
                                    "",
                                    "",
                                    "",
                                )
                            )
                            if parsed_endpoint.scheme and parsed_endpoint.netloc
                            else None
                        )
                        endpoint_origin = (
                            normalize_origin(candidate_origin).rstrip("/")
                            if candidate_origin
                            and _is_loopback_target(candidate_origin)
                            else None
                        )
                    except ValueError:
                        endpoint_origin = None

                    if item.get("relative_to_frontend"):
                        verification_origin = (
                            endpoint_origin
                            if endpoint_origin and endpoint_origin != page_origin
                            else gateway_origin
                        )
                        parsed_path = urlsplit(endpoint_url).path or "/"
                        verification_url = urlunsplit(
                            (
                                urlsplit(verification_origin).scheme,
                                urlsplit(verification_origin).netloc,
                                parsed_path,
                                "",
                                "",
                            )
                        )
                    elif endpoint_origin:
                        verification_origin = endpoint_origin
                        verification_url = endpoint_url
                    else:
                        continue

                    if verification_origin not in calibrations:
                        calibration_url = urljoin(
                            verification_origin,
                            f".microscan-missing-{uuid.uuid4().hex}",
                        )
                        calibration = await limited_fetch(calibration_url)
                        calibrations[verification_origin] = (
                            calibration.signature_for(calibration_url)
                            if calibration.status_code is not None
                            else None
                        )
                    gateway_fallback = calibrations[verification_origin]

                    if not _same_origin(verification_url, verification_origin):
                        item["resolution_status"] = "unresolved"
                        item["verification_status"] = "inconclusive"
                        continue
                    item["resolved_url"] = verification_url
                    item["resolved_origin"] = verification_origin
                    item["resolution_status"] = "resolved"
                    if item["method"] != "GET":
                        continue
                    response = await limited_fetch(verification_url)
                    item["verification_url"] = verification_url
                    item["verification_status"] = (
                        "inconclusive"
                        if response.error or response.redirected
                        else "blocked"
                        if response.status_code in {401, 403}
                        else "not_found"
                        if response.status_code == 404
                        or gateway_fallback is not None
                        and response.signature_for(verification_url) == gateway_fallback
                        else "inconclusive"
                        if response.content_type == "text/html"
                        else "verified"
                        if response.status_code and 200 <= response.status_code < 300
                        else "inconclusive"
                    )
                    item["status_code"] = response.status_code
                    item["content_type"] = response.content_type
                    if response.allow:
                        item["allow"] = response.allow
                    item["size"] = response.size
                    item["content_truncated"] = response.truncated
                    item["response_time_ms"] = round(response.elapsed_ms, 2)
                    if "gateway_verification" not in item["sources"]:
                        item["sources"].append("gateway_verification")

        for identity, openapi_record in openapi_records.items():
            existing = endpoints.get(identity)
            if existing is None:
                endpoints[identity] = openapi_record
                continue
            sources = existing.setdefault("sources", [])
            if "openapi" not in sources:
                sources.append("openapi")
            for key in (
                "parameters",
                "request_body_fields",
                "request_content_types",
            ):
                values = openapi_record.get(key)
                if isinstance(values, list):
                    merged_values = (
                        existing.get(key)
                        if isinstance(existing.get(key), list)
                        else []
                    )
                    for value in values:
                        if value not in merged_values:
                            merged_values.append(value)
                    existing[key] = merged_values
            for key in (
                "request_content_type",
                "request_body_required",
                "auth_metadata",
                "openapi_version",
                "operation_id",
                "request_content_type_evidence",
                "template",
                "is_template",
                "resolved_origin",
                "resolved_url",
                "resolution_status",
            ):
                value = openapi_record.get(key)
                if value is not None and existing.get(key) is None:
                    existing[key] = value
            if openapi_record.get("is_template"):
                existing["is_template"] = True
            for status_code, content_types in openapi_record.get(
                "response_content_types", {}
            ).items():
                existing_types = existing.setdefault("response_content_types", {})
                merged_types = existing_types.setdefault(status_code, [])
                for content_type in content_types:
                    if content_type not in merged_types:
                        merged_types.append(content_type)
            assumption = openapi_record.get("server_resolution_assumption")
            if assumption and not existing.get("server_resolution_assumption"):
                existing["server_resolution_assumption"] = assumption
            evidence = existing.setdefault("evidence", [])
            for item in openapi_record["evidence"]:
                if item not in evidence:
                    evidence.append(item)

        result = {
            "target": page_url,
            "gateway_target": gateway_origin,
            "page_sources": page_sources,
            "scripts": scripts,
            "results": list(endpoints.values()),
            "summary": {
                "wordlist_paths": len(entries),
                "results": len(endpoints),
                "scripts_analyzed": len(scripts),
                "request_rate_limit": rate,
                "concurrency_limit": concurrency,
                "requests_made": requests_made[0],
                "requests_failed": requests_failed[0],
                "execution_time_limit_seconds": execution_limit_seconds,
                "execution_time_limited": execution_limited[0],
                "javascript_endpoint_limit": MAX_JS_ENDPOINTS,
                "openapi_documents_parsed": openapi_documents_parsed,
                "openapi_endpoint_count": len(openapi_records),
                "openapi_document_probe_count": openapi_document_probe_count,
            },
        }
        await self._notify(
            progress_callback,
            "File Discovery",
            "completed",
            (
                f"Collected {len(result['results'])} path and endpoint result(s); "
                f"OpenAPI/Swagger parsed {openapi_documents_parsed} document(s) "
                f"and found {len(openapi_records)} operation(s) after "
                f"{openapi_document_probe_count} targeted probe(s)."
            ),
        )
        return result
