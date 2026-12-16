import asyncio
import ast
import ipaddress
import json
import os
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import uuid4
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from app.logging_config import logger
from app.email_reports import (
    EmailAuthenticationError,
    EmailConfigurationError,
    EmailDeliveryError,
    EmailRecipientError,
    EmailReportPayload,
    send_gmail_report,
)
from discovery.file_discovery import (
    DEFAULT_WORDLIST,
    DEFAULT_WORDLIST_FILE,
    DEFAULT_WORDLIST_LIMIT,
    MAX_WORDLIST_ENTRIES,
    FileDiscovery,
    available_wordlists,
    load_wordlist_file,
    normalize_origin,
    wordlist_path_count,
)
from discovery.models import Discovery
from module.gateway_bypass import GatewayBypass
from module.modules import Modules
from module.pentest_report import build_pentest_report
from module.signin import LoginConfigurationError, Signin

app = FastAPI(title="MicroScan API", version="1.0.0")
SCAN_SESSION_ID = str(uuid4())
SCAN_HISTORY = {}

_SCAN_SENSITIVE_KEY = re.compile(
    r"(^|_)(password|passwd|secret|credential|credentials|api_key|private_key|"
    r"access_token|refresh_token|id_token|cookie|set_cookie|authorization|"
    r"bearer_token|session_token|token)(_|$)",
    re.IGNORECASE,
)


def _sanitize_scan_history(value):
    if isinstance(value, dict):
        sanitized = {}
        for key, child in value.items():
            normalized = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(key))
            normalized = re.sub(r"[^a-zA-Z0-9]+", "_", normalized).lower()
            if (
                _SCAN_SENSITIVE_KEY.search(normalized)
                and normalized not in {"token_or_session_detected"}
                and not normalized.endswith(("_token_detected", "_token_available", "_token_status", "_token_count"))
            ):
                sanitized[key] = "[REDACTED]"
            else:
                sanitized[key] = _sanitize_scan_history(child)
        return sanitized
    if isinstance(value, list):
        return [_sanitize_scan_history(item) for item in value]
    if not isinstance(value, str):
        return value

    return re.sub(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
        r"|(\b(?:authorization|cookie|set-cookie|password|passwd|token|api[_-]?key|"
        r"private[_-]?key|secret|credential)\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|"
        r"Bearer\s+[^\s,;]+|[^\s,;]+)"
        r"|\bBearer\s+[A-Za-z0-9._~+/-]+=*"
        r"|([a-z][a-z0-9+.-]*://)[^/@\s:]+(?::[^/@\s]*)?@"
        r"|([?&](?:password|passwd|token|access[_-]?token|refresh[_-]?token|"
        r"api[_-]?key|client[_-]?secret|secret|authorization|cookie)=)[^&#\s]*",
        lambda match: (
            "[REDACTED PRIVATE KEY]"
            if match.group(0).startswith("-----BEGIN")
            else f"{match.group(1)}[REDACTED]"
            if match.group(1)
            else f"Bearer [REDACTED]"
            if match.group(0).lower().startswith("bearer ")
            else f"{match.group(2)}[REDACTED]@"
            if match.group(2)
            else f"{match.group(3)}[REDACTED]"
        ),
        value,
        flags=re.IGNORECASE,
    )


def _new_scan_record(target, scan_mode):
    scan_id = str(uuid4())
    record = {
        "scan_id": scan_id,
        "session_id": SCAN_SESSION_ID,
        "target": _sanitize_scan_history(target),
        "scan_mode": scan_mode,
        "status": "running",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "stages": [],
        "report": None,
        "error": None,
        "status_code": None,
        "task": None,
        "cancel_event": threading.Event(),
        "subscribers": set(),
    }
    SCAN_HISTORY[scan_id] = record
    return record


def _public_scan_record(record, include_report=False, include_stages=True):
    result = {
        key: record[key]
        for key in (
            "scan_id",
            "session_id",
            "target",
            "scan_mode",
            "status",
            "created_at",
            "updated_at",
            "error",
            "status_code",
        )
    }
    if include_stages:
        result["stages"] = list(record["stages"])
    if include_report:
        result["report"] = record["report"]
    return result


def _publish_scan_event(record, event, *, sanitized=False):
    safe_event = event if sanitized else _sanitize_scan_history(event)
    record["updated_at"] = datetime.now(timezone.utc).isoformat()
    if safe_event.get("type") == "progress":
        stages = record["stages"]
        stage_index = next(
            (
                index
                for index, stage in enumerate(stages)
                if stage.get("stage") == safe_event.get("stage")
            ),
            None,
        )
        if stage_index is None:
            stages.append(safe_event)
        else:
            stages[stage_index] = safe_event
    for subscriber in tuple(record["subscribers"]):
        subscriber.put_nowait(safe_event)


def _scan_terminal_event(record):
    if record["status"] == "cancelled":
        return {
            "type": "complete",
            "scan_id": record["scan_id"],
            "session_id": SCAN_SESSION_ID,
            "status_code": 200,
            "payload": record["report"],
        }
    if record["report"] is not None:
        return {
            "type": "complete",
            "scan_id": record["scan_id"],
            "session_id": SCAN_SESSION_ID,
            "status_code": record["status_code"] or 200,
            "payload": record["report"],
        }
    return {
        "type": "error",
        "scan_id": record["scan_id"],
        "session_id": SCAN_SESSION_ID,
        "status_code": record["status_code"] or 500,
        "detail": record["error"] or "Scan failed.",
    }


def _cancelled_scan_report(record):
    stages = [
        {
            **stage,
            **(
                {
                    "status": "cancelled",
                    "detail": "Scan cancelled before this stage completed.",
                }
                if stage.get("status") == "running"
                else {}
            ),
        }
        for stage in record["stages"]
    ]
    return {
        "target": record["target"],
        "discovery_target": record["target"],
        "security_target": record["target"],
        "results": [],
        "summary": {
            "scan_mode": record["scan_mode"],
            "scan_status": "cancelled",
            "overall_conclusion": {
                "code": "scan_cancelled",
                "label": "Scan cancelled",
                "message": "The scan was cancelled before it completed.",
            },
            "coverage_complete": False,
            "coverage_limitations": ["The scan was cancelled before it completed."],
        },
        "findings": [],
        "test_results": [],
        "endpoint_assessments": [],
        "bola_assessments": [],
        "bola_baselines": [],
        "bola_active_tests": [],
        "rate_limit_assessments": [],
        "gateway_bypass": {"status": "cancelled", "services": []},
        "discovery_results": [],
        "discovery_summary": {},
        "discovery_stages": stages,
        "discovery_errors": {},
    }


@dataclass(frozen=True)
class RecursiveDiscoveryLimits:
    max_depth: int = 3
    max_origins: int = 3
    max_seeds_per_round: int = 50
    max_rounds: int = 4
    command_timeout_seconds: int = 45


DISCOVERY_LIMITS = RecursiveDiscoveryLimits()


class FileDiscoveryRequest(BaseModel):
    target: str = Field(max_length=2048)
    wordlist: str | None = Field(default=None, max_length=20000)
    wordlist_name: str | None = Field(default=None, max_length=255)
    wordlist_limit: int = Field(default=DEFAULT_WORDLIST_LIMIT, ge=1, le=MAX_WORDLIST_ENTRIES)
    requests_per_second: float = Field(default=2, ge=0.5, le=5)
    timeout: float = Field(default=5, ge=1, le=15)
    concurrency: int = Field(default=2, ge=1, le=5)
    analyze_javascript: bool = True
    verify_endpoints: bool = False
    gateway_target: str | None = Field(default=None, max_length=2048)


def validate_target(target: str):
    try:
        return Signin.normalize_target(target)
    except LoginConfigurationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _is_loopback_request(request: Request):
    if request.client is None:
        return False
    try:
        return ipaddress.ip_address(request.client.host).is_loopback
    except ValueError:
        return False


def _normalized_scope_origin(value):
    normalized = validate_target(value)
    parts = urlsplit(normalized)
    hostname = (parts.hostname or "").lower()
    if hostname in {"localhost", "127.0.0.1", "::1"}:
        return normalize_origin(normalized).rstrip("/")
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), "", "", ""))


def _normalized_scope_hostname(value):
    normalized = validate_target(value)
    return (urlsplit(normalized).hostname or "").lower()


def _normalized_endpoint_identity(origin, method, path, query=None):
    if not isinstance(origin, str) or not isinstance(method, str) or not isinstance(path, str):
        return None
    try:
        normalized_origin = _normalized_scope_origin(origin)
    except (ValueError, HTTPException):
        return None
    normalized_method = method.strip().upper()
    normalized_path = path if path.startswith("/") else f"/{path}"
    normalized_query = query if isinstance(query, str) else ""
    return (
        normalized_origin,
        normalized_method,
        normalized_path,
        normalized_query,
    )


def _discovery_record_origin(record, fallback_origin=None):
    if not isinstance(record, dict):
        return fallback_origin
    candidate = (
        record.get("resolved_url")
        or record.get("verification_url")
        or record.get("url")
    )
    if isinstance(candidate, str):
        try:
            parsed = urlsplit(candidate)
            if parsed.scheme and parsed.netloc:
                return _normalized_scope_origin(
                    urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
                )
        except (ValueError, HTTPException):
            pass
    return fallback_origin


def _discovered_url_origins(file_result):
    origins = set()
    records = file_result.get("results", []) if isinstance(file_result, dict) else []
    for record in records:
        if not isinstance(record, dict) or record.get("is_template"):
            continue
        candidate = (
            record.get("resolved_url")
            or record.get("verification_url")
            or record.get("url")
        )
        if not isinstance(candidate, str):
            continue
        try:
            parts = urlsplit(candidate)
            if not parts.scheme or not parts.netloc:
                continue
            origin = _normalized_scope_origin(
                urlunsplit((parts.scheme, parts.netloc, "", "", ""))
            )
        except (ValueError, HTTPException):
            continue
        origins.add(origin)
    return origins


def _discovered_same_host_origins(file_result, target):
    target_hostname = _normalized_scope_hostname(target)
    return {
        origin
        for origin in _discovered_url_origins(file_result)
        if _normalized_scope_hostname(origin) == target_hostname
    }


def _authorized_scan_scope(target, scope_origins):
    origins = [_normalized_scope_origin(target)]
    for origin in scope_origins or []:
        if not origin:
            continue
        normalized = _normalized_scope_origin(origin)
        if _normalized_scope_hostname(normalized) != _normalized_scope_hostname(target):
            raise HTTPException(
                status_code=400,
                detail=(
                    "Additional scan scope must use the same hostname as the target."
                ),
            )
        if normalized not in origins:
            origins.append(normalized)
    return origins


def _static_api_seed_path(value):
    if not isinstance(value, str) or not value.startswith("/") or value.startswith("//"):
        return None
    if (
        not re.match(r"^/api(?:/|$)", value, re.IGNORECASE)
        or value == "/"
        or any(character.isspace() for character in value)
        or "\\" in value
        or "?" in value
        or "#" in value
        or "${" in value
        or re.search(r"\{[^/}]+\}|(?<![\w]):[A-Za-z_$][\w$]*(?=/|$)", value)
    ):
        return None
    return value


def _static_route_path(value):
    if not isinstance(value, str) or not value.startswith("/") or value.startswith("//"):
        return None
    if (
        any(character.isspace() for character in value)
        or "\\" in value
        or "?" in value
        or "#" in value
        or "${" in value
        or re.search(r"\{[^/}]+\}|(?<![\w]):[A-Za-z_$][\w$]*(?=/|$)", value)
    ):
        return None
    return value


def _javascript_root_origin(item):
    sources = item.get("sources")
    url = item.get("url")
    if (
        not isinstance(sources, list)
        or "javascript" not in sources
        or item.get("is_api_endpoint") is True
        or not isinstance(url, str)
    ):
        return None
    try:
        parsed = urlsplit(url)
        if (
            parsed.scheme in {"http", "https"}
            and parsed.netloc
            and parsed.path in {"", "/"}
            and not parsed.query
            and not parsed.fragment
        ):
            return _normalized_scope_origin(
                urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
            )
    except (ValueError, HTTPException):
        return None
    return None


def _javascript_api_base(item):
    sources = item.get("sources")
    url = item.get("url")
    evidence = item.get("evidence")
    if (
        not isinstance(sources, list)
        or "javascript" not in sources
        or not isinstance(url, str)
        or not any(
            isinstance(entry, dict)
            and isinstance(entry.get("snippet"), str)
            and re.search(
                r"(?i)\b(?:api[_-]?(?:base|url)|base[_-]?url)\b",
                entry["snippet"],
            )
            for entry in (evidence if isinstance(evidence, list) else [])
        )
    ):
        return None
    try:
        parsed = urlsplit(url)
        if parsed.scheme in {"http", "https"} and parsed.netloc:
            return urlunsplit(
                (parsed.scheme, parsed.netloc, parsed.path or "/", "", "")
            )
    except ValueError:
        return None
    return None


def _safe_seed_evidence(evidence):
    safe = []
    for entry in evidence if isinstance(evidence, list) else []:
        if not isinstance(entry, dict):
            continue
        source_url = entry.get("source_url")
        if isinstance(source_url, str):
            try:
                parts = urlsplit(source_url)
                if parts.scheme and parts.netloc:
                    source_url = urlunsplit(
                        (parts.scheme, parts.netloc, parts.path, "", "")
                    )
            except ValueError:
                source_url = "[invalid source URL]"
        snippet = entry.get("snippet")
        if isinstance(snippet, str):
            snippet = re.sub(
                r"""(?i)(authorization|cookie|password|passwd|token|api[_-]?key|secret)(\s*[:=]\s*)(["']?)[^"'\s,;}]+""",
                r"\1\2\3[REDACTED]",
                snippet,
            )
            snippet = snippet[:240]
        safe.append(
            {
                "source_url": source_url,
                "snippet": snippet,
            }
        )
    return safe


def _safe_command_arguments(command):
    safe = []
    for argument in command if isinstance(command, (list, tuple)) else []:
        value = str(argument)
        value = re.sub(
            r"""(?i)(token|password|passwd|api[_-]?key|secret)(=|:)([^&\s]+)""",
            r"\1\2[REDACTED]",
            value,
        )
        safe.append(value)
    return safe


def _command_from_error(error):
    match = re.search(r"command=(\[[^\]]*\])", str(error))
    if not match:
        return []
    try:
        command = ast.literal_eval(match.group(1))
    except (SyntaxError, ValueError):
        return []
    return _safe_command_arguments(command)


def _safe_inventory_url(value):
    if not isinstance(value, str):
        return None
    try:
        parts = urlsplit(value)
        if not parts.scheme or not parts.hostname:
            return parts.path[:300] if parts.path.startswith("/") else "[invalid URL]"
        hostname = parts.hostname
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"
        port = f":{parts.port}" if parts.port else ""
        return urlunsplit(
            (parts.scheme.lower(), f"{hostname}{port}", parts.path[:300], "", "")
        )
    except ValueError:
        return "[invalid URL]"


def _recursive_seed_batches(file_result, frontend_target, authorized_origins):
    records = file_result.get("results", []) if isinstance(file_result, dict) else []
    allowed = set(authorized_origins)
    frontend_origin = _normalized_scope_origin(frontend_target)
    paths_by_origin = {}
    relative_paths = []
    base_urls_by_origin = {}
    diagnostics = []
    for item in records:
        if not isinstance(item, dict):
            continue
        sources = item.get("sources")
        source_list = sources if isinstance(sources, list) else []
        if not any(source in {"javascript", "html"} for source in source_list):
            continue
        evidence = item.get("evidence")
        base_constant = "javascript" in source_list and any(
            isinstance(entry, dict)
            and isinstance(entry.get("snippet"), str)
            and re.search(
                r"(?i)\b(?:api[_-]?(?:base|url)|base[_-]?url)\b",
                entry["snippet"],
            )
            for entry in (evidence if isinstance(evidence, list) else [])
        )
        root_origin = _javascript_root_origin(item)
        explicit_api_base = _javascript_api_base(item)
        method = str(item.get("method") or "GET").upper()
        raw_url = item.get("url")
        discovered_url = item.get("discovered_url") or item.get("discovered_path")
        diagnostic = {
            "original_path": discovered_url or raw_url or item.get("template"),
            "original_url": raw_url,
            "observed_method": method,
            "source": source_list,
            "source_evidence": _safe_seed_evidence(evidence),
            "resolved_origin": None,
            "resolved_url": None,
            "scope_authorized": False,
            "classification": "dynamic" if item.get("is_template") or item.get("template") else "static",
            "seed_path": None,
            "runner_method": "GET",
            "seed_eligible": False,
            "exclusion_reason": None,
        }
        if item.get("is_template") or item.get("template"):
            diagnostic["exclusion_reason"] = "Dynamic URL template; literal requests are prohibited."
            diagnostics.append(diagnostic)
            continue
        path = None
        if isinstance(discovered_url, str):
            try:
                parsed_discovered = urlsplit(discovered_url)
                path_value = (
                    parsed_discovered.path
                    if parsed_discovered.scheme and parsed_discovered.netloc
                    else discovered_url
                )
                path = _static_api_seed_path(path_value)
            except ValueError:
                path = None
        if not path and isinstance(raw_url, str):
            try:
                path = _static_api_seed_path(urlsplit(raw_url).path)
            except ValueError:
                path = None
        endpoint_classification = str(item.get("classification") or "").lower()
        direct_route_evidence = (
            bool({"javascript", "html"} & set(source_list))
            and isinstance(evidence, list)
            and any(
                isinstance(entry, dict)
                and (
                    isinstance(entry.get("snippet"), str)
                    or isinstance(entry.get("source_url"), str)
                )
                for entry in evidence
            )
        )
        classified_api_route = (
            item.get("is_api_endpoint") is True
            or endpoint_classification in {"api_endpoint", "api endpoint"}
        )
        if endpoint_classification == "frontend_route":
            diagnostic["exclusion_reason"] = (
                "Discovery classified this record as a frontend route, not an API route."
            )
            diagnostics.append(diagnostic)
            continue
        content_type = str(
            item.get("content_type") or item.get("response_content_type") or ""
        ).split(";", 1)[0].strip().lower()
        raw_status_code = item.get("status_code") or item.get("status")
        try:
            status_code = int(raw_status_code) if raw_status_code is not None else None
        except (TypeError, ValueError):
            status_code = None
        if (
            item.get("verification_status") == "not_found"
            or content_type in {"text/html", "application/xhtml+xml"}
            and isinstance(status_code, int)
            and 200 <= status_code < 300
        ):
            diagnostic["exclusion_reason"] = (
                "Discovery response indicates a missing route or frontend HTML fallback."
            )
            diagnostics.append(diagnostic)
            continue
        if not (classified_api_route or (path and direct_route_evidence)):
            base_url = explicit_api_base or (
                f"{root_origin}/" if root_origin else None
            )
            if base_url:
                base_parts = urlsplit(base_url)
                base_origin = _normalized_scope_origin(
                    urlunsplit(
                        (
                            base_parts.scheme,
                            base_parts.netloc,
                            "",
                            "",
                            "",
                        )
                    )
                )
                diagnostic["resolved_origin"] = base_origin
                diagnostic["resolved_url"] = base_url
                diagnostic["scope_authorized"] = base_origin in allowed
                if base_origin in allowed:
                    base_urls_by_origin.setdefault(base_origin, set()).add(base_url)
                    diagnostic["exclusion_reason"] = (
                        "Origin evidence only; root URL is not an API route."
                        if root_origin
                        else "API base evidence only; base URL is not an API route."
                    )
                else:
                    diagnostic["exclusion_reason"] = (
                        "API base origin is outside the authorized scan scope."
                    )
            else:
                diagnostic["exclusion_reason"] = (
                    "Discovery record is not classified as an API endpoint or API base."
                )
            diagnostics.append(diagnostic)
            continue
        if not path:
            diagnostic["exclusion_reason"] = (
                "No static /api/* path could be extracted from the original discovery URL."
            )
            diagnostics.append(diagnostic)
            continue
        diagnostic["original_path"] = discovered_url or path
        diagnostic["seed_path"] = path
        candidate_url = (
            item.get("resolved_url")
            or item.get("verification_url")
            or raw_url
        )
        has_resolved_origin = bool(
            item.get("resolved_url") or item.get("verification_url")
        )
        try:
            discovered_parts = (
                urlsplit(discovered_url)
                if isinstance(discovered_url, str)
                else None
            )
            raw_url_parts = urlsplit(raw_url) if isinstance(raw_url, str) else None
        except ValueError:
            diagnostic["exclusion_reason"] = "Candidate URL is malformed."
            diagnostics.append(diagnostic)
            continue
        absolute_discovered_reference = bool(
            discovered_parts and discovered_parts.scheme and discovered_parts.netloc
        )
        absolute_raw_reference = bool(
            raw_url_parts and raw_url_parts.scheme and raw_url_parts.netloc
        )
        raw_url_origin = None
        if absolute_raw_reference:
            try:
                raw_url_origin = _normalized_scope_origin(
                    urlunsplit(
                        (
                            raw_url_parts.scheme,
                            raw_url_parts.netloc,
                            "",
                            "",
                            "",
                        )
                    )
                )
            except (ValueError, HTTPException):
                diagnostic["exclusion_reason"] = "Candidate URL is malformed."
                diagnostics.append(diagnostic)
                continue
        absolute_reference = absolute_discovered_reference or bool(
            absolute_raw_reference
            and (
                not item.get("relative_to_frontend")
                or raw_url_origin != frontend_origin
            )
        )
        relative_path = not absolute_reference and bool(
            item.get("relative_to_frontend")
            or isinstance(discovered_url, str) and discovered_url.startswith("/")
            or isinstance(raw_url, str)
            and raw_url.startswith("/")
            and not raw_url.startswith("//")
        )
        candidate_origin = None
        if isinstance(candidate_url, str) and (
            base_constant or root_origin or not relative_path or has_resolved_origin
        ):
            try:
                parsed_url = urlsplit(candidate_url)
                if (
                    parsed_url.scheme
                    and parsed_url.netloc
                    and (
                        not relative_path
                        or has_resolved_origin
                    )
                ):
                    origin = _normalized_scope_origin(
                        urlunsplit((parsed_url.scheme, parsed_url.netloc, "", "", ""))
                    )
                    diagnostic["resolved_origin"] = origin
                    diagnostic["scope_authorized"] = origin in allowed
                    if origin in allowed:
                        candidate_origin = origin
                        if base_constant or root_origin and origin != frontend_origin:
                            base_urls_by_origin.setdefault(origin, set()).add(
                                f"{origin}/"
                            )
            except (ValueError, HTTPException):
                diagnostic["exclusion_reason"] = "Candidate URL is malformed."
                diagnostics.append(diagnostic)
                continue
        frontend_only_resolution = bool(
            relative_path
            and candidate_origin == frontend_origin
            and item.get("resolution_rule") == "urljoin"
            and not item.get("verification_url")
        )
        if relative_path and (
            not has_resolved_origin or frontend_only_resolution
        ):
            relative_paths.append(            (path, diagnostic, item, discovered_url or path))
            diagnostics.append(diagnostic)
            continue
        if candidate_origin not in allowed:
            diagnostic["exclusion_reason"] = (
                "Resolved origin is missing or outside the authorized scan scope."
            )
            diagnostics.append(diagnostic)
            continue
        diagnostic["resolved_url"] = f"{candidate_origin}{path}"
        diagnostic["seed_eligible"] = True
        paths_by_origin.setdefault(candidate_origin, []).append(path)
        diagnostics.append(diagnostic)

    if relative_paths:
        if base_urls_by_origin:
            relative_targets = set(base_urls_by_origin)
        else:
            relative_targets = {frontend_origin}
        authorized_relative_targets = relative_targets & allowed
        for path, diagnostic, item, observed_reference in relative_paths:
            if not authorized_relative_targets:
                diagnostic["exclusion_reason"] = (
                    "No candidate origin for this relative path is authorized."
                )
                continue
            for origin in authorized_relative_targets:
                bases = base_urls_by_origin.get(origin) or {f"{origin}/"}
                resolved_routes = set()
                for base_url in bases:
                    resolved = urljoin(base_url, observed_reference)
                    resolved_parts = urlsplit(resolved)
                    resolved_origin = _normalized_scope_origin(
                        urlunsplit(
                            (
                                resolved_parts.scheme,
                                resolved_parts.netloc,
                                "",
                                "",
                                "",
                            )
                        )
                    )
                    if resolved_origin == origin:
                        route = _static_route_path(resolved_parts.path)
                        if route:
                            resolved_routes.add(route)
                if not resolved_routes:
                    diagnostic["exclusion_reason"] = (
                        "Relative path could not be safely resolved against an authorized API base."
                    )
                    continue
                diagnostic["resolved_origin"] = origin
                diagnostic["scope_authorized"] = True
                diagnostic["seed_eligible"] = True
                diagnostic["resolved_url"] = f"{origin}{sorted(resolved_routes)[0]}"
                item["resolved_url"] = diagnostic["resolved_url"]
                item["resolved_origin"] = origin
                item["resolution_status"] = "resolved"
                item["resolution_rule"] = (
                    "explicit_api_base"
                    if origin in base_urls_by_origin
                    else "authorized_origin"
                )
                paths_by_origin.setdefault(origin, []).extend(
                    sorted(resolved_routes)
                )

    batches = []
    for origin in authorized_origins:
        paths = list(dict.fromkeys(paths_by_origin.get(origin, [])))
        if paths:
            batches.append((origin, paths))
    for diagnostic in diagnostics:
        if diagnostic["seed_eligible"]:
            continue
        if diagnostic["exclusion_reason"] is None:
            diagnostic["exclusion_reason"] = (
                "Candidate was not assigned to an authorized seed target."
            )
    for diagnostic in diagnostics:
        evidence_json = json.dumps(diagnostic, ensure_ascii=True, sort_keys=True)
        logger.info("Seed candidate evaluated | candidate=%s", evidence_json)
    file_result["seed_candidate_diagnostics"] = diagnostics
    return batches


def _authorized_discovered_origins(file_result, authorized_origins):
    return _discovered_url_origins(file_result) & set(authorized_origins)


def _merge_file_discovery_results(destination, incoming):
    if not isinstance(incoming, dict):
        return
    existing_records = destination.setdefault("results", [])
    identities = {
        (
            item.get("method"),
            item.get("discovered_url") or item.get("discovered_path") or item.get("url"),
            item.get("template"),
        )
        for item in existing_records
        if isinstance(item, dict)
    }
    for item in incoming.get("results", []):
        if not isinstance(item, dict):
            continue
        identity = (
            item.get("method"),
            item.get("discovered_url") or item.get("discovered_path") or item.get("url"),
            item.get("template"),
        )
        if identity in identities:
            continue
        identities.add(identity)
        existing_records.append(item)
    destination.setdefault("page_sources", []).extend(
        page
        for page in incoming.get("page_sources", [])
        if page not in destination.get("page_sources", [])
    )
    destination.setdefault("scripts", []).extend(
        script
        for script in incoming.get("scripts", [])
        if script not in destination.get("scripts", [])
    )


def _deduplicate_seed_results(results, origin):
    unique = []
    seen = set()
    for item in results if isinstance(results, list) else []:
        if not isinstance(item, dict):
            continue
        method = str(item.get("method") or "GET").upper()
        path = _route_path(item.get("path") or item.get("target"), origin)
        if not path:
            continue
        identity = (origin, path, method)
        if identity in seen:
            continue
        seen.add(identity)
        record = dict(item)
        record["method"] = method
        record["path"] = path
        record["resolved_url"] = f"{origin}{path}"
        unique.append(record)
    return unique


def _api_candidate_security_target(
    primary_target,
    authorized_origins,
    discovery_results,
):
    authorized = set(authorized_origins)
    for record in discovery_results:
        if not isinstance(record, dict):
            continue
        if str(record.get("method") or "").upper() != "GET":
            continue
        candidate = (
            record.get("resolved_url")
            or record.get("verification_url")
            or record.get("url")
        )
        if not isinstance(candidate, str):
            continue
        try:
            parts = urlsplit(candidate)
            if not parts.scheme or not parts.netloc:
                continue
            origin = _normalized_scope_origin(
                urlunsplit((parts.scheme, parts.netloc, "", "", ""))
            )
            path = _static_route_path(parts.path or "/")
        except (ValueError, HTTPException):
            continue
        if (
            origin in authorized
            and path
            and path != "/"
            and _has_api_discovery_evidence(record)
        ):
            return origin
    return primary_target


def _jwt_inventory_candidates(
    discovery_inventory,
    security_target,
    authorized_origins,
):
    candidates = []
    exclusions = []
    target_origin = _normalized_scope_origin(security_target)
    authorized = set(authorized_origins)
    seen = set()

    for record in discovery_inventory:
        if not isinstance(record, dict):
            continue
        original_url = record.get("original_url") or record.get("url")
        candidate_url = (
            record.get("resolved_url")
            or record.get("verification_url")
            or record.get("url")
        )
        method_value = record.get("method")
        method = str(method_value).strip().upper() if method_value else ""
        reason = None
        if record.get("template") or record.get("is_template"):
            reason = "Unresolved dynamic template cannot be sent as a literal request."
        elif method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
            reason = (
                f"Unsupported or unknown discovery method {method or 'UNKNOWN'}; "
                "JWT probes support GET, POST, PUT, PATCH, DELETE, HEAD, and OPTIONS."
            )
        elif not isinstance(candidate_url, str) or not candidate_url:
            reason = "No resolved endpoint URL is available."
        elif (
            record.get("resolution_status") == "unresolved"
            or isinstance(original_url, str)
            and original_url.startswith("/")
            and not record.get("resolved_url")
            and not record.get("verification_url")
        ):
            reason = "Relative discovery has no resolved in-scope origin."

        parsed = None
        if reason is None:
            try:
                parsed = urlsplit(candidate_url)
                if (
                    parsed.scheme not in {"http", "https"}
                    or not parsed.netloc
                    or parsed.username
                    or parsed.password
                    or parsed.query
                    or parsed.fragment
                ):
                    reason = "Resolved endpoint URL is malformed or contains query data."
                else:
                    origin = _normalized_scope_origin(
                        urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
                    )
                    if origin not in authorized:
                        reason = "Resolved endpoint origin is outside the authorized scan scope."
                    elif origin != target_origin:
                        reason = (
                            "Resolved endpoint is authorized but is not on the selected "
                            "JWT testing origin."
                        )
            except (ValueError, HTTPException):
                reason = "Resolved endpoint URL is malformed or outside supported scope."

        path = _static_route_path(parsed.path or "/") if parsed else None
        if reason is None and (not path or path == "/"):
            reason = "Origin root is not an API route."
        if reason is None and (
            "${" in path
            or re.search(r"\{[^/}]+\}|(?<![\w]):[A-Za-z_$][\w$]*(?=/|$)", path)
        ):
            reason = "Unresolved dynamic template cannot be sent as a literal request."
        if reason is None and not _has_api_discovery_evidence(record):
            reason = "Discovery record is not classified as an API route."
        status_code = _endpoint_status(record)
        if reason is None and status_code == 405:
            reason = (
                "Discovery returned HTTP 405 for the observed method; no alternate "
                "method is inferred."
            )
        if reason is None and status_code == 404:
            reason = "Discovery returned HTTP 404 for this route."
        content_type = record.get("content_type")
        if reason is None and isinstance(content_type, str) and (
            content_type.split(";", 1)[0].strip().lower() == "text/html"
        ):
            reason = (
                "Discovery returned HTML rather than an API response; SPA fallback "
                "content is not a JWT endpoint candidate."
            )
        sources = record.get("sources")
        source_set = (
            {source for source in sources if isinstance(source, str)}
            if isinstance(sources, list)
            else set()
        )
        if (
            reason is None
            and status_code == 200
            and not content_type
            and "kiterunner" in source_set
            and record.get("verification_status") != "verified"
        ):
            reason = (
                "Kiterunner returned HTTP 200 without Content-Type evidence; "
                "endpoint verification has not confirmed an API response."
            )
        if (
            reason is None
            and record.get("verification_status") != "verified"
        ):
            if status_code not in {401, 403} and not (
                isinstance(status_code, int) and 200 <= status_code < 300
            ):
                reason = (
                    "No endpoint response evidence establishes a safe JWT candidate; "
                    "transport or policy blocks remain inconclusive."
                )

        if reason:
            exclusions.append(
                {
                    "method": method or "UNKNOWN",
                    "url": _safe_inventory_url(candidate_url),
                    "reason": reason,
                }
            )
            continue

        identity = (origin, path, method)
        if identity in seen:
            exclusions.append(
                {
                    "method": method,
                    "url": _safe_inventory_url(candidate_url),
                    "reason": "Duplicate resolved URL and method.",
                }
            )
            continue
        seen.add(identity)
        candidates.append(
            {
                **record,
                "method": method,
                "path": path,
                "resolved_url": candidate_url,
                "discovery_source": "discovery",
                "discovered": True,
                "discovery_sources": [
                    source
                    for source in (
                        record.get("sources")
                        if isinstance(record.get("sources"), list)
                        else []
                    )
                    if source
                    in {"javascript", "html", "kiterunner", "kiterunner_seeded"}
                ],
                "discovery_evidence": (
                    list(record["evidence"])
                    if isinstance(record.get("evidence"), list)
                    else []
                ),
                "responses": (
                    [{"sc": status_code}]
                    if isinstance(status_code, int)
                    else record.get("responses", [])
                ),
            }
        )
    return candidates, exclusions


def _jwt_discovery_inventory(discovery_inventory, security_target, authorized_origins):
    records = []
    authorized = set(authorized_origins)
    target_origin = _normalized_scope_origin(security_target)
    for record in discovery_inventory:
        if not isinstance(record, dict):
            continue
        method = str(record.get("method") or "").strip().upper()
        candidate_url = (
            record.get("resolved_url")
            or record.get("verification_url")
            or record.get("url")
        )
        if (
            not method
            or not re.fullmatch(r"[A-Z]+", method)
            or record.get("template")
            or record.get("is_template")
            or not isinstance(candidate_url, str)
        ):
            continue
        try:
            parsed = urlsplit(candidate_url)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.netloc
                or parsed.username
                or parsed.password
                or parsed.query
                or parsed.fragment
            ):
                continue
            origin = _normalized_scope_origin(
                urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
            )
        except (ValueError, HTTPException):
            continue
        path = _static_route_path(parsed.path or "/")
        if (
            origin not in authorized
            or origin != target_origin
            or not path
            or path == "/"
            or not _has_api_discovery_evidence(record)
        ):
            continue
        records.append(
            {
                **record,
                "method": method,
                "path": path,
                "responses": (
                    [{"sc": record["status_code"]}]
                    if isinstance(record.get("status_code"), int)
                    else record.get("responses", [])
                ),
            }
        )
    return records


def _endpoint_status(endpoint):
    responses = endpoint.get("responses")
    for response in responses if isinstance(responses, list) else []:
        if isinstance(response, dict):
            status = response.get("sc") or response.get("status_code") or response.get("status")
            try:
                if status is not None:
                    return int(status)
            except (TypeError, ValueError):
                pass
    for field in ("status_code", "status"):
        try:
            if endpoint.get(field) is not None:
                return int(endpoint[field])
        except (TypeError, ValueError):
            pass
    return None


def _endpoint_content_type(endpoint):
    for candidate in (
        endpoint.get("content_type"),
        endpoint.get("content-type"),
        endpoint.get("headers", {}).get("content-type")
        if isinstance(endpoint.get("headers"), dict)
        else None,
    ):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.split(";", 1)[0].strip().lower()
    responses = endpoint.get("responses")
    for response in responses if isinstance(responses, list) else []:
        if not isinstance(response, dict):
            continue
        candidate = response.get("content_type") or response.get("content-type")
        headers = response.get("headers")
        if not candidate and isinstance(headers, dict):
            candidate = headers.get("content-type") or headers.get("Content-Type")
        if isinstance(candidate, str) and candidate.strip():
            return candidate.split(";", 1)[0].strip().lower()
    return None


def _has_api_discovery_evidence(record):
    classification = str(record.get("classification") or "").strip().lower()
    if (
        record.get("is_api_endpoint") is True
        or classification in {"api_endpoint", "api endpoint"}
    ):
        return True

    sources = record.get("sources")
    sources = (
        {source for source in sources if isinstance(source, str)}
        if isinstance(sources, list)
        else set()
    )
    if sources & {"kiterunner", "kiterunner_seeded"}:
        return True

    if "javascript" not in sources:
        return False
    if (
        isinstance(record.get("request_body_fields"), list)
        and record.get("request_body_fields")
        and record.get("request_content_type_evidence")
    ):
        return True

    content_type = _endpoint_content_type(record)
    return bool(
        record.get("verification_status") == "verified"
        and content_type
        and (
            content_type == "application/json"
            or content_type == "application/problem+json"
            or content_type.endswith("+json")
            or content_type in {"application/xml", "text/xml"}
            or content_type.endswith("+xml")
        )
    )


def _discovery_observation(endpoint, source, url, method):
    status = _endpoint_status(endpoint)
    content_type = _endpoint_content_type(endpoint)
    allow = _endpoint_allow_methods(endpoint)
    return {
        "source": source,
        "method": method,
        "url": _safe_inventory_url(url),
        "status_code": status,
        "content_type": content_type,
        "verification_status": endpoint.get("verification_status"),
        "allow": allow if status == 405 else None,
    }


def _normalize_discovery_results(records):
    records_by_route = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        route_url = record.get("resolved_url") or record.get("verification_url") or record.get("url")
        try:
            parsed = urlsplit(route_url or "")
            method = str(record.get("method") or "").upper()
            route_identity = (
                method,
                parsed.scheme.lower(),
                parsed.netloc.lower(),
                parsed.path.rstrip("/") or "/",
                parsed.query,
            )
        except ValueError:
            continue
        records_by_route.setdefault(route_identity, []).append(record)

    for record in records:
        if not isinstance(record, dict):
            continue
        status = _endpoint_status(record)
        content_type = _endpoint_content_type(record)
        current_state = record.get("verification_status")
        if status in {401, 403}:
            record["verification_status"] = "blocked"
        elif status == 405:
            record["verification_status"] = "inconclusive"
        elif status == 404 or current_state == "not_found":
            html_fallback = (
                current_state == "not_found"
                and status is not None
                and 200 <= status < 300
                and content_type in {"text/html", "application/xhtml+xml"}
            )
            if html_fallback:
                record["verification_status"] = "not_found"
                record["verification_reason"] = (
                    "Response fingerprint matched the frontend HTML fallback."
                )
                continue

            sources = record.get("sources")
            evidence = record.get("evidence")
            direct_route_evidence = (
                isinstance(sources, list)
                and bool({"javascript", "html"} & set(sources))
                and isinstance(evidence, list)
                and bool(evidence)
            )
            route_url = (
                record.get("resolved_url")
                or record.get("verification_url")
                or record.get("url")
            )
            try:
                parsed = urlsplit(route_url or "")
                method = str(record.get("method") or "").upper()
                route_identity = (
                    method,
                    parsed.scheme.lower(),
                    parsed.netloc.lower(),
                    parsed.path.rstrip("/") or "/",
                    parsed.query,
                )
                related_endpoint_evidence = any(
                    other is not record
                    and _endpoint_status(other) in {200, 201, 202, 204, 401, 403, 405}
                    for other in records_by_route.get(route_identity, [])
                )
            except ValueError:
                related_endpoint_evidence = False
            if direct_route_evidence or related_endpoint_evidence:
                record["verification_status"] = "inconclusive"
                record["verification_reason"] = (
                    "HTTP 404 conflicts with independent route evidence; review is required."
                )
            else:
                record["verification_status"] = "not_found"
                record["verification_reason"] = "Discovery returned HTTP 404."
        elif status is not None and current_state not in {
            "verified",
            "blocked",
            "inconclusive",
            "not_found",
        }:
            record["verification_status"] = "discovered"
    return records


def _discovery_category(record):
    verification = record.get("verification_status")
    status = _endpoint_status(record)
    if verification == "not_found":
        return "not_found"
    if verification == "blocked":
        return "blocked"
    if verification == "inconclusive":
        return "inconclusive"
    if status == 404:
        return "not_found"
    if status in {401, 403}:
        return "blocked"
    if status == 405 or record.get("resolution_status") == "unresolved":
        return "inconclusive"
    return "actionable"


def _endpoint_allow_methods(endpoint):
    if not isinstance(endpoint, dict):
        return None
    response_records = endpoint.get("responses")
    response_records = response_records if isinstance(response_records, list) else []
    sources = [endpoint, *[item for item in response_records if isinstance(item, dict)]]
    for source in sources:
        headers = source.get("headers") or source.get("response_headers")
        value = (
            source.get("allow")
            or source.get("allow_header")
            or (
                headers.get("allow") or headers.get("Allow")
                if isinstance(headers, dict)
                else None
            )
        )
        if isinstance(value, str) and value.strip():
            methods = [
                method.strip().upper()
                for method in value.split(",")
                if re.fullmatch(r"\s*[A-Za-z]+\s*", method)
            ]
            if methods:
                return ", ".join(dict.fromkeys(methods))
    return None


def _has_usable_kiterunner_evidence(endpoint):
    content_type = _endpoint_content_type(endpoint)
    if not content_type or "html" in content_type:
        return False
    return content_type in {
        "application/json",
        "application/problem+json",
        "application/xml",
        "text/xml",
        "application/protobuf",
        "application/octet-stream",
    } or content_type.endswith("+json") or content_type.endswith("+xml")


def _verification_state(status):
    if status in {401, 403}:
        return "blocked"
    if status == 404:
        return "not_found"
    return "discovered" if status is None else "inconclusive"


def _route_path(value, origin):
    if not isinstance(value, str) or not value.strip():
        return None
    parsed = urlsplit(value.strip())
    if parsed.scheme or parsed.netloc:
        if parsed.query or parsed.fragment:
            return None
        value_origin = urlsplit(value)
        target_origin = urlsplit(origin)
        if (value_origin.scheme.lower(), value_origin.netloc.lower()) != (
            target_origin.scheme.lower(),
            target_origin.netloc.lower(),
        ):
            return None
        return parsed.path or "/"
    if parsed.query or parsed.fragment:
        return None
    return value.strip() if value.startswith("/") else f"/{value.strip()}"


def _correlate_discoveries(
    kiterunner_results,
    file_results,
    scan_origin,
    target_origin,
    frontend_page_scanned=False,
    security_target=None,
):
    security_target = security_target or scan_origin
    unified = {}
    analyzed_endpoints = {}

    for endpoint in kiterunner_results:
        if not isinstance(endpoint, dict):
            continue
        raw_method = endpoint.get("method")
        method = str(raw_method).upper() if raw_method else None
        resolved_url = endpoint.get("resolved_url")
        result_origin = scan_origin
        if isinstance(resolved_url, str):
            try:
                resolved_parts = urlsplit(resolved_url)
                if resolved_parts.scheme and resolved_parts.netloc:
                    result_origin = urlunsplit(
                        (resolved_parts.scheme, resolved_parts.netloc, "", "", "")
                    )
            except ValueError:
                pass
        path = _route_path(endpoint.get("path") or endpoint.get("target"), result_origin)
        if not path:
            continue
        url = urlunsplit(
            (
                urlsplit(result_origin).scheme.lower(),
                urlsplit(result_origin).netloc.lower(),
                path,
                "",
                "",
            )
        )
        status = _endpoint_status(endpoint)
        source = (
            "kiterunner_seeded"
            if endpoint.get("discovery_phase") == "seeded"
            else "kiterunner"
        )
        record = unified.setdefault(
            (method, url),
            {
                "url": url,
                "query": None,
                "method": method,
                "status_code": status,
                "content_type": None,
                "sources": [],
                "verification_status": _verification_state(status),
                "evidence": [],
            },
        )
        if isinstance(resolved_url, str):
            try:
                record["query"] = urlsplit(resolved_url).query or None
            except ValueError:
                pass
        if source not in record["sources"]:
            record["sources"].append(source)
        if status is not None:
            record["status_code"] = status
            record["verification_status"] = _verification_state(status)
        allow_methods = _endpoint_allow_methods(endpoint)
        if status == 405 and allow_methods:
            record["allow"] = allow_methods
        record.setdefault("discovery_observations", []).append(
            _discovery_observation(endpoint, source, url, method)
        )
        endpoint_content_type = _endpoint_content_type(endpoint)
        if endpoint_content_type:
            record["content_type"] = endpoint_content_type

        if (
            (urlsplit(result_origin).scheme.lower(), urlsplit(result_origin).netloc.lower())
            == (
                urlsplit(security_target).scheme.lower(),
                urlsplit(security_target).netloc.lower(),
            )
        ):
            identity = (method, path)
            correlated = analyzed_endpoints.get(identity)
            if correlated is None:
                correlated = dict(endpoint)
                correlated.update(
                    {
                        "origin": (
                            urlunsplit(
                                (
                                    urlsplit(result_origin).scheme.lower(),
                                    urlsplit(result_origin).netloc.lower(),
                                    "",
                                    "",
                                    "",
                                )
                            )
                        ),
                        "path": path,
                        "method": method,
                        "discovery_sources": [],
                        "verification_status": _verification_state(status),
                        "discovery_evidence": [],
                    }
                )
                analyzed_endpoints[identity] = correlated
            if source not in correlated["discovery_sources"]:
                correlated["discovery_sources"].append(source)
            if status is not None:
                correlated["verification_status"] = _verification_state(status)

    for file_result in file_results:
        if not isinstance(file_result, dict):
            continue
        raw_method = file_result.get("method")
        method = str(raw_method).upper() if isinstance(raw_method, str) and raw_method else None
        discovered_url = file_result.get("url")
        observed_url = discovered_url
        endpoint_url = discovered_url
        is_javascript = (
            isinstance(file_result.get("sources"), list)
            and "javascript" in file_result["sources"]
        )
        is_relative_discovery = bool(
            file_result.get("relative_to_frontend")
            or isinstance(observed_url, str)
            and observed_url.startswith("/")
            and not observed_url.startswith("//")
        )
        if (
            isinstance(endpoint_url, str)
            and endpoint_url.startswith("/")
            and not endpoint_url.startswith("//")
            and (
                is_javascript
                or isinstance(file_result.get("sources"), list)
                and "html" in file_result["sources"]
            )
        ):
            endpoint_url = f"{scan_origin.rstrip('/')}{endpoint_url}"
        if not isinstance(endpoint_url, str) or not endpoint_url:
            template = file_result.get("template")
            if template:
                identity = (method, f"template:{template}")
                record = unified.setdefault(
                    identity,
                    {
                        "url": None,
                        "template": template,
                        "method": method,
                        "status_code": None,
                        "content_type": None,
                        "sources": [],
                        "verification_status": "discovered",
                        "resolution_status": "unresolved",
                        "classification": file_result.get(
                            "classification", "api_endpoint"
                        ),
                        "is_api_endpoint": bool(file_result.get("is_api_endpoint")),
                        "evidence": [],
                    },
                )
                file_sources = file_result.get("sources")
                for source in file_sources if isinstance(file_sources, list) else []:
                    if source not in record["sources"]:
                        record["sources"].append(source)
                file_evidence = file_result.get("evidence")
                if isinstance(file_evidence, list):
                    record["evidence"].extend(file_evidence)
            continue
        try:
            parsed_url = urlsplit(endpoint_url)
        except ValueError:
            continue
        if not parsed_url.scheme or not parsed_url.netloc:
            continue
        discovered_url = urlunsplit(
            (
                parsed_url.scheme.lower(),
                parsed_url.netloc.lower(),
                parsed_url.path or "/",
                parsed_url.query,
                "",
            )
        )
        verification_url = file_result.get("verification_url")
        if not isinstance(verification_url, str) or not verification_url:
            verification_url = None
        resolved_url = file_result.get("resolved_url")
        if not isinstance(resolved_url, str) or not resolved_url:
            resolved_url = verification_url
        identity_url = (
            resolved_url
            if is_javascript and file_result.get("is_api_endpoint") and resolved_url
            else discovered_url
        )
        discovery_identity = (method, identity_url)
        resolution_status = file_result.get("resolution_status")
        if not resolution_status:
            resolution_status = (
                "unresolved"
                if is_javascript
                and file_result.get("is_api_endpoint")
                and is_relative_discovery
                and not resolved_url
                and not verification_url
                else "resolved"
            )
        record = unified.setdefault(
            discovery_identity,
            {
                "url": discovered_url,
                "query": parsed_url.query or None,
                "original_url": (
                    observed_url
                    if isinstance(observed_url, str) and observed_url.startswith("/")
                    else discovered_url
                ),
                "method": method,
                "status_code": None,
                "content_type": None,
                "sources": [],
                "verification_status": file_result.get("verification_status", "discovered"),
                "resolution_status": resolution_status,
                "resolved_url": resolved_url,
                "classification": file_result.get("classification"),
                "evidence": [],
                "request_body_fields": [],
                "request_content_type": None,
                "request_content_type_evidence": None,
            },
        )
        if discovered_url != record.get("url"):
            record.setdefault("discovered_urls", [])
            if discovered_url not in record["discovered_urls"]:
                record["discovered_urls"].append(discovered_url)
        if is_javascript and is_relative_discovery:
            record["original_url"] = (
                observed_url
                if isinstance(observed_url, str) and observed_url.startswith("/")
                else discovered_url
            )
        else:
            record.setdefault("original_url", discovered_url)
        discovered_path = file_result.get("discovered_url") or file_result.get(
            "discovered_path"
        )
        if not discovered_path and isinstance(observed_url, str) and observed_url.startswith("/"):
            discovered_path = observed_url
        if discovered_path:
            record.setdefault("discovered_path", discovered_path)
        if verification_url:
            record["verification_url"] = verification_url
            record["resolution_status"] = file_result.get(
                "resolution_status", "resolved"
            )
        if resolved_url:
            record["resolved_url"] = resolved_url
        if file_result.get("classification") and not record.get("classification"):
            record["classification"] = file_result["classification"]
        if "is_api_endpoint" in file_result:
            record["is_api_endpoint"] = file_result["is_api_endpoint"]
        for source in file_result.get("sources", []):
            if source not in record["sources"]:
                record["sources"].append(source)
        if verification_url and "gateway_verification" not in record["sources"]:
            record["sources"].append("gateway_verification")
        if file_result.get("status_code") is not None:
            record["status_code"] = file_result["status_code"]
        if file_result.get("content_type") is not None:
            record["content_type"] = file_result["content_type"]
        file_sources = file_result.get("sources")
        file_sources = file_sources if isinstance(file_sources, list) else []
        if isinstance(file_result.get("request_body_fields"), list):
            if "openapi" in file_sources:
                body_fields = record.setdefault("request_body_fields", [])
                for field in file_result["request_body_fields"]:
                    if field not in body_fields:
                        body_fields.append(field)
            else:
                record["request_body_fields"] = file_result["request_body_fields"]
        if file_result.get("request_content_type"):
            record["request_content_type"] = file_result["request_content_type"]
            record["request_content_type_evidence"] = file_result.get(
                "request_content_type_evidence"
            )
        for key in (
            "parameters",
            "request_content_types",
        ):
            values = file_result.get(key)
            if isinstance(values, list):
                merged_values = record.setdefault(key, [])
                for value in values:
                    if value not in merged_values:
                        merged_values.append(value)
        for key in (
            "request_body_required",
            "auth_metadata",
            "openapi_version",
            "operation_id",
            "template",
            "is_template",
            "resolved_origin",
        ):
            value = file_result.get(key)
            if value is not None and record.get(key) is None:
                record[key] = value
        if file_result.get("is_template"):
            record["is_template"] = True
        allow_methods = _endpoint_allow_methods(file_result)
        if file_result.get("status_code") == 405 and allow_methods:
            record["allow"] = allow_methods
        if file_result.get("verification_status") in {
            "verified",
            "blocked",
            "not_found",
            "inconclusive",
        }:
            record["verification_status"] = file_result["verification_status"]
        record["evidence"].extend(file_result.get("evidence", []))
        record.setdefault("discovery_observations", []).append(
            _discovery_observation(
                file_result,
                ",".join(
                    source
                    for source in file_result.get("sources", [])
                    if isinstance(source, str)
                )
                or "file_discovery",
                resolved_url or verification_url or discovered_url,
                method,
            )
        )

        if not is_javascript or not file_result.get("is_api_endpoint"):
            continue
        if file_result.get("verification_status") != "verified":
            continue
        security_url = verification_url or discovered_url
        try:
            security_parts = urlsplit(security_url)
        except ValueError:
            continue
        allowed_security_origins = {
            (
                urlsplit(scan_origin).scheme.lower(),
                urlsplit(scan_origin).netloc.lower(),
            )
        }
        if target_origin:
            allowed_security_origins.add(
                (
                    urlsplit(target_origin).scheme.lower(),
                    urlsplit(target_origin).netloc.lower(),
                )
            )
        if (
            security_parts.scheme.lower(),
            security_parts.netloc.lower(),
        ) not in allowed_security_origins:
            continue
        if (security_parts.scheme.lower(), security_parts.netloc.lower()) != (
            urlsplit(security_target).scheme.lower(),
            urlsplit(security_target).netloc.lower(),
        ):
            continue
        if file_result.get("relative_to_frontend") and not verification_url:
            continue
        path = security_parts.path or "/"
        if not path:
            continue
        identity = (method, path)
        existing = analyzed_endpoints.get(identity)
        if existing:
            existing.setdefault(
                "origin",
                urlunsplit(
                    (
                        security_parts.scheme.lower(),
                        security_parts.netloc.lower(),
                        "",
                        "",
                        "",
                    )
                ),
            )
            if "javascript" not in existing["discovery_sources"]:
                existing["discovery_sources"].append("javascript")
            existing["discovery_evidence"].extend(file_result.get("evidence", []))
            if file_result.get("verification_status") == "verified":
                existing["verification_status"] = "verified"
            if file_result.get("status_code") is not None:
                existing["responses"] = [
                    {"sc": file_result["status_code"]}
                ]
        else:
            analyzed_endpoints[identity] = {
                "origin": (
                    urlunsplit(
                        (
                            security_parts.scheme.lower(),
                            security_parts.netloc.lower(),
                            "",
                            "",
                            "",
                        )
                    )
                ),
                "method": method,
                "path": path,
                "responses": (
                    [{"sc": file_result["status_code"]}]
                    if file_result.get("status_code") is not None
                    else []
                ),
                "discovery_sources": ["javascript"],
                "verification_status": file_result.get(
                    "verification_status", "discovered"
                ),
                "discovery_evidence": file_result.get("evidence", []),
            }

    return (
        _normalize_discovery_results(list(unified.values())),
        list(analyzed_endpoints.values()),
    )


def _set_security_dispositions(discovery_results, endpoint_assessments, target, fallback_reason):
    assessments_by_identity = {
        _normalized_endpoint_identity(
            item.get("origin"),
            item.get("method"),
            item.get("path"),
        ): item
        for item in endpoint_assessments
    }
    target_parts = urlsplit(target)
    target_origin = (target_parts.scheme.lower(), target_parts.netloc.lower())
    for item in discovery_results:
        if not item.get("url"):
            item["security_status"] = "skipped"
            item["security_reason"] = (
                "Dynamic template has no concrete URL to send to security testing."
            )
            continue
        security_url = (
            item.get("resolved_url")
            or item.get("verification_url")
            or item.get("url")
        )
        try:
            item_url = urlsplit(security_url) if security_url else None
        except ValueError:
            item_url = None
        same_security_origin = bool(
            item_url
            and (item_url.scheme.lower(), item_url.netloc.lower()) == target_origin
        )
        assessment = (
            assessments_by_identity.get(
                _normalized_endpoint_identity(
                    target,
                    item.get("method"),
                    item_url.path or "/",
                    item_url.query,
                )
            )
            if same_security_origin and item_url
            else None
        )
        if assessment and assessment.get("actually_tested"):
            item["security_status"] = "tested"
            item["security_reason"] = None
        else:
            item["security_status"] = "skipped"
            item["security_reason"] = (
                assessment.get("reason")
                if assessment
                else fallback_reason
            )


async def _run_scan_pipeline(
    target,
    num,
    auto_jwt_local_lab,
    progress_callback=None,
    scope_origins=None,
    scan_mode="standard",
    cancel_event=None,
    gateway_bypass_port_start=None,
    gateway_bypass_port_end=None,
    rate_limit_testing=True,
    jwt_testing=True,
    bola_testing=True,
    gateway_bypass_testing=True,
    wordlist_name=None,
    wordlist_limit=DEFAULT_WORDLIST_LIMIT,
    kiterunner_wordlist=None,
    jwt_allowlist=None,
    jwt_endpoint_budget=None,
    bola_request_budget=None,
    rate_limit_request_budget=None,
):
    if scan_mode not in {"standard", "full"}:
        raise ValueError("scan_mode must be either 'standard' or 'full'.")

    enabled_modules = [
        module
        for module, enabled in (
            ("jwt_authentication", jwt_testing),
            ("bola", bola_testing),
            ("rate_limit", rate_limit_testing),
            ("gateway_bypass", gateway_bypass_testing),
        )
        if enabled
    ]
    normalized_target = validate_target(target)
    stages = {}

    async def emit(stage, status=None, detail=None):
        if isinstance(stage, dict):
            event = stage
            stage = event["stage"]
        else:
            event = {"stage": stage, "status": status, "detail": detail}
        stages[stage] = event
        if progress_callback:
            await progress_callback(event)

    authorized_origins = _authorized_scan_scope(normalized_target, scope_origins)
    file_verification_target = (
        normalize_origin(normalized_target).rstrip("/")
        if Signin.is_loopback_target(normalized_target)
        else ""
    )
    discovery_target = normalized_target
    limits = DISCOVERY_LIMITS
    logger.info(
        "Scan started | target=%s | dictionary_size=%d | authorized_scope=%s",
        normalized_target,
        num,
        authorized_origins,
    )
    await emit(
        {
            "stage": "Authorized Scope",
            "status": "completed",
            "detail": ", ".join(authorized_origins),
            "origins": authorized_origins,
        }
    )

    await emit("API Discovery", "running")
    await emit("File Discovery", "running")

    use_embedded_wordlist_for_input_origin = (
        kiterunner_wordlist is not None
        and Signin.is_loopback_target(discovery_target)
    )

    async def run_file_discovery():
        file_result = {"results": [], "summary": {}}
        file_error = None
        try:
            selected_wordlist = None
            wordlist_truncated = False
            if wordlist_name:
                selected_wordlist, wordlist_truncated = load_wordlist_file(
                    wordlist_name, wordlist_limit
                )
            file_result = await FileDiscovery().scan(
                normalized_target,
                wordlist=selected_wordlist,
                verify_endpoints=bool(file_verification_target),
                gateway_target=file_verification_target,
                progress_callback=emit,
                wordlist_limit=wordlist_limit,
                authorized_origins=authorized_origins,
            )
            if wordlist_truncated:
                file_result.setdefault("summary", {})["wordlist_truncated"] = True
            if wordlist_name:
                file_result.setdefault("summary", {})["wordlist_name"] = wordlist_name
            request_count = file_result.get("summary", {}).get("requests_made", 0)
            failed_count = file_result.get("summary", {}).get("requests_failed", 0)
            if request_count and failed_count >= request_count:
                file_error = "All File Discovery requests failed."
                await emit("File Discovery", "error", file_error)
        except (ValueError, httpx.HTTPError, TimeoutError, RuntimeError) as exc:
            file_error = str(exc)
            logger.warning("File Discovery failed | error=%s", type(exc).__name__)
            await emit("File Discovery", "error", file_error)
            if "JavaScript Analysis" not in stages:
                await emit(
                    "JavaScript Analysis",
                    "skipped",
                    "File Discovery could not retrieve an in-scope HTML document.",
                )
        except Exception as exc:
            file_error = f"File Discovery failed with {type(exc).__name__}."
            logger.exception("File Discovery failed | error=%s", type(exc).__name__)
            await emit("File Discovery", "error", file_error)
            if "JavaScript Analysis" not in stages:
                await emit(
                    "JavaScript Analysis",
                    "skipped",
                    "File Discovery could not retrieve an in-scope HTML document.",
                )
        return file_result, file_error

    async def run_input_api_discovery():
        try:
            if use_embedded_wordlist_for_input_origin or kiterunner_wordlist is None:
                results = await asyncio.to_thread(
                    Discovery().discover, discovery_target, num
                )
            else:
                results = await asyncio.to_thread(
                    Discovery().discover,
                    discovery_target,
                    num,
                    wordlist=kiterunner_wordlist,
                )
            if use_embedded_wordlist_for_input_origin:
                detail = (
                    f"Kiterunner discovered {len(results)} endpoint(s) "
                    "on the input origin using its built-in Assetnote routes; "
                    "the selected wordlist will be used for discovered API origins."
                )
            elif kiterunner_wordlist is not None:
                detail = (
                    f"Kiterunner discovered {len(results)} endpoint(s) "
                    f"using {wordlist_name} (up to {num} entries)."
                )
            else:
                detail = f"Kiterunner discovered {len(results)} endpoint(s)."
            await emit("API Discovery", "completed", detail)
            return results, None
        except (ValueError, FileNotFoundError, RuntimeError, TimeoutError) as exc:
            error = str(exc)
            logger.warning("API Discovery failed | error=%s", type(exc).__name__)
            await emit("API Discovery", "error", error)
            return [], error
        except Exception as exc:
            error = f"Kiterunner failed with {type(exc).__name__}."
            logger.exception("API Discovery failed | error=%s", type(exc).__name__)
            await emit("API Discovery", "error", error)
            return [], error

    file_discovery_task = asyncio.create_task(run_file_discovery())
    kiterunner_results, kiterunner_error = await run_input_api_discovery()
    file_result, file_error = await file_discovery_task

    same_host_origins = (
        sorted(
            _discovered_same_host_origins(file_result, normalized_target)
            - set(authorized_origins)
        )
        if Signin.is_loopback_target(normalized_target)
        else []
    )
    authorized_origins.extend(same_host_origins)
    if same_host_origins:
        await emit(
            {
                "stage": "Authorized Scope",
                "status": "completed",
                "detail": (
                    f"{', '.join(authorized_origins)} "
                    "(same-host origins found in target evidence)"
                ),
                "origins": authorized_origins,
            }
        )

    discovered_origins = _authorized_discovered_origins(
        file_result, authorized_origins
    )
    base_origin = _normalized_scope_origin(discovery_target)
    alternate_origins = sorted(discovered_origins - {base_origin})
    if (
        use_embedded_wordlist_for_input_origin
        and kiterunner_wordlist is not None
        and not alternate_origins
        and not file_result.get("page_sources")
    ):
        await emit(
            "API Wordlist Discovery",
            "running",
            "Scanning the input origin with the selected wordlist.",
        )
        try:
            wordlist_results = await asyncio.to_thread(
                Discovery().discover,
                discovery_target,
                num,
                wordlist=kiterunner_wordlist,
            )
            kiterunner_results.extend(wordlist_results)
            await emit(
                "API Wordlist Discovery",
                "completed",
                (
                    f"Kiterunner discovered {len(wordlist_results)} endpoint(s) "
                    f"using {wordlist_name} (up to {num} entries)."
                ),
            )
        except (ValueError, FileNotFoundError, RuntimeError, TimeoutError) as exc:
            error = str(exc)
            logger.warning("API Wordlist Discovery failed | error=%s", type(exc).__name__)
            await emit("API Wordlist Discovery", "error", error)
        except Exception as exc:
            error = f"Kiterunner failed with {type(exc).__name__}."
            logger.exception("API Wordlist Discovery failed | error=%s", type(exc).__name__)
            await emit("API Wordlist Discovery", "error", error)

    for endpoint in kiterunner_results:
        if not isinstance(endpoint, dict) or endpoint.get("resolved_url"):
            continue
        path = _route_path(endpoint.get("path") or endpoint.get("target"), normalized_target)
        if path:
            endpoint["resolved_url"] = f"{normalized_target.rstrip('/')}{path}"

    limits = DISCOVERY_LIMITS
    origin_discovery_rounds = []
    visited_discovery_origins = {_normalized_scope_origin(discovery_target)}
    pending_origins = sorted(
        discovered_origins - visited_discovery_origins
    )
    while pending_origins:
        origin = pending_origins.pop(0)
        if origin in visited_discovery_origins:
            continue
        if len(visited_discovery_origins) >= limits.max_origins:
            await emit(
                {
                    "stage": "API Origin Discovery",
                    "status": "skipped",
                    "detail": (
                        f"Origin {origin} was not scanned because the configured "
                        f"maximum of {limits.max_origins} unique origins was reached."
                    ),
                    "target": origin,
                    "stop_reason": "target_limit",
                }
            )
            continue
        visited_discovery_origins.add(origin)
        round_number = len(origin_discovery_rounds) + 1
        stage_name = f"API Origin Discovery Round {round_number}"
        await emit(
            stage_name,
            "running",
            (
                f"Scanning JavaScript-discovered origin {origin} independently "
                "of the routes observed in JavaScript."
            ),
        )
        origin_results = []
        try:
            if kiterunner_wordlist is None or not Signin.is_loopback_target(origin):
                origin_outcome = await asyncio.to_thread(
                    Discovery().discover,
                    origin,
                    num,
                    True,
                    limits.command_timeout_seconds,
                )
            else:
                origin_outcome = await asyncio.to_thread(
                    Discovery().discover,
                    origin,
                    num,
                    True,
                    limits.command_timeout_seconds,
                    wordlist=kiterunner_wordlist,
                )
            if isinstance(origin_outcome, dict):
                origin_results = origin_outcome.get("results", [])
                origin_target = origin_outcome.get("target", origin)
                origin_command = _safe_command_arguments(
                    origin_outcome.get("command", [])
                )
                origin_exit_code = origin_outcome.get("exit_code")
                origin_result_count = origin_outcome.get(
                    "result_count", len(origin_results)
                )
            else:
                origin_results = origin_outcome
                origin_target = origin
                origin_command = []
                origin_exit_code = None
                origin_result_count = len(origin_results)
            if not isinstance(origin_results, list):
                raise RuntimeError(
                    "Kiterunner returned an invalid API origin result payload."
                )
            origin_results = [
                dict(result) if isinstance(result, dict) else result
                for result in origin_results
            ]
            for result in origin_results:
                if not isinstance(result, dict) or result.get("resolved_url"):
                    continue
                result_path = _route_path(
                    result.get("path") or result.get("target"), origin
                )
                if result_path:
                    result["resolved_url"] = f"{origin}{result_path}"
            kiterunner_results.extend(origin_results)
            origin_record = {
                "round": round_number,
                "target": origin_target,
                "status": "completed",
                "command": origin_command,
                "exit_code": origin_exit_code,
                "result_count": origin_result_count,
                "timeout_seconds": limits.command_timeout_seconds,
            }
            origin_discovery_rounds.append(origin_record)
            await emit(
                {
                    "stage": stage_name,
                    "status": "completed",
                    "detail": (
                        f"Kiterunner scanned the base origin {origin_target} "
                        "independently of JavaScript route seeds; "
                        f"{origin_result_count} parsed result(s), "
                        f"exit code {origin_exit_code if origin_exit_code is not None else 'not reported'}; "
                        f"command={origin_command!r}."
                    ),
                    **origin_record,
                }
            )
        except (ValueError, FileNotFoundError, RuntimeError, TimeoutError) as exc:
            failure = {
                "round": round_number,
                "target": origin,
                "status": "failed",
                "command": _command_from_error(exc),
                "exit_code": (
                    int(match.group(1))
                    if (match := re.search(r"\bexit_code=(\d+)", str(exc)))
                    else None
                ),
                "result_count": 0,
                "timeout_seconds": limits.command_timeout_seconds,
                "error": str(exc),
            }
            origin_discovery_rounds.append(failure)
            logger.warning(
                "Authorized API origin scan failed | target=%s | error=%s",
                origin,
                type(exc).__name__,
            )
            await emit(
                {
                    "stage": stage_name,
                    "status": "failed",
                    "detail": (
                        f"{exc}; command={failure['command']!r}; "
                        f"timeout={limits.command_timeout_seconds}s."
                    ),
                    **failure,
                }
            )
        has_html_discovery = any(
            isinstance(result, dict)
            and (urlsplit(result.get("path") or result.get("target") or "/").path in {"", "/"})
            and "html" in (_endpoint_content_type(result) or "")
            for result in origin_results
        )
        if has_html_discovery:
            try:
                await emit(
                    {
                        "stage": f"File Analysis {origin}",
                        "status": "running",
                        "detail": "Analyzing in-scope HTML and JavaScript at the discovered origin.",
                    }
                )
                origin_files = await FileDiscovery().scan(
                    origin,
                    wordlist="",
                    analyze_javascript=True,
                    verify_endpoints=False,
                    progress_callback=emit,
                    authorized_origins=authorized_origins,
                )
                _merge_file_discovery_results(file_result, origin_files)
                newly_authorized_origins = (
                    sorted(
                        _discovered_same_host_origins(file_result, normalized_target)
                        - set(authorized_origins)
                    )
                    if Signin.is_loopback_target(normalized_target)
                    else []
                )
                authorized_origins.extend(newly_authorized_origins)
                await emit(
                    {
                        "stage": f"File Analysis {origin}",
                        "status": "completed",
                        "detail": (
                            f"Added {len(origin_files.get('results', []))} file discovery "
                            "record(s) from the authorized origin."
                        ),
                    }
                )
                if newly_authorized_origins:
                    await emit(
                        {
                            "stage": "Authorized Scope",
                            "status": "completed",
                            "detail": (
                                f"{', '.join(authorized_origins)} "
                                "(same-host origins found in target evidence)"
                            ),
                            "origins": authorized_origins,
                        }
                    )
            except (ValueError, httpx.HTTPError, TimeoutError, RuntimeError) as exc:
                logger.info(
                    "Authorized origin file analysis unavailable | target=%s | reason=%s",
                    origin,
                    type(exc).__name__,
                )
                await emit(
                    {
                        "stage": f"File Analysis {origin}",
                        "status": "skipped",
                        "detail": f"In-scope file analysis could not run: {type(exc).__name__}.",
                    }
                )
        newly_discovered = (
            _authorized_discovered_origins(file_result, authorized_origins)
            - visited_discovery_origins
            - set(pending_origins)
        )
        pending_origins.extend(sorted(newly_discovered))

    seeded_results = []
    seeded_error = None
    recursive_rounds = []
    seeded_outcome = None
    seed_batches = _recursive_seed_batches(
        file_result, normalized_target, authorized_origins
    )
    seed_diagnostics = file_result.get("seed_candidate_diagnostics", [])
    eligible_candidate_count = sum(
        1 for item in seed_diagnostics if item.get("seed_eligible")
    )
    excluded_candidate_count = len(seed_diagnostics) - eligible_candidate_count
    accepted_seed_details = [
        {
            "target_origin": item.get("resolved_origin"),
            "path": item.get("seed_path"),
            "observed_method": item.get("observed_method"),
            "runner_method": item.get("runner_method", "GET"),
            "source": item.get("source", []),
            "source_evidence": item.get("source_evidence", []),
        }
        for item in seed_diagnostics
        if item.get("seed_eligible")
    ]
    eligible_origins = list(dict.fromkeys(
        item.get("target_origin") for item in accepted_seed_details
    ))
    exclusion_detail = "; ".join(
        f"{item.get('original_path') or '(unknown path)'}: "
        f"{item.get('exclusion_reason')}"
        for item in seed_diagnostics
        if not item.get("seed_eligible") and item.get("exclusion_reason")
    )
    if len(exclusion_detail) > 1200:
        exclusion_detail = exclusion_detail[:1197] + "..."
    await emit(
        {
            "stage": "Seeded API Discovery Eligibility",
            "status": "completed",
            "detail": (
                f"Evaluated {len(seed_diagnostics)} JavaScript/HTML candidate(s): "
                f"{eligible_candidate_count} eligible, {excluded_candidate_count} excluded."
                + (
                    f" Accepted static seeds: {accepted_seed_details!r}; "
                    f"target origin(s): {eligible_origins!r}."
                    if accepted_seed_details
                    else ""
                )
                + (f" Exclusions: {exclusion_detail}" if exclusion_detail else "")
            ),
            "candidates": seed_diagnostics,
            "eligible_count": eligible_candidate_count,
            "excluded_count": excluded_candidate_count,
            "accepted_seeds": accepted_seed_details,
            "target_origins": eligible_origins,
        }
    )
    discovered_origins = _discovered_url_origins(file_result)
    authorized_candidates = sorted(
        {origin for origin, _ in seed_batches}
        | (discovered_origins & set(authorized_origins))
    )
    out_of_scope_candidates = sorted(discovered_origins - set(authorized_origins))
    await emit(
        {
            "stage": "API Origin Candidates",
            "status": "completed",
            "detail": (
                f"Discovered URL origins normalized to base origins. "
                f"Authorized origins queued: {', '.join(authorized_candidates) or 'none'}. "
                f"Out-of-scope origins ignored: "
                f"{', '.join(out_of_scope_candidates) or 'none'}."
            ),
            "authorized_candidates": authorized_candidates,
            "ignored_candidates": out_of_scope_candidates,
        }
    )
    queue = []
    remaining_initial_budget = limits.max_seeds_per_round * limits.max_rounds
    initial_seed_count = sum(len(paths) for _, paths in seed_batches)
    for origin, paths in seed_batches:
        if remaining_initial_budget <= 0:
            break
        eligible_paths = paths[:remaining_initial_budget]
        for start in range(0, len(eligible_paths), limits.max_seeds_per_round):
            queue.append(
                (
                    origin,
                    eligible_paths[
                        start : start + limits.max_seeds_per_round
                    ],
                    1,
                )
            )
        remaining_initial_budget -= len(eligible_paths)
    initial_budget_exceeded = initial_seed_count > (
        limits.max_seeds_per_round * limits.max_rounds
    )
    visited_seed_keys = {
        (origin, path, "GET")
        for origin, paths, _ in queue
        for path in paths
    }
    visited_origins = set(visited_discovery_origins)
    initial_discovery_keys = {
        (
            _normalized_scope_origin(
                urlunsplit(
                    (
                        resolved_parts.scheme,
                        resolved_parts.netloc,
                        "",
                        "",
                        "",
                    )
                )
                if isinstance(item.get("resolved_url"), str)
                and (resolved_parts := urlsplit(item["resolved_url"])).scheme
                and resolved_parts.netloc
                else discovery_target
            ),
            _route_path(
                item.get("path") or item.get("target"),
                item.get("resolved_url", discovery_target)
                if isinstance(item.get("resolved_url"), str)
                else discovery_target,
            ),
            str(item.get("method") or "GET").upper(),
        )
        for item in kiterunner_results
        if isinstance(item, dict)
    }
    known_result_keys = {key for key in initial_discovery_keys if key[1]}
    executed_seed_count = 0
    round_number = 0
    stop_reason = "request_budget" if initial_budget_exceeded else "queue_empty"

    if not queue:
        stop_reason = "no_eligible_seeds"
        exclusion_reasons = list(
            dict.fromkeys(
                item["exclusion_reason"]
                for item in seed_diagnostics
                if item.get("exclusion_reason")
            )
        )
        reason = (
            "No seeded Kiterunner command ran. Candidate exclusions: "
            + ("; ".join(exclusion_reasons) if exclusion_reasons else "no JavaScript/HTML API candidates were returned.")
        )
        await emit(
            {
                "stage": "Seeded API Discovery",
                "status": "skipped",
                "detail": reason,
                "target": None,
                "seed_count": 0,
                "result_count": 0,
                "exit_code": None,
                "candidate_diagnostics": seed_diagnostics,
            }
        )
    else:
        while queue:
            origin, paths, depth = queue.pop(0)
            if depth > limits.max_depth:
                stop_reason = "recursion_limit"
                continue
            if origin not in authorized_origins:
                continue
            if origin not in visited_origins and len(visited_origins) >= limits.max_origins:
                stop_reason = "target_limit"
                continue
            if origin not in visited_origins:
                visited_origins.add(origin)
            remaining_budget = (
                limits.max_seeds_per_round * limits.max_rounds
                - executed_seed_count
            )
            if remaining_budget <= 0:
                stop_reason = "request_budget"
                queue.insert(0, (origin, paths, depth))
                break
            if len(paths) > limits.max_seeds_per_round:
                queue[0:0] = [
                    (origin, paths[start : start + limits.max_seeds_per_round], depth)
                    for start in range(
                        limits.max_seeds_per_round,
                        min(len(paths), remaining_budget),
                        limits.max_seeds_per_round,
                    )
                ]
                paths = paths[: limits.max_seeds_per_round]
            paths = paths[: min(limits.max_seeds_per_round, remaining_budget)]
            executed_seed_count += len(paths)
            if round_number >= limits.max_rounds:
                stop_reason = "round_limit"
                queue.clear()
                break
            round_number += 1
            stage_name = (
                "Seeded API Discovery"
                if round_number == 1
                else f"Recursive Discovery Round {round_number}"
            )
            await emit(stage_name, "running")
            try:
                if limits.command_timeout_seconds == 45:
                    outcome = await asyncio.to_thread(
                        Discovery().discover_seeded,
                        origin,
                        paths,
                        min(max(int(num or 100), 1), 100),
                    )
                else:
                    outcome = await asyncio.to_thread(
                        Discovery().discover_seeded,
                        origin,
                        paths,
                        min(max(int(num or 100), 1), 100),
                        limits.command_timeout_seconds,
                    )
                if isinstance(outcome, dict):
                    round_results = outcome.get("results", [])
                    if not isinstance(round_results, list):
                        raise RuntimeError("Kiterunner returned an invalid seeded result payload.")
                    exit_code = outcome.get("exit_code")
                    result_count = outcome.get("result_count", len(round_results))
                    actual_seed_count = outcome.get("seed_count", len(paths))
                    execution_target = outcome.get("target", origin)
                    command = _safe_command_arguments(outcome.get("command", []))
                elif isinstance(outcome, list):
                    round_results = outcome
                    exit_code = None
                    result_count = len(round_results)
                    actual_seed_count = len(paths)
                    execution_target = origin
                    command = []
                else:
                    raise RuntimeError("Kiterunner returned an invalid seeded result payload.")

                new_results = []
                duplicate_count = 0
                for result in _deduplicate_seed_results(round_results, origin):
                    parsed_result = urlsplit(result["resolved_url"])
                    result_key = (origin, parsed_result.path or "/", result["method"])
                    if result_key in known_result_keys:
                        duplicate_count += 1
                    else:
                        known_result_keys.add(result_key)
                        new_results.append(result)
                seeded_results.extend(new_results)
                round_seed_details = [
                    {
                        "path": item.get("seed_path"),
                        "observed_method": item.get("observed_method"),
                        "runner_method": item.get("runner_method", "GET"),
                        "source": item.get("source", []),
                    }
                    for item in seed_diagnostics
                    if item.get("seed_eligible")
                    and item.get("resolved_origin") == origin
                    and item.get("seed_path") in paths
                ]
                round_record = {
                    "round": round_number,
                    "target": execution_target,
                    "seed_count": actual_seed_count,
                    "seeds": round_seed_details,
                    "status": "completed",
                    "exit_code": exit_code,
                    "result_count": result_count,
                    "new_results": len(new_results),
                    "duplicate_results": duplicate_count,
                    "queued_targets_remaining": len({item[0] for item in queue}),
                    "command": command,
                    "timeout_seconds": limits.command_timeout_seconds,
                }
                recursive_rounds.append(round_record)

                discovered_paths = []
                for item in new_results:
                    if item["method"] != "GET":
                        continue
                    if not _has_usable_kiterunner_evidence(item):
                        continue
                    path = _static_route_path(item["path"])
                    key = (origin, path, "GET") if path else None
                    if key and key not in visited_seed_keys:
                        visited_seed_keys.add(key)
                        discovered_paths.append(path)
                if discovered_paths:
                    if depth >= limits.max_depth:
                        stop_reason = "recursion_limit"
                    else:
                        queue.append((origin, discovered_paths, depth + 1))
                round_record["queued_targets_remaining"] = len(
                    {item[0] for item in queue}
                )
                stage_detail = (
                    f"Round {round_number}: Kiterunner executed against {execution_target}; "
                    f"{actual_seed_count} seed(s), exit code "
                    f"{exit_code if exit_code is not None else 'not reported'}, "
                    f"{result_count} parsed result(s), {len(new_results)} new and "
                    f"{duplicate_count} duplicate result(s); command={command!r}; "
                    f"seeds={round_seed_details!r}; "
                    f"timeout={limits.command_timeout_seconds}s; "
                    f"{round_record['queued_targets_remaining']} target(s) queued."
                )
                await emit({
                    "stage": stage_name,
                    "status": "completed",
                    "detail": stage_detail,
                    **round_record,
                })
                seeded_outcome = {
                    "target": execution_target,
                    "seed_count": actual_seed_count,
                    "exit_code": exit_code,
                    "result_count": result_count,
                }
            except (ValueError, FileNotFoundError, RuntimeError, TimeoutError) as exc:
                seeded_error = str(exc)
                exit_match = re.search(r"\bexit_code=(\d+)", seeded_error)
                failed_exit_code = int(exit_match.group(1)) if exit_match else None
                failed_command = _command_from_error(seeded_error)
                round_record = {
                    "round": round_number,
                    "target": origin,
                    "seed_count": len(paths),
                    "status": "failed",
                    "exit_code": failed_exit_code,
                    "result_count": 0,
                    "new_results": 0,
                    "duplicate_results": 0,
                    "queued_targets_remaining": len({item[0] for item in queue}),
                    "command": failed_command,
                    "timeout_seconds": limits.command_timeout_seconds,
                    "error": seeded_error,
                }
                recursive_rounds.append(round_record)
                await emit({
                    "stage": stage_name,
                    "status": "failed",
                    "detail": (
                        f"{seeded_error}; command={failed_command!r}; "
                        f"configured_timeout={limits.command_timeout_seconds}s"
                    ),
                    **round_record,
                })
                stop_reason = "timeout" if isinstance(exc, TimeoutError) else "error"
                break
            except Exception as exc:
                seeded_error = f"Kiterunner seeded discovery failed with {type(exc).__name__}: {exc}"
                logger.exception("Recursive API discovery failed | target=%s", origin)
                round_record = {
                    "round": round_number,
                    "target": origin,
                    "seed_count": len(paths),
                    "status": "failed",
                    "exit_code": None,
                    "result_count": 0,
                    "new_results": 0,
                    "duplicate_results": 0,
                    "queued_targets_remaining": len({item[0] for item in queue}),
                    "command": _command_from_error(seeded_error),
                    "timeout_seconds": limits.command_timeout_seconds,
                    "error": seeded_error,
                }
                recursive_rounds.append(round_record)
                await emit({
                    "stage": stage_name,
                    "status": "failed",
                    "detail": (
                        f"{seeded_error}; command={round_record['command']!r}; "
                        f"configured_timeout={limits.command_timeout_seconds}s"
                    ),
                    **round_record,
                })
                stop_reason = "error"
                break
        if stop_reason == "queue_empty" and queue:
            stop_reason = "recursion_limit"
        if stop_reason == "queue_empty" and not queue:
            stop_reason = "queue_empty"
        if seed_batches and not recursive_rounds:
            await emit(
                {
                    "stage": "Seeded API Discovery",
                    "status": "skipped",
                    "detail": (
                        f"No Kiterunner command ran because the {stop_reason} "
                        "prevented execution."
                    ),
                    "target": seed_batches[0][0],
                    "seed_count": 0,
                    "result_count": 0,
                    "exit_code": None,
                    "stop_reason": stop_reason,
                }
            )
        if recursive_rounds:
            recursive_rounds[-1]["stop_reason"] = stop_reason
        if seed_batches:
            await emit(
                {
                    "stage": "Recursive Discovery Summary",
                    "status": "completed" if stop_reason == "queue_empty" else "inconclusive",
                    "detail": (
                        f"Recursive discovery stopped: {stop_reason}; "
                        f"Kiterunner executed {len(recursive_rounds)} round(s)."
                    ),
                    "stop_reason": stop_reason,
                    "rounds": len(recursive_rounds),
                }
            )

    security_target = _api_candidate_security_target(
        normalized_target,
        authorized_origins,
        kiterunner_results
        + seeded_results
        + (
            file_result.get("results", [])
            if isinstance(file_result, dict)
            else []
        ),
    )
    await emit("Endpoint Correlation", "running")
    discovery_results, _ = _correlate_discoveries(
        kiterunner_results + seeded_results,
        file_result.get("results", []),
        normalized_target,
        normalized_target,
        frontend_page_scanned=bool(file_result.get("page_sources")),
        security_target=security_target,
    )
    endpoints_for_testing, jwt_inventory_exclusions = _jwt_inventory_candidates(
        discovery_results,
        security_target,
        authorized_origins,
    )
    authentication_discovery_inventory = _jwt_discovery_inventory(
        discovery_results,
        security_target,
        authorized_origins,
    )
    await emit(
        "Endpoint Correlation",
        "completed",
        f"Correlated {len(discovery_results)} unique URL/method record(s).",
    )
    logger.info(
        "Security Testing input prepared | target=%s | eligible_endpoints=%d",
        security_target,
        len(endpoints_for_testing),
    )

    if kiterunner_error and file_error:
        report = build_pentest_report(
            scan_failed=True,
            failure_reason="All discovery stages failed before evidence collection.",
            scan_mode=scan_mode,
            bola_request_budget=bola_request_budget,
            rate_limit_request_budget=rate_limit_request_budget,
        )
        report["summary"]["enabled_modules"] = enabled_modules
        _set_security_dispositions(
            discovery_results,
            report.get("endpoint_assessments", []),
            security_target,
            "Discovery failed before security testing could run.",
        )
        return 424, {
            "detail": "API Discovery and File Discovery failed.",
            "target": normalized_target,
            "discovery_target": discovery_target,
            "security_target": security_target,
            "summary": report["summary"],
            "findings": report["findings"],
            "test_results": report["test_results"],
            "endpoint_assessments": report["endpoint_assessments"],
            "endpoint_module_assessments": report.get(
                "endpoint_module_assessments", []
            ),
            "bola_assessments": report["bola_assessments"],
            "bola_baselines": report["bola_baselines"],
            "bola_active_tests": report["bola_active_tests"],
            "rate_limit_assessments": report["rate_limit_assessments"],
            "gateway_bypass": report["gateway_bypass"],
            "discovery_results": discovery_results,
            "discovery_stages": list(stages.values()),
            "discovery_errors": {
                key: value
                for key, value in {
                    "api_discovery": kiterunner_error,
                    "kiterunner_seed_discovery": seeded_error,
                    "file_discovery": file_error,
                }.items()
                if value
            },
        }

    await emit(
        "Security Testing",
        "running" if any((jwt_testing, bola_testing, rate_limit_testing)) else "skipped",
        (
            f"Running {', '.join(enabled_modules)} on "
            f"{len(endpoints_for_testing)} eligible endpoint record(s)."
            if any((jwt_testing, bola_testing, rate_limit_testing))
            else "No security modules were selected; Discovery only."
        ),
    )
    security_progress_futures = []
    progress_loop = asyncio.get_running_loop()

    def report_security_progress(event):
        if progress_callback:
            future = asyncio.run_coroutine_threadsafe(
                progress_callback(event), progress_loop
            )
            security_progress_futures.append(future)

    try:
        analyzed = await asyncio.to_thread(
            Modules().analyze_endpoints,
            security_target,
            endpoints_for_testing,
            auto_jwt_local_lab=auto_jwt_local_lab,
            discovered_inventory=authentication_discovery_inventory,
            discovered_route_templates=[
                item
                for item in discovery_results
                if isinstance(item, dict)
                and (item.get("template") or item.get("is_template"))
            ],
            scan_mode=scan_mode,
            progress_callback=report_security_progress
            if progress_callback
            else None,
            cancellation_event=cancel_event,
            rate_limit_testing=rate_limit_testing,
            jwt_testing=jwt_testing,
            bola_testing=bola_testing,
            jwt_allowlist=jwt_allowlist,
            jwt_endpoint_budget=jwt_endpoint_budget,
            bola_request_budget=bola_request_budget,
            rate_limit_request_budget=rate_limit_request_budget,
        )
        if security_progress_futures:
            await asyncio.gather(
                *(
                    asyncio.wrap_future(future)
                    for future in security_progress_futures
                )
            )
    except ValueError:
        raise
    except Exception as exc:
        logger.exception("Security Testing failed | error=%s", type(exc).__name__)
        await emit("Security Testing", "error", "Security test execution failed.")
        report = build_pentest_report(
            scan_failed=True,
            failure_reason="Security testing failed after discovery.",
            scan_mode=scan_mode,
            bola_request_budget=bola_request_budget,
            rate_limit_request_budget=rate_limit_request_budget,
        )
        report["summary"]["enabled_modules"] = enabled_modules
        _set_security_dispositions(
            discovery_results,
            report.get("endpoint_assessments", []),
            security_target,
            "Security testing failed before this endpoint was assessed.",
        )
        return 424, {
            "detail": "Security testing failed after discovery.",
            "target": normalized_target,
            "discovery_target": discovery_target,
            "security_target": security_target,
            "summary": report["summary"],
            "findings": report["findings"],
            "test_results": report["test_results"],
            "endpoint_assessments": report["endpoint_assessments"],
            "endpoint_module_assessments": report.get(
                "endpoint_module_assessments", []
            ),
            "bola_assessments": report["bola_assessments"],
            "bola_baselines": report["bola_baselines"],
            "bola_active_tests": report["bola_active_tests"],
            "rate_limit_assessments": report["rate_limit_assessments"],
            "gateway_bypass": report["gateway_bypass"],
            "discovery_results": discovery_results,
            "discovery_stages": list(stages.values()),
            "discovery_errors": {
                key: value
                for key, value in {
                    "api_discovery": kiterunner_error,
                    "kiterunner_seed_discovery": seeded_error,
                    "file_discovery": file_error,
                }.items()
                if value
            },
        }

    for endpoint in analyzed:
        correlated = next(
            (
                item
                for item in endpoints_for_testing
                if item.get("method") == endpoint.get("method")
                and item.get("path") == endpoint.get("path")
            ),
            None,
        )
        if correlated:
            endpoint["discovery_sources"] = correlated.get("discovery_sources", ["kiterunner"])
            endpoint["verification_status"] = correlated.get(
                "verification_status", "discovered"
            )
            endpoint["discovery_evidence"] = correlated.get("discovery_evidence", [])
    report = build_pentest_report(
        analyzed,
        scan_mode=scan_mode,
        bola_request_budget=bola_request_budget,
        rate_limit_request_budget=rate_limit_request_budget,
    )
    selected_count = sum(1 for endpoint in analyzed if endpoint.get("jwt_selected"))
    tested_count = report["summary"]["tested_endpoints"]
    request_count = report["summary"]["request_count"]
    logger.info(
        "Security Testing completed | target=%s | input_endpoints=%d | "
        "selected_endpoints=%d | tested_endpoints=%d | request_attempts=%d",
        security_target,
        len(endpoints_for_testing),
        selected_count,
        tested_count,
        request_count,
    )
    if any((jwt_testing, bola_testing, rate_limit_testing)):
        await emit(
            "Security Testing",
            "completed",
            f"Input {len(endpoints_for_testing)} endpoint(s); selected {selected_count}; "
            f"actually tested {tested_count}; {request_count} request attempt(s).",
        )
    gateway_bypass = None
    if gateway_bypass_testing:
        await emit(
            "Gateway Bypass",
            "running",
            "Checking local service ports against static GET endpoints from Discovery.",
        )
        try:
            gateway_bypass = await GatewayBypass().analyze(
                normalized_target,
                discovery_results,
                scan_mode=scan_mode,
                port_start=gateway_bypass_port_start,
                port_end=gateway_bypass_port_end,
                progress_callback=emit,
                authorized_origins=authorized_origins,
            )
        except ValueError as exc:
            gateway_bypass = {
                "status": "error",
                "reason": str(exc),
                "services": [],
                "skipped_endpoints": [],
            }
            logger.warning(
                "Gateway Bypass configuration failed | error=%s", type(exc).__name__
            )
        await emit(
            "Gateway Bypass",
            gateway_bypass["status"],
            gateway_bypass.get("reason")
            or (
                f"Verified {len(gateway_bypass.get('services', []))} local service "
                "origin(s) using discovered endpoints."
            ),
        )
    report = build_pentest_report(
        analyzed,
        scan_mode=scan_mode,
        gateway_bypass=gateway_bypass,
        bola_request_budget=bola_request_budget,
        rate_limit_request_budget=rate_limit_request_budget,
    )
    report["summary"]["enabled_modules"] = enabled_modules
    _set_security_dispositions(
        discovery_results,
        report.get("endpoint_assessments", []),
        security_target,
        "This discovery record was not eligible for security testing.",
    )
    summary = report["summary"]
    discovered_count = summary["discovered_endpoints"]
    zero_request_reason = None
    if not request_count:
        if not endpoints_for_testing:
            zero_request_reason = (
                "No eligible resolved API endpoints were present in the authorized "
                "discovery inventory."
            )
        else:
            skipped_reasons = list(
                dict.fromkeys(
                    endpoint.get("jwt_selection_reason")
                    for endpoint in analyzed
                    if endpoint.get("jwt_selection_reason")
                )
            )
            if not skipped_reasons:
                skipped_reasons = list(
                    dict.fromkeys(
                        result.get("reason")
                        for endpoint in analyzed
                        for result in endpoint.get("test_results", [])
                        if result.get("reason")
                    )
                )
            zero_request_reason = (
                "No JWT endpoint requests were sent. "
                + (
                    " ".join(skipped_reasons)
                    if skipped_reasons
                    else "No request attempt was recorded by the JWT module."
                )
            )
    login_workflows = [
        result.get("discovery")
        for endpoint in analyzed
        for result in endpoint.get("test_results", [])
        if result.get("test_module") == "jwt_authentication"
        and isinstance(result.get("discovery"), dict)
    ]
    if login_workflows:
        selected_workflow = next(
            (
                workflow
                for workflow in login_workflows
                if workflow.get("selected_login_route")
            ),
            login_workflows[0],
        )
        attempt_statuses = {
            workflow.get("login_attempt_status") for workflow in login_workflows
        }
        auth_statuses = {
            workflow.get("authentication_result") for workflow in login_workflows
        }
        login_summary = {
            "login_discovery_status": (
                "found"
                if any(
                    workflow.get("login_discovery_status") == "found"
                    for workflow in login_workflows
                )
                else "not_found"
            ),
            "selected_login_route": selected_workflow.get("selected_login_route"),
            "selected_login_method": selected_workflow.get("selected_login_method"),
            "selected_login_evidence_source": selected_workflow.get(
                "selected_login_evidence_source", []
            ),
            "login_attempt_status": (
                "succeeded"
                if "succeeded" in attempt_statuses
                else "failed"
                if "failed" in attempt_statuses
                else "unavailable"
            ),
            "authentication_result": (
                "success"
                if "success" in auth_statuses
                else "failed"
                if "failed" in auth_statuses
                else "inconclusive"
                if "inconclusive" in auth_statuses
                else "unavailable"
            ),
            "token_or_session_detected": any(
                workflow.get("token_or_session_detected") is True
                for workflow in login_workflows
            ),
            "login_attempts": selected_workflow.get("login_attempts", []),
            "eligible_endpoints": len(endpoints_for_testing),
            "selected_endpoints": sum(
                1 for endpoint in analyzed if endpoint.get("jwt_selected")
            ),
            "actually_tested_endpoints": summary.get("tested_endpoints", 0),
            "request_count": summary.get("request_count", 0),
        }
    else:
        login_summary = {
            "login_discovery_status": "not_found",
            "login_attempt_status": "unavailable",
            "authentication_result": "unavailable",
            "token_or_session_detected": False,
            "login_attempts": [],
            "eligible_endpoints": len(endpoints_for_testing),
            "selected_endpoints": 0,
            "actually_tested_endpoints": 0,
            "request_count": 0,
        }

    discovery_category_counts = {
        category: sum(
            1
            for endpoint in discovery_results
            if isinstance(endpoint, dict) and _discovery_category(endpoint) == category
        )
        for category in ("actionable", "not_found", "blocked", "inconclusive")
    }
    unique_discovery_identities = set()
    verified_api_identities = set()
    for endpoint in discovery_results:
        if not isinstance(endpoint, dict):
            continue
        endpoint_url = (
            endpoint.get("resolved_url")
            or endpoint.get("verification_url")
            or endpoint.get("url")
        )
        template = endpoint.get("template")
        if (endpoint.get("is_template") or template) and isinstance(template, str):
            try:
                parsed_template = urlsplit(template)
            except ValueError:
                parsed_template = None
            if parsed_template and parsed_template.scheme and parsed_template.netloc:
                endpoint_url = template
            elif template.startswith("/"):
                base_origin = endpoint.get("origin") or security_target
                if isinstance(base_origin, str):
                    try:
                        endpoint_url = urljoin(
                            f"{base_origin.rstrip('/')}/",
                            template,
                        )
                    except ValueError:
                        endpoint_url = None
        method = str(endpoint.get("method") or "UNKNOWN").strip().upper()
        if not isinstance(endpoint_url, str):
            continue
        try:
            parsed_endpoint_url = urlsplit(endpoint_url or "")
        except ValueError:
            continue
        if (
            method
            and parsed_endpoint_url.scheme in {"http", "https"}
            and parsed_endpoint_url.netloc
            and parsed_endpoint_url.path not in {"", "/"}
            and not parsed_endpoint_url.username
            and not parsed_endpoint_url.password
        ):
            try:
                scope_origin = _normalized_scope_origin(
                    urlunsplit(
                        (
                            parsed_endpoint_url.scheme,
                            parsed_endpoint_url.netloc,
                            "",
                            "",
                            "",
                        )
                    )
                )
            except (ValueError, HTTPException):
                continue
            if scope_origin not in set(authorized_origins):
                continue
            unique_discovery_identities.add(
                (
                    scope_origin,
                    parsed_endpoint_url.path,
                    method,
                    parsed_endpoint_url.query,
                )
            )
            content_type = _endpoint_content_type(endpoint)
            status_code = _endpoint_status(endpoint)
            if (
                endpoint.get("verification_status") == "verified"
                or content_type
                and content_type not in {"text/html", "application/xhtml+xml"}
                and status_code in {200, 201, 202, 204, 401, 403}
            ):
                verified_api_identities.add(
                    (
                        scope_origin,
                        parsed_endpoint_url.path,
                        method,
                        parsed_endpoint_url.query,
                    )
                )
    report_module_assessments = report.get("endpoint_module_assessments", [])
    module_assessments_by_identity = {
        (
            _normalized_scope_origin(item["origin"]),
            str(item.get("method") or "").upper(),
            item.get("path"),
            item.get("query") or "",
        ): item.get("module_assessments", {})
        for item in report_module_assessments
        if isinstance(item.get("origin"), str)
    }
    gateway_assessments_by_identity = {}
    gateway_report = report.get("gateway_bypass") or {}
    for service in gateway_report.get("services", []):
        for gateway_endpoint in service.get("endpoints", []):
            network_scope = gateway_endpoint.get("network_scope") or {}
            gateway_origin = network_scope.get("gateway_origin")
            gateway_request_url = (
                (gateway_endpoint.get("gateway") or {}).get("request") or {}
            ).get("url")
            if not gateway_origin and isinstance(gateway_request_url, str):
                gateway_origin = gateway_request_url
            try:
                normalized_gateway_origin = (
                    _normalized_scope_origin(gateway_origin)
                    if gateway_origin
                    else None
                )
            except (ValueError, HTTPException):
                normalized_gateway_origin = None
            gateway_identity = (
                normalized_gateway_origin,
                str(gateway_endpoint.get("method") or "").upper(),
                gateway_endpoint.get("path"),
                "",
            )
            gateway_execution_error = any(
                isinstance(response, dict) and response.get("error")
                for response in (
                    (gateway_endpoint.get("gateway") or {}).get("response"),
                    (gateway_endpoint.get("direct") or {}).get("response"),
                )
            )
            gateway_assessments_by_identity[gateway_identity] = {
                "status": "tested",
                "reason": gateway_endpoint.get("reason")
                or "Gateway and direct-backend comparison requests were sent.",
                "request_count": 2,
                "enabled": True,
                "applicable": True,
                "coverage_status": "tested",
                "execution_status": (
                    "error" if gateway_execution_error else "completed"
                ),
            }
    exclusion_by_identity = {}
    for exclusion in jwt_inventory_exclusions:
        try:
            excluded_url = urlsplit(exclusion.get("url") or "")
        except ValueError:
            continue
        excluded_method = str(exclusion.get("method") or "").upper()
        if excluded_method and excluded_url.path:
            try:
                excluded_origin = (
                    _normalized_scope_origin(
                        urlunsplit(
                            (
                                excluded_url.scheme,
                                excluded_url.netloc,
                                "",
                                "",
                                "",
                            )
                        )
                    )
                    if excluded_url.scheme and excluded_url.netloc
                    else None
                )
            except (ValueError, HTTPException):
                excluded_origin = None
            exclusion_by_identity.setdefault(
                (
                    excluded_origin,
                    excluded_method,
                    excluded_url.path,
                    excluded_url.query,
                ),
                exclusion.get("reason")
                or "Endpoint was excluded from the security test inventory.",
            )
    gateway_enabled = gateway_bypass_testing
    security_inventory_identities = set()
    for item in endpoints_for_testing:
        if not isinstance(item, dict):
            continue
        item_url = (
            item.get("resolved_url")
            or item.get("verification_url")
            or item.get("url")
            or ""
        )
        try:
            parsed_url = urlsplit(item_url)
            parsed_path = urlsplit(item.get("path") or parsed_url.path or "/")
        except ValueError:
            continue
        if not parsed_url.scheme or not parsed_url.netloc:
            continue
        endpoint_identity = _normalized_endpoint_identity(
            urlunsplit(
                (
                    parsed_url.scheme,
                    parsed_url.netloc,
                    "",
                    "",
                    "",
                )
            ),
            str(item.get("method") or "").upper(),
            parsed_path.path or "/",
            item.get("query") or parsed_path.query or parsed_url.query,
        )
        if endpoint_identity is not None:
            security_inventory_identities.add(endpoint_identity)
    endpoint_module_assessments = []
    for endpoint_origin, path, method, query in sorted(unique_discovery_identities):
        identity = (endpoint_origin, method, path, query)
        module_assessments = (
            module_assessments_by_identity.get(identity)
        )
        exclusion_reason = (
            exclusion_by_identity.get(identity)
            or exclusion_by_identity.get((None, method, path, query))
        )
        dynamic_path = bool(re.search(r"\{[^/}]+\}|(?<![\w]):[A-Za-z_$][\w$]*(?=/|$)", path))
        invalid_api_route = bool(
            method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
            or dynamic_path
            or path == "/"
            or exclusion_reason
            and any(
                marker in exclusion_reason.lower()
                for marker in (
                    "not classified as an api route",
                    "origin root",
                    "unsupported or unknown discovery method",
                    "unresolved dynamic template",
                    "returned http 404",
                    "returned http 405",
                    "returned html",
                )
            )
        )
        endpoint_reason = exclusion_reason or (
            "Endpoint was discovered but was not included in the resolved security-test inventory."
        )
        if not isinstance(module_assessments, dict):
            module_assessments = {}
            for module_name in (
                "jwt_authentication",
                "bola",
                "rate_limit",
            ):
                enabled = module_name in enabled_modules
                module_assessments[module_name] = {
                    "status": (
                        "not_tested"
                        if not enabled
                        else "not_applicable"
                        if invalid_api_route
                        else "not_tested"
                    ),
                    "reason": (
                        "Module was not enabled."
                        if not enabled
                        else endpoint_reason
                    ),
                    "request_count": 0,
                    "enabled": enabled,
                    "applicable": enabled and not invalid_api_route,
                    "coverage_status": (
                        "not_tested"
                        if not enabled
                        else "not_applicable"
                        if invalid_api_route
                        else "not_tested"
                    ),
                    "execution_status": (
                        "skipped"
                        if not enabled or not invalid_api_route
                        else "not_applicable"
                    ),
                }
        gateway_state = (
            module_assessments.get("gateway_bypass")
            or gateway_assessments_by_identity.get(identity)
        )
        if not isinstance(gateway_state, dict):
            gateway_applicable = method == "GET" and not dynamic_path
            gateway_state = {
                "status": (
                    "not_tested"
                    if not gateway_enabled
                    else "not_tested"
                    if gateway_applicable
                    else "not_applicable"
                ),
                "reason": (
                    "Gateway Bypass module was not enabled."
                    if not gateway_enabled
                    else endpoint_reason
                    if gateway_applicable
                    else "Gateway Bypass applies to static GET endpoints only."
                ),
                "request_count": 0,
                "enabled": gateway_enabled,
                "applicable": gateway_applicable,
                "coverage_status": (
                    "not_tested"
                    if not gateway_enabled or gateway_applicable
                    else "not_applicable"
                ),
                "execution_status": (
                    "skipped"
                    if not gateway_enabled or gateway_applicable
                    else "not_applicable"
                ),
            }
        module_assessments["gateway_bypass"] = gateway_state
        actually_tested = any(
            item.get("status") == "tested" and item.get("request_count", 0) > 0
            for item in module_assessments.values()
            if isinstance(item, dict)
        )
        eligible = False
        if identity in security_inventory_identities:
            for module_name, item in module_assessments.items():
                if not isinstance(item, dict) or not item.get("enabled"):
                    continue
                if item.get("eligible") is True or item.get("selected") is True:
                    eligible = True
                    break
                if (
                    item.get("applicable") is True
                    and item.get("status") in {"tested", "passive_only"}
                ):
                    eligible = True
                    break
        endpoint_module_assessments.append(
            {
                "origin": endpoint_origin,
                "method": method,
                "path": path,
                "query": query,
                "discovery_candidate": True,
                "module_assessments": module_assessments,
                "actually_tested": actually_tested,
                "eligible": eligible,
            }
        )
    endpoint_assessment_identities = {
        _normalized_endpoint_identity(
            item.get("origin"),
            item.get("method"),
            item.get("path"),
            item.get("query"),
        )
        for item in endpoint_module_assessments
    }
    for item in report_module_assessments:
        if not isinstance(item, dict) or item.get("discovery_candidate", True):
            continue
        module_assessments = item.get("module_assessments") or {}
        bola_state = module_assessments.get("bola") or {}
        has_sent_detail = any(
            isinstance(request, dict)
            and request.get("request_type") == "detail"
            and request.get("sent") is True
            for request in bola_state.get("requests", [])
        )
        identity = _normalized_endpoint_identity(
            item.get("origin"),
            item.get("method"),
            item.get("path"),
            item.get("query"),
        )
        if (
            not has_sent_detail
            or identity is None
            or identity in endpoint_assessment_identities
        ):
            continue
        endpoint_assessment_identities.add(identity)
        endpoint_module_assessments.append(
            {
                "origin": item.get("origin"),
                "method": item.get("method"),
                "path": item.get("path"),
                "query": item.get("query") or "",
                "discovery_candidate": False,
                "module_assessments": module_assessments,
                "actually_tested": True,
                "eligible": True,
            }
        )
    report["endpoint_module_assessments"] = endpoint_module_assessments
    report["summary"]["security_discovered_endpoint_count"] = len(
        unique_discovery_identities
    )
    report["summary"]["security_eligible_endpoint_count"] = sum(
        1 for item in endpoint_module_assessments if item.get("eligible")
    )
    report["summary"]["discovery_candidate_count"] = len(discovery_results)
    report["summary"]["verified_api_endpoint_count"] = len(verified_api_identities)
    report["summary"]["actionable_discovery_endpoint_count"] = (
        len(discovery_results) - discovery_category_counts["not_found"]
    )
    report["summary"]["security_actually_tested_endpoint_count"] = sum(
        1 for item in endpoint_module_assessments if item.get("actually_tested")
    )
    status_counts_by_module = {}
    for endpoint_assessment in endpoint_module_assessments:
        for module_name, module_state in endpoint_assessment[
            "module_assessments"
        ].items():
            counts = status_counts_by_module.setdefault(module_name, {})
            status = module_state.get("status", "not_tested")
            counts[status] = counts.get(status, 0) + 1
    report["summary"]["module_endpoint_status_counts"] = status_counts_by_module
    module_request_counts = {}
    for endpoint_assessment in endpoint_module_assessments:
        for module_name, module_state in endpoint_assessment[
            "module_assessments"
        ].items():
            if not isinstance(module_state, dict):
                continue
            module_request_counts[module_name] = (
                module_request_counts.get(module_name, 0)
                + module_state.get("request_count", 0)
            )
    report["summary"]["module_request_counts"] = module_request_counts
    report["summary"]["security_module_request_count"] = sum(
        module_request_counts.values()
    )
    summary.update(
        {
            "scan_mode": scan_mode,
            "jwt_authentication_workflow": login_summary,
            "discovery_candidate_count": len(discovery_results),
            "verified_api_endpoint_count": len(verified_api_identities),
            "actionable_discovery_endpoint_count": (
                len(discovery_results) - discovery_category_counts["not_found"]
            ),
            "total_endpoints": discovered_count,
            "discovered_endpoints": discovered_count,
            "discovery_inventory_records": len(discovery_results),
            "unique_discovery_endpoints": len(unique_discovery_identities),
            "actionable_discovery_endpoints": (
                len(discovery_results) - discovery_category_counts["not_found"]
            ),
            "excluded_not_found_discovery_endpoints": discovery_category_counts["not_found"],
            "blocked_discovery_endpoints": discovery_category_counts["blocked"],
            "discovery_inconclusive_endpoints": discovery_category_counts["inconclusive"],
            "discovery_inventory_endpoints": len(discovery_results),
            "security_input_endpoints": len(endpoints_for_testing),
            "jwt_eligible_endpoints": report["summary"].get(
                "eligible_endpoints", 0
            ),
            "jwt_inventory_excluded_endpoints": len(jwt_inventory_exclusions),
            "jwt_inventory_exclusion_reasons": jwt_inventory_exclusions,
            "jwt_unsupported_method_endpoints": sum(
                "Unsupported or unknown discovery method" in item["reason"]
                for item in jwt_inventory_exclusions
            ),
            "jwt_unresolved_or_dynamic_endpoints": sum(
                "unresolved" in item["reason"].lower()
                or "dynamic template" in item["reason"].lower()
                for item in jwt_inventory_exclusions
            ),
            "jwt_out_of_scope_endpoints": sum(
                "outside the authorized scan scope" in item["reason"]
                for item in jwt_inventory_exclusions
            ),
            "jwt_zero_request_reason": zero_request_reason,
            "jwt_allowlist_configured": bool(jwt_allowlist),
            "jwt_allowlist_entries": len(jwt_allowlist or []),
            "jwt_allowlist_targets": jwt_allowlist or [],
            "selected_endpoints": sum(1 for endpoint in analyzed if endpoint.get("jwt_selected")),
            "selected_for_testing_endpoints": sum(
                1 for endpoint in analyzed if endpoint.get("jwt_selected")
            ),
            "actually_tested_endpoints": report["summary"].get(
                "security_actually_tested_endpoint_count",
                tested_count,
            ),
            "jwt_actually_tested_endpoints": tested_count,
            "attempted_endpoints": report["summary"].get(
                "security_actually_tested_endpoint_count",
                tested_count,
            ),
            "discovery_skipped_endpoints": sum(
                1 for endpoint in discovery_results
                if endpoint.get("security_status") == "skipped"
            ),
            "discovery_inconclusive_endpoints": sum(
                1 for endpoint in discovery_results
                if endpoint.get("verification_status") == "inconclusive"
            ),
            "skipped_endpoints": sum(
                1
                for endpoint in analyzed
                if endpoint.get("discovery_source") == "discovery"
                and not endpoint.get("jwt_selected")
            ),
            "skipped_endpoint_reasons": [
                {
                    "method": endpoint.get("method"),
                    "path": endpoint.get("path"),
                    "reason": endpoint.get("jwt_selection_reason"),
                }
                for endpoint in analyzed
                if endpoint.get("discovery_source") == "discovery"
                and not endpoint.get("jwt_selected")
            ],
            "total_test_targets": len(analyzed),
            "jwt_selection_mode": next(
                (
                    endpoint.get("jwt_selection_mode")
                    for endpoint in analyzed
                    if endpoint.get("jwt_selection_mode")
                ),
                "not_confirmed",
            ),
            "not_vulnerable": summary["not_detected_test_cases"],
            "auth_endpoints": sum(
                1
                for endpoint in analyzed
                if endpoint.get("discovery_source") == "discovery"
                and endpoint.get("classification") == "authentication"
            ),
            "discovery_result_count": len(discovery_results),
            "seeded_discovery": seeded_outcome,
            "discovery_rounds": recursive_rounds,
            "recursive_discovery_stop_reason": stop_reason,
            "authorized_scope": authorized_origins,
            "discovery_errors": {
                key: value
                for key, value in {
                    "api_discovery": kiterunner_error,
                    "kiterunner_seed_discovery": seeded_error,
                    "file_discovery": file_error,
                }.items()
                if value
            },
        }
    )
    module_coverage_incomplete = any(
        module_state.get("enabled")
        and (
            module_state.get("status") in {"not_tested", "passive_only"}
            or module_state.get("execution_status") == "error"
            or module_name == "bola"
            and (
                module_state.get("active_status") == "not_tested"
                or module_state.get("candidate_cap_reached")
            )
        )
        for endpoint_assessment in endpoint_module_assessments
        for module_name, module_state in endpoint_assessment[
            "module_assessments"
        ].items()
        if isinstance(module_state, dict)
    )
    security_module_coverage_complete = bool(
        enabled_modules
        and endpoint_module_assessments
        and summary.get("security_eligible_endpoint_count", 0) > 0
        and not module_coverage_incomplete
        and summary.get("scan_status") not in {"failed", "cancelled"}
        and not summary.get("discovery_errors")
        and not summary.get("error_tests")
        and not summary.get("inconclusive_tests")
        and not summary.get("skipped_tests")
        and not summary.get("not_implemented_test_cases")
        and not summary.get("bola_detail_candidates_not_tested")
        and not summary.get("bola_detail_candidate_cap_endpoints")
    )
    summary["security_module_coverage_complete"] = security_module_coverage_complete
    summary["coverage_complete"] = security_module_coverage_complete
    if module_coverage_incomplete:
        limitations = summary.setdefault("coverage_limitations", [])
        limitation = (
            "Some enabled module checks were passive-only or were not tested."
        )
        if limitation not in limitations:
            limitations.append(limitation)
    if (
        not security_module_coverage_complete
        and summary.get("overall_conclusion", {}).get("code")
        == "no_vulnerabilities_detected_in_tested_scope"
    ):
        summary["overall_conclusion"] = {
            "code": "inconclusive",
            "label": "Inconclusive — Further Testing Required",
            "message": (
                "Some enabled module checks were passive-only or were not tested; "
                "the report cannot conclude that the complete selected scope was tested."
            ),
        }
    elif (
        security_module_coverage_complete
        and summary.get("overall_conclusion", {}).get("code") == "inconclusive"
        and not summary.get("confirmed_findings")
        and not summary.get("potential_findings")
    ):
        summary["overall_conclusion"] = {
            "code": "no_vulnerabilities_detected_in_tested_scope",
            "label": "No Vulnerabilities Detected in Tested Scope",
            "message": (
                "No vulnerabilities were detected in the completed selected-module "
                "scope. This is not a claim about endpoints outside that scope."
            ),
        }
    logger.info(
        "Scan completed | target=%s | endpoints_found=%d",
        normalized_target,
        discovered_count,
    )
    return 200, {
        "target": normalized_target,
        "discovery_target": discovery_target,
        "security_target": security_target,
        "results": analyzed,
        "summary": summary,
        "findings": report["findings"],
        "test_results": report["test_results"],
        "endpoint_assessments": report["endpoint_assessments"],
        "endpoint_module_assessments": report["endpoint_module_assessments"],
        "bola_assessments": report["bola_assessments"],
        "bola_baselines": report["bola_baselines"],
        "bola_active_tests": report["bola_active_tests"],
        "rate_limit_assessments": report["rate_limit_assessments"],
        "gateway_bypass": report["gateway_bypass"],
        "discovery_results": discovery_results,
        "discovery_summary": file_result.get("summary", {}),
        "discovery_stages": list(stages.values()),
        "discovery_errors": {
            key: value
            for key, value in {
                "api_discovery": kiterunner_error,
                "kiterunner_seed_discovery": seeded_error,
                "file_discovery": file_error,
            }.items()
            if value
        },
    }


@app.middleware("http")
async def log_requests(request: Request, call_next):
    start_time = time.perf_counter()

    try:
        response = await call_next(request)
    except Exception:
        duration_ms = (time.perf_counter() - start_time) * 1000
        logger.exception(
            "Unhandled exception | method=%s | path=%s | duration_ms=%.2f",
            request.method,
            request.url.path,
            duration_ms,
        )
        raise

    duration_ms = (time.perf_counter() - start_time) * 1000
    logger.info(
        "HTTP request | method=%s | path=%s | status=%s | duration_ms=%.2f",
        request.method,
        request.url.path,
        response.status_code,
        duration_ms,
    )
    return response


@app.get("/")
def home():
    return {"message": "app is running"}


@app.get("/file-discovery/wordlists/default")
def default_file_discovery_wordlist():
    return {"name": "MicroScan default", "wordlist": DEFAULT_WORDLIST}


@app.get("/file-discovery/wordlists")
def file_discovery_wordlists():
    return {
        "default": DEFAULT_WORDLIST_FILE,
        "wordlists": available_wordlists(),
    }


@app.post("/file-discovery")
async def file_discovery(request: FileDiscoveryRequest):
    try:
        if request.wordlist_name and request.wordlist is not None:
            raise HTTPException(
                status_code=400,
                detail="Specify either wordlist_name or custom wordlist, not both.",
            )
        selected_wordlist = request.wordlist
        wordlist_truncated = False
        if request.wordlist_name:
            selected_wordlist, wordlist_truncated = load_wordlist_file(
                request.wordlist_name, request.wordlist_limit
            )
        result = await FileDiscovery().scan(
            target=request.target,
            wordlist=selected_wordlist,
            requests_per_second=request.requests_per_second,
            timeout=request.timeout,
            concurrency=request.concurrency,
            analyze_javascript=request.analyze_javascript,
            verify_endpoints=request.verify_endpoints,
            gateway_target=request.gateway_target,
            wordlist_limit=request.wordlist_limit,
        )
        if wordlist_truncated:
            result.setdefault("summary", {})["wordlist_truncated"] = True
        if request.wordlist_name:
            result.setdefault("summary", {})["wordlist_name"] = request.wordlist_name
        return result
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


async def _stream_scan_record(record):
    queue = asyncio.Queue()
    record["subscribers"].add(queue)
    try:
        yield {
            "type": "started",
            "scan_id": record["scan_id"],
            "session_id": SCAN_SESSION_ID,
            "target": record["target"],
        }
        for stage in list(record["stages"]):
            yield stage
        if record["status"] != "running":
            yield _scan_terminal_event(record)
            return
        while True:
            event = await queue.get()
            yield event
            if event.get("type") in {"complete", "error"}:
                return
    finally:
        record["subscribers"].discard(queue)


async def _execute_scan_record(record, scan_arguments):
    async def progress(event):
        _publish_scan_event(
            record,
            {
                **event,
                "type": "progress",
                "scan_id": record["scan_id"],
                "session_id": SCAN_SESSION_ID,
            },
        )

    scan_target = scan_arguments.pop("target")
    try:
        status_code, payload = await _run_scan_pipeline(
            scan_target,
            scan_arguments["num"],
            scan_arguments["auto_jwt_local_lab"],
            progress_callback=progress,
            scope_origins=scan_arguments["scope_origins"],
            scan_mode=record["scan_mode"],
            cancel_event=record["cancel_event"],
            gateway_bypass_port_start=scan_arguments["gateway_bypass_port_start"],
            gateway_bypass_port_end=scan_arguments["gateway_bypass_port_end"],
            rate_limit_testing=scan_arguments["rate_limit_testing"],
            jwt_testing=scan_arguments["jwt_testing"],
            bola_testing=scan_arguments["bola_testing"],
            gateway_bypass_testing=scan_arguments["gateway_bypass_testing"],
            wordlist_name=scan_arguments["wordlist_name"],
            wordlist_limit=scan_arguments["wordlist_limit"],
            kiterunner_wordlist=scan_arguments["kiterunner_wordlist"],
            jwt_allowlist=scan_arguments["jwt_allowlist"],
            jwt_endpoint_budget=scan_arguments["jwt_endpoint_budget"],
            bola_request_budget=scan_arguments["bola_request_budget"],
            rate_limit_request_budget=scan_arguments["rate_limit_request_budget"],
        )
        record["status_code"] = status_code
        record["report"] = _sanitize_scan_history(payload)
        record["status"] = "completed" if status_code == 200 else "failed"
        _publish_scan_event(record, _scan_terminal_event(record), sanitized=True)
    except asyncio.CancelledError:
        record["status"] = "cancelled"
        record["status_code"] = 200
        record["report"] = _sanitize_scan_history(_cancelled_scan_report(record))
        _publish_scan_event(record, _scan_terminal_event(record), sanitized=True)
    except HTTPException as exc:
        record["status"] = "failed"
        record["status_code"] = exc.status_code
        record["error"] = _sanitize_scan_history(str(exc.detail))
        _publish_scan_event(record, _scan_terminal_event(record), sanitized=True)
    except ValueError as exc:
        record["status"] = "failed"
        record["status_code"] = 400
        record["error"] = _sanitize_scan_history(str(exc))
        _publish_scan_event(record, _scan_terminal_event(record), sanitized=True)
    except Exception as exc:
        logger.exception("Scan session failed | scan_id=%s", record["scan_id"])
        record["status"] = "failed"
        record["status_code"] = 500
        record["error"] = _sanitize_scan_history(str(exc))
        _publish_scan_event(record, _scan_terminal_event(record), sanitized=True)
    finally:
        record["updated_at"] = datetime.now(timezone.utc).isoformat()
        record["cancel_event"] = None
        record["task"] = None


@app.get("/scans")
def list_scans(include_stages: bool = True):
    scans = sorted(
        SCAN_HISTORY.values(),
        key=lambda record: record["created_at"],
        reverse=True,
    )
    return {
        "session_id": SCAN_SESSION_ID,
        "scans": [
            _public_scan_record(record, include_stages=include_stages)
            for record in scans
        ],
    }


@app.get("/scans/{scan_id}")
def get_scan(scan_id: str):
    record = SCAN_HISTORY.get(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found in this session.")
    return _public_scan_record(record, include_report=True)


@app.get("/scans/{scan_id}/events")
async def scan_events(scan_id: str):
    record = SCAN_HISTORY.get(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found in this session.")

    async def event_stream():
        async for event in _stream_scan_record(record):
            yield f"data: {json.dumps(event)}\n\n"

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: str):
    record = SCAN_HISTORY.get(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found in this session.")
    if record["status"] == "running":
        record["cancel_event"].set()
        task = record["task"]
        if task is not None and not task.done():
            task.cancel()
    return _public_scan_record(record)


@app.post("/email/report")
def email_report(payload: EmailReportPayload, request: Request):
    if not _is_loopback_request(request):
        raise HTTPException(
            status_code=403,
            detail="Gửi email chỉ được phép từ máy đang chạy MicroScan.",
        )
    try:
        send_gmail_report(payload)
    except EmailConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except EmailRecipientError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except EmailAuthenticationError as exc:
        logger.warning("Gmail report email authentication failed.")
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except EmailDeliveryError as exc:
        logger.warning("Gmail report email delivery failed.")
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {
        "sent": True,
        "message": "Đã gửi báo cáo thành công.",
    }


@app.get("/scan")
async def scan(
    request: Request,
    target: str,
    num: int = 200,
    kiterunner_limit: int | None = Query(default=None, ge=1, le=500000),
    wordlist_name: str | None = Query(default=None, max_length=255),
    wordlist_limit: int = Query(
        default=DEFAULT_WORDLIST_LIMIT, ge=1, le=MAX_WORDLIST_ENTRIES
    ),
    auto_jwt_local_lab: bool = False,
    scan_mode: str = "standard",
    stream: bool = False,
    scope_origins: list[str] = Query(default=[]),
    gateway_bypass_port_start: int | None = None,
    gateway_bypass_port_end: int | None = None,
    rate_limit_testing: bool = True,
    jwt_testing: bool = True,
    bola_testing: bool = True,
    gateway_bypass_testing: bool = True,
    jwt_allowlist: str | None = Query(default=None, max_length=10000),
    jwt_endpoint_budget: int = Query(default=5, ge=1, le=100),
    bola_request_budget: int | None = Query(default=None, ge=1, le=100),
    rate_limit_request_budget: int = Query(default=20, ge=1, le=1000),
):
    kiterunner_wordlist = None
    parsed_jwt_allowlist = None
    if jwt_allowlist:
        try:
            parsed_jwt_allowlist = json.loads(jwt_allowlist)
            if not isinstance(parsed_jwt_allowlist, list):
                raise ValueError("jwt_allowlist must be a JSON list.")
        except (json.JSONDecodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if kiterunner_limit is not None:
        num = kiterunner_limit
        if wordlist_name:
            try:
                num = min(num, wordlist_path_count(wordlist_name))
                kiterunner_wordlist, _ = load_wordlist_file(wordlist_name, num)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not stream:
        try:
            status, payload = await _run_scan_pipeline(
                target,
                num,
                auto_jwt_local_lab,
                scope_origins=scope_origins,
                scan_mode=scan_mode,
                gateway_bypass_port_start=gateway_bypass_port_start,
                gateway_bypass_port_end=gateway_bypass_port_end,
                rate_limit_testing=rate_limit_testing,
                jwt_testing=jwt_testing,
                bola_testing=bola_testing,
                gateway_bypass_testing=gateway_bypass_testing,
                wordlist_name=wordlist_name,
                wordlist_limit=wordlist_limit,
                kiterunner_wordlist=kiterunner_wordlist,
                jwt_allowlist=parsed_jwt_allowlist,
                jwt_endpoint_budget=jwt_endpoint_budget,
                bola_request_budget=bola_request_budget,
                rate_limit_request_budget=rate_limit_request_budget,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return JSONResponse(status_code=status, content=payload) if status != 200 else payload

    record = _new_scan_record(target, scan_mode)
    record["task"] = asyncio.create_task(
        _execute_scan_record(
            record,
            {
                "target": target,
                "num": num,
                "auto_jwt_local_lab": auto_jwt_local_lab,
                "scope_origins": scope_origins,
                "gateway_bypass_port_start": gateway_bypass_port_start,
                "gateway_bypass_port_end": gateway_bypass_port_end,
                "rate_limit_testing": rate_limit_testing,
                "jwt_testing": jwt_testing,
                "bola_testing": bola_testing,
                "gateway_bypass_testing": gateway_bypass_testing,
                "wordlist_name": wordlist_name,
                "wordlist_limit": wordlist_limit,
                "kiterunner_wordlist": kiterunner_wordlist,
                "jwt_allowlist": parsed_jwt_allowlist,
                "jwt_endpoint_budget": jwt_endpoint_budget,
                "bola_request_budget": bola_request_budget,
                "rate_limit_request_budget": rate_limit_request_budget,
            },
        )
    )

    async def event_stream():
        async for event in _stream_scan_record(record):
            yield f"data: {json.dumps(event)}\n\n"

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
