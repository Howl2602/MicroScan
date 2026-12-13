import ipaddress
import json
import os
import re
from urllib.parse import urlsplit

from module.authentication_test import AuthenticationTest
from module.bola_analysis import BolaAnalyzer
from module.endpoint_selection import EndpointSelector
from module.rate_limit_test import RateLimitTest
from module.signin import LoginConfigurationError, Signin


_UNSELECTED = object()
_READ_ONLY_METHODS = {"GET"}
_JWT_TEST_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_MAX_AUTOMATIC_JWT_ENDPOINTS = 5
_MAX_AUTOMATIC_BOLA_ENDPOINTS = 5
_MAX_CONFIGURED_JWT_ENDPOINTS = 100
_MAX_AUTOMATIC_RATE_LIMIT_ENDPOINTS = 5
_DEFAULT_ACTIVE_BOLA_REQUEST_BUDGET = 10
_DYNAMIC_PATH_SEGMENT = re.compile(
    r"(?:\$\{[^}]+\}|\{[^}]+\}|:[A-Za-z_][A-Za-z0-9_]*|\*)"
)


class Modules:
    TEST_MODULE = EndpointSelector.TEST_MODULE

    def __init__(
        self,
        endpoint_selector=None,
        authentication_test=None,
        rate_limit_test=None,
    ):
        self.endpoint_selector = endpoint_selector or EndpointSelector()
        self.authentication_test = authentication_test or AuthenticationTest(
            self.endpoint_selector
        )
        self.rate_limit_test = rate_limit_test or RateLimitTest()

    def classify_endpoint(self, endpoint):
        return self.endpoint_selector.classify_endpoint(endpoint)

    def select_authentication_candidate(self, discovered_endpoints):
        return self.endpoint_selector.select_authentication_candidate(
            discovered_endpoints
        )

    @staticmethod
    def _endpoint_allowlist(explicit_allowlist=None):
        if explicit_allowlist is not None:
            raw_entries = explicit_allowlist
        else:
            raw_entries = os.environ.get("MICROSCAN_JWT_ENDPOINT_ALLOWLIST", "").strip()
            if not raw_entries:
                return []
            try:
                raw_entries = json.loads(raw_entries)
            except json.JSONDecodeError as exc:
                raise ValueError("MICROSCAN_JWT_ENDPOINT_ALLOWLIST must be valid JSON.") from exc
        if not isinstance(raw_entries, list):
            raise ValueError("JWT endpoint allowlist must be a list.")

        entries = []
        for entry in raw_entries:
            if not isinstance(entry, dict):
                continue
            method = str(entry.get("method") or "GET").upper()
            path = str(entry.get("path") or "").strip()
            if method not in _JWT_TEST_METHODS or not path.startswith("/"):
                continue
            entries.append({"method": method, "path": path})
        return entries

    @staticmethod
    def _is_local_target(target):
        try:
            hostname = urlsplit(Signin.normalize_target(target)).hostname
            if hostname is None:
                return False
            if hostname.lower() == "localhost":
                return True
            return ipaddress.ip_address(hostname).is_loopback
        except (LoginConfigurationError, ValueError):
            return False

    @staticmethod
    def _endpoint_origin(endpoint, target):
        for field in ("origin", "resolved_url", "verification_url", "url"):
            value = endpoint.get(field)
            if isinstance(value, str):
                try:
                    parsed = urlsplit(value)
                    if parsed.scheme and parsed.netloc:
                        return Signin.normalize_target(
                            f"{parsed.scheme}://{parsed.netloc}"
                        ).rstrip("/")
                except (LoginConfigurationError, ValueError):
                    pass
        try:
            return Signin.normalize_target(target).rstrip("/")
        except LoginConfigurationError:
            return str(target).rstrip("/")

    @classmethod
    def _request_identity(cls, endpoint, target):
        raw_path = endpoint.get("path") or endpoint.get("target") or "/"
        try:
            parsed = urlsplit(raw_path)
        except ValueError:
            parsed = urlsplit("/")
        origin = cls._endpoint_origin(endpoint, target)
        if parsed.scheme and parsed.netloc:
            try:
                origin = Signin.normalize_target(
                    f"{parsed.scheme}://{parsed.netloc}"
                ).rstrip("/")
            except LoginConfigurationError:
                origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        return {
            "origin": origin,
            "method": str(endpoint.get("method") or "UNKNOWN").upper(),
            "path": parsed.path or "/",
            "query": parsed.query,
        }

    @staticmethod
    def _request_identity_key(identity):
        if not isinstance(identity, dict):
            return None
        return (
            str(identity.get("origin") or "").lower(),
            str(identity.get("method") or "UNKNOWN").upper(),
            identity.get("path") or "/",
            identity.get("query") or "",
        )

    @staticmethod
    def _discovered_path(endpoint, target):
        raw_path = endpoint.get("path") or endpoint.get("target")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return None, "Discovery did not provide an endpoint path."

        raw_path = raw_path.strip()
        try:
            parsed = urlsplit(raw_path)
        except ValueError:
            return None, "Discovered endpoint path is invalid."
        if parsed.scheme or parsed.netloc:
            if parsed.query or parsed.fragment:
                return None, "Discovered endpoint URL contains query or fragment data."
            try:
                discovered_origin = Signin.normalize_target(
                    f"{parsed.scheme}://{parsed.netloc}"
                )
                if discovered_origin != Signin.normalize_target(target):
                    return None, "Discovered endpoint URL is outside the configured target origin."
            except LoginConfigurationError:
                return None, "Discovered endpoint URL is invalid."
            raw_path = parsed.path or "/"
            parsed = urlsplit(raw_path)
        if parsed.query or parsed.fragment:
            return None, "Discovered endpoint path contains query or fragment data."
        if not raw_path.startswith("/"):
            raw_path = f"/{raw_path}"
        return raw_path, None

    def _automatic_candidate_reason(self, endpoint):
        method = str(endpoint.get("method") or "").upper()
        path = endpoint.get("path") or ""
        if method not in _JWT_TEST_METHODS:
            return None
        segments = [
            segment.lower()
            for segment in path.strip("/").split("/")
            if segment
        ]
        if self.endpoint_selector.is_authentication_path(path):
            return None
        if any(
            segment in {"debug", "health", "metrics", "status"}
            for segment in segments
        ):
            return None

        if not segments:
            return None
        protected_terms = {
            "account",
            "admin",
            "billing",
            "customer",
            "data",
            "inventory",
            "invoice",
            "item",
            "member",
            "order",
            "payment",
            "product",
            "profile",
            "project",
            "record",
            "tenant",
            "user",
        }
        path_tokens = {
            token
            for segment in segments
            for token in re.split(r"[-_]", segment)
        }
        protected_resource = any(
            token in protected_terms
            or (token.endswith("s") and token[:-1] in protected_terms)
            for token in path_tokens
        )
        classification = endpoint.get("classification") or self.endpoint_selector.classify_endpoint(
            endpoint
        )["classification"]
        protected_resource = protected_resource or classification in {
            "administrative",
            "resource_by_id",
            "resource_collection",
            "user_or_account",
        }
        if not protected_resource:
            return None

        status = self.endpoint_selector.discovery_status(endpoint)
        if status == 200:
            return (
                "Discovery observed HTTP 200 for a protected-resource candidate; "
                "selected for an independent JWT check, not treated as a finding."
            )
        if status in {401, 403}:
            return (
                f"Discovery observed HTTP {status} for a protected-resource candidate; "
                "selected for an independent JWT check."
            )
        return (
            "Discovery path/type indicates a protected-resource candidate; "
            "Discovery status is only a selection signal."
        )

    @staticmethod
    def _automatic_endpoint_budget(configured_budget=None):
        if configured_budget is not None:
            budget = int(configured_budget)
            if not 1 <= budget <= _MAX_CONFIGURED_JWT_ENDPOINTS:
                raise ValueError(
                    "JWT endpoint budget must be an integer between 1 and 100."
                )
            return budget
        raw = os.environ.get("MICROSCAN_JWT_ENDPOINT_BUDGET", "").strip()
        if not raw:
            return _MAX_AUTOMATIC_JWT_ENDPOINTS
        try:
            budget = int(raw)
        except ValueError as exc:
            raise ValueError(
                "MICROSCAN_JWT_ENDPOINT_BUDGET must be an integer between 1 and 100."
            ) from exc
        if not 1 <= budget <= _MAX_CONFIGURED_JWT_ENDPOINTS:
            raise ValueError(
                "MICROSCAN_JWT_ENDPOINT_BUDGET must be an integer between 1 and 100."
            )
        return budget

    @staticmethod
    def _active_bola_request_budget(configured_budget=None, scan_mode="standard"):
        if configured_budget is not None:
            budget = int(configured_budget)
            if not 1 <= budget <= _MAX_CONFIGURED_JWT_ENDPOINTS:
                raise ValueError(
                    "Active BOLA request budget must be an integer between 1 and 100."
                )
            return budget
        raw = os.environ.get("MICROSCAN_BOLA_REQUEST_BUDGET", "").strip()
        if not raw:
            return (
                100
                if scan_mode == "full"
                else _DEFAULT_ACTIVE_BOLA_REQUEST_BUDGET
            )
        try:
            budget = int(raw)
        except ValueError as exc:
            raise ValueError(
                "MICROSCAN_BOLA_REQUEST_BUDGET must be an integer between 1 and 100."
            ) from exc
        if not 1 <= budget <= _MAX_CONFIGURED_JWT_ENDPOINTS:
            raise ValueError(
                "MICROSCAN_BOLA_REQUEST_BUDGET must be an integer between 1 and 100."
            )
        return budget

    def _active_bola_route_templates(self, target, endpoints, discovered_templates):
        routes = {}

        def add_template(method, raw_template, observed_identifier=None):
            if str(method or "").upper() != "GET" or not isinstance(raw_template, str):
                return
            template_path, path_error = self._discovered_path(
                {"path": raw_template}, target
            )
            if path_error or not template_path:
                return
            segments = template_path.strip("/").split("/")
            if not segments or not re.fullmatch(
                r"(?:\$\{[^}]+\}|\{[^}]+\}|:[A-Za-z_][A-Za-z0-9_]*|\*)",
                segments[-1],
            ):
                return
            if any(
                re.search(r"\$\{|\{|\}|:", segment)
                for segment in segments[:-1]
            ):
                return
            collection_path = "/" + "/".join(segments[:-1])
            if collection_path == "/":
                return
            resource_type = BolaAnalyzer._type_name(segments[-2])
            if resource_type not in BolaAnalyzer.COLLECTION_TYPES:
                return
            key = (collection_path, template_path)
            route = routes.setdefault(
                key,
                {
                    "collection_path": collection_path,
                    "template": template_path,
                    "placeholder": segments[-1],
                    "resource_type": resource_type,
                    "observed_identifiers": [],
                },
            )
            if (
                isinstance(observed_identifier, str)
                and observed_identifier not in route["observed_identifiers"]
            ):
                route["observed_identifiers"].append(observed_identifier)

        for item in discovered_templates or []:
            if not isinstance(item, dict):
                continue
            add_template(
                item.get("method"),
                item.get("template") or item.get("path"),
            )
        for endpoint in endpoints:
            if str(endpoint.get("method") or "").upper() != "GET":
                continue
            route = BolaAnalyzer._resource_route(endpoint)
            if (
                route
                and not route["is_collection"]
                and route["requested_id"] is not None
                and route["resource_type"] in BolaAnalyzer.COLLECTION_TYPES
            ):
                add_template(
                    "GET",
                    f"{route['collection_path']}/{{id}}",
                    observed_identifier=route["requested_id"],
                )
        return list(routes.values())

    @staticmethod
    def _automatic_route_group(path):
        segments = path.split("/")
        grouped_segments = []
        resource_segments = EndpointSelector.RESOURCE_COLLECTIONS | {
            "admin",
            "billing",
            "customer",
            "customers",
            "inventory",
            "inventories",
            "invoice",
            "invoices",
            "member",
            "members",
            "payment",
            "payments",
            "profile",
            "record",
            "records",
            "tenant",
            "tenants",
        }
        for index, segment in enumerate(segments):
            previous_segment = segments[index - 1].lower() if index else ""
            is_resource_identifier = previous_segment in resource_segments
            if (
                is_resource_identifier
                and (
                    segment.isdigit()
                    or re.fullmatch(
                        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
                        r"[0-9a-f]{4}-[0-9a-f]{12}",
                        segment,
                        re.IGNORECASE,
                    )
                    or re.fullmatch(r"\{[^/]+\}", segment)
                )
            ):
                grouped_segments.append("{id}")
            else:
                grouped_segments.append(segment)

        grouped_path = "/".join(grouped_segments)
        if path.endswith("/") and not grouped_path.endswith("/"):
            grouped_path += "/"
        return grouped_path

    def _rate_limit_candidates(self, endpoints, target=None):
        unsuitable_segments = (
            self.endpoint_selector.UNSUITABLE_PATH_SEGMENTS
            | self.endpoint_selector.SENSITIVE_PATH_SEGMENTS
            | self.endpoint_selector.REGISTRATION_PATH_SEGMENTS
            | self.endpoint_selector.NON_LOGIN_AUTH_PATH_SEGMENTS
        )
        supported_classifications = {
            "authentication",
            "resource_collection",
            "resource_by_id",
            "user_or_account",
        }
        candidates = []
        for discovery_index, endpoint in enumerate(endpoints):
            if endpoint.get("discovery_source") != "discovery":
                continue
            identity = (
                endpoint.get("origin") or self._endpoint_origin(endpoint, target),
                str(endpoint.get("method") or "").upper(),
                endpoint.get("path"),
            )
            if identity[1] != "GET" or endpoint.get("jwt_path_error"):
                continue
            path = identity[2]
            if not isinstance(path, str):
                continue
            segments = self.endpoint_selector._path_segments(path)
            if not segments or any(
                segment in unsuitable_segments for segment in segments
            ):
                continue
            if _DYNAMIC_PATH_SEGMENT.search(path):
                continue
            classification = self.endpoint_selector.classify_endpoint(endpoint)[
                "classification"
            ]
            if classification in supported_classifications:
                candidates.append(
                    (discovery_index, endpoint, identity, classification)
                )
        return candidates

    @staticmethod
    def _automatic_endpoint_priority(endpoint, discovery_index):
        status = EndpointSelector.discovery_status(endpoint)
        path = str(endpoint.get("path") or "").lower()
        tokens = set(re.split(r"[-_/]+", path))
        protected_probe = (
            bool(tokens & {"order", "orders"}) and "check" in tokens
        ) or ("admin" in tokens and "dashboard" in tokens)
        administrative = bool(tokens & {"admin", "administrator"})
        return (
            0 if protected_probe else 1 if administrative else 2,
            0 if status == 200 else 1 if status in {401, 403} else 2,
            0 if not re.search(r"/\{[^/]+\}", path) else 1,
            discovery_index,
        )

    def evaluate_authentication_test(
        self,
        target,
        discovered_endpoints=None,
        selected_candidate=_UNSELECTED,
    ):
        if selected_candidate is _UNSELECTED:
            selected_candidate = self.select_authentication_candidate(
                discovered_endpoints or []
            )
        return self.authentication_test.evaluate(
            target,
            selected_candidate,
            discovered_endpoints,
        )

    def analyze_endpoints(
        self,
        target,
        results,
        auto_jwt_local_lab=False,
        discovered_inventory=None,
        discovered_route_templates=None,
        scan_mode="standard",
        progress_callback=None,
        cancellation_event=None,
        rate_limit_testing=False,
        jwt_testing=True,
        bola_testing=True,
        jwt_allowlist=None,
        jwt_endpoint_budget=None,
        bola_request_budget=None,
        rate_limit_request_budget=None,
    ):
        if scan_mode not in {"standard", "full"}:
            raise ValueError("scan_mode must be either 'standard' or 'full'.")

        analyzed = []
        seen = set()
        for endpoint in results:
            if not isinstance(endpoint, dict):
                continue
            method = str(endpoint.get("method") or "").upper()
            path, path_error = self._discovered_path(endpoint, target)
            if path is None:
                path = endpoint.get("path") or endpoint.get("target") or "/"
            elif _DYNAMIC_PATH_SEGMENT.search(path):
                path_error = "Discovered endpoint path is an unresolved dynamic template."
                if not isinstance(path, str):
                    path = "/"
            origin = self._endpoint_origin(endpoint, target)
            endpoint["origin"] = origin
            identity = (origin, method, path)
            if identity in seen:
                continue
            seen.add(identity)
            endpoint["method"] = method or None
            endpoint["path"] = path
            endpoint["jwt_path_error"] = path_error
            endpoint["discovery_source"] = "discovery"
            endpoint["discovered"] = True
            classification = self.endpoint_selector.classify_endpoint(endpoint)
            endpoint.update(
                {
                    "classification": classification["classification"],
                    "classification_reason": classification["reason"],
                    "applicable_tests": classification["applicable_tests"],
                    "test_results": [],
                }
            )
            analyzed.append(endpoint)

        authentication_inventory = (
            discovered_inventory
            if discovered_inventory is not None
            else analyzed
        )
        endpoints_by_identity = {
            (
                endpoint.get("origin") or self._endpoint_origin(endpoint, target),
                endpoint.get("method") or "",
                endpoint.get("path"),
            ): endpoint
            for endpoint in analyzed
        }
        active_bola_enabled = bool(
            bola_testing
            and auto_jwt_local_lab
            and self._is_local_target(target)
        )
        active_bola_budget = (
            {
                "configured": self._active_bola_request_budget(
                    bola_request_budget,
                    scan_mode,
                ),
                "used": 0,
            }
            if active_bola_enabled
            else None
        )
        active_bola_route_templates = (
            self._active_bola_route_templates(
                target,
                analyzed,
                discovered_route_templates,
            )
            if active_bola_enabled
            else []
        )
        auto_mode_reason = None
        selected_reasons = {}
        eligible_identities = set()
        automatic_skip_reasons = {}
        selection_budget = {
            "mode": None,
            "configured": None,
            "used": None,
            "remaining": None,
        }
        if not jwt_testing:
            selection_mode = "not_selected"
            selection_budget["mode"] = selection_mode
            auto_mode_reason = "JWT authentication was not selected for this scan."
        else:
            allowlist_entries = self._endpoint_allowlist(jwt_allowlist)
            if allowlist_entries:
                selection_mode = "explicit_allowlist"
                selection_budget["mode"] = selection_mode
                target_origin = self._endpoint_origin({}, target)
                allowlist_set = {
                    (target_origin, entry["method"], entry["path"])
                    for entry in allowlist_entries
                }
                for discovery_index, endpoint in enumerate(analyzed):
                    identity = (
                        endpoint.get("origin") or target_origin,
                        str(endpoint.get("method") or "").upper(),
                        str(endpoint.get("path") or ""),
                    )
                    if identity not in allowlist_set:
                        continue
                    if endpoint.get("jwt_path_error"):
                        continue
                    if identity[1] not in _JWT_TEST_METHODS:
                        continue
                    reason = (
                        "Endpoint is explicitly listed in the JWT endpoint allowlist "
                        "for independent authentication testing."
                    )
                    eligible_identities.add(identity)
                    selected_reasons[identity] = reason
                endpoint_budget = len(selected_reasons)
                selection_budget.update(
                    {
                        "configured": len(allowlist_entries),
                        "used": len(selected_reasons),
                        "remaining": max(len(allowlist_entries) - len(selected_reasons), 0),
                    }
                )
            elif not auto_jwt_local_lab:
                selection_mode = "not_confirmed"
                selection_budget["mode"] = selection_mode
                auto_mode_reason = (
                    "Automatic JWT selection is disabled for this scan; enable the "
                    "JWT authentication module to test eligible endpoints automatically."
                )
            else:
                selection_mode = "automatic"
                selection_budget["mode"] = selection_mode
                candidates_by_group = {}
                for discovery_index, endpoint in enumerate(analyzed):
                    if endpoint.get("discovery_source") != "discovery":
                        continue
                    identity = (
                        endpoint.get("origin") or self._endpoint_origin(endpoint, target),
                        endpoint.get("method") or "",
                        endpoint.get("path"),
                    )
                    if endpoint.get("jwt_path_error"):
                        continue
                    reason = self._automatic_candidate_reason(endpoint)
                    if reason:
                        eligible_identities.add(identity)
                        group = (
                            identity[0],
                            identity[1],
                            self._automatic_route_group(identity[2]),
                        )
                        candidates_by_group.setdefault(group, []).append(
                            (discovery_index, endpoint, identity, reason)
                        )
                representatives = []
                for group, candidates in candidates_by_group.items():
                    representative = min(
                        candidates,
                        key=lambda candidate: self._automatic_endpoint_priority(
                            candidate[1], candidate[0]
                        ),
                    )
                    representatives.append((group, representative))
                endpoint_budget = (
                    None
                    if scan_mode == "full"
                    else self._automatic_endpoint_budget(jwt_endpoint_budget)
                )
                ordered_representatives = sorted(
                    representatives,
                    key=lambda item: self._automatic_endpoint_priority(
                        item[1][1], item[1][0]
                    ),
                )
                selected_groups = {
                    group
                    for group, _ in (
                        ordered_representatives
                        if endpoint_budget is None
                        else ordered_representatives[:endpoint_budget]
                    )
                }
                selection_budget.update(
                    {
                        "configured": endpoint_budget,
                        "used": len(selected_groups),
                        "remaining": (
                            None
                            if endpoint_budget is None
                            else max(endpoint_budget - len(selected_groups), 0)
                        ),
                    }
                )
                representative_by_group = {
                    group: candidate for group, candidate in representatives
                }
                for group, candidates in candidates_by_group.items():
                    representative = representative_by_group[group]
                    representative_identity = representative[2]
                    if group in selected_groups:
                        if scan_mode == "full":
                            for _, _, identity, reason in candidates:
                                selected_reasons[identity] = reason
                        else:
                            selected_reasons[representative_identity] = representative[3]
                            for _, _, identity, _ in candidates:
                                if identity != representative_identity:
                                    automatic_skip_reasons[identity] = (
                                        f"Grouped with representative GET {representative_identity[2]} "
                                        "because it has the same route shape; this endpoint was not "
                                        "tested and its result is not inferred."
                                    )
                    else:
                        for _, _, identity, _ in candidates:
                            automatic_skip_reasons[identity] = (
                                "Automatic selection is limited to "
                                f"{endpoint_budget} endpoint groups per scan; "
                                "higher-priority candidates were selected first."
                            )

        rate_limit_candidates = self._rate_limit_candidates(analyzed, target)
        bola_candidates = []
        for discovery_index, endpoint in enumerate(analyzed):
            if (
                endpoint.get("discovery_source") != "discovery"
                or str(endpoint.get("method") or "").upper() != "GET"
                or endpoint.get("jwt_path_error")
            ):
                continue
            resource_route = BolaAnalyzer._resource_route(endpoint)
            if (
                resource_route
                and resource_route["resource_type"] in BolaAnalyzer.COLLECTION_TYPES
            ):
                bola_candidates.append((discovery_index, endpoint, resource_route))
        ordered_bola_candidates = sorted(
            bola_candidates,
            key=lambda candidate: (
                0 if candidate[2]["is_collection"] else 1,
                candidate[0],
            ),
        )
        bola_limit = (
            None
            if scan_mode == "full"
            else _MAX_AUTOMATIC_BOLA_ENDPOINTS
        )
        selected_bola_groups = set()
        selected_bola_endpoints = set()
        for _, endpoint, _ in ordered_bola_candidates:
            identity = (
                endpoint.get("origin") or self._endpoint_origin(endpoint, target),
                str(endpoint.get("method") or "").upper(),
                endpoint.get("path"),
            )
            group = (
                identity[0],
                identity[1],
                self._automatic_route_group(identity[2]),
            )
            if group in selected_bola_groups and scan_mode != "full":
                continue
            if bola_limit is not None and len(selected_bola_groups) >= bola_limit:
                break
            selected_bola_groups.add(group)
            selected_bola_endpoints.add(identity)

        self.authentication_test.reset_scan_state()
        shared_session = None
        needs_shared_session = bool(
            (jwt_testing and selected_reasons)
            or (rate_limit_testing and rate_limit_candidates)
            or (
                bola_testing
                and selected_bola_endpoints
                and (not jwt_testing or not selected_reasons)
            )
        )
        if needs_shared_session:
            if progress_callback:
                progress_callback(
                    {
                        "stage": "Authentication Setup",
                        "status": "running",
                        "detail": "Preparing one authenticated session for selected modules.",
                    }
                )
            shared_session = self.authentication_test.prepare_authenticated_session(
                target,
                authentication_inventory,
            )
            if progress_callback:
                progress_callback(
                    {
                        "stage": "Authentication Setup",
                        "status": (
                            "completed"
                            if shared_session["available"]
                            else "skipped"
                        ),
                        "detail": shared_session["reason"],
                    }
                )
        try:
            selected_count = len(selected_reasons)
            for index, endpoint in enumerate(analyzed, start=1):
                if cancellation_event and cancellation_event.is_set():
                    break
                identity = (
                    endpoint.get("origin") or self._endpoint_origin(endpoint, target),
                    endpoint.get("method") or "",
                    endpoint.get("path"),
                )
                endpoint["jwt_eligible"] = identity in eligible_identities
                endpoint["jwt_selection_mode"] = selection_mode
                endpoint["jwt_selection_budget"] = dict(selection_budget)
                reason = selected_reasons.get(identity)

                def report_progress():
                    if progress_callback:
                        progress_callback(
                            {
                                "stage": "Security Testing",
                                "status": "running",
                                "detail": (
                                    f"Assessed endpoint record {index} of {len(analyzed)}; "
                                        f"{selected_count} JWT endpoint(s) selected; "
                                    f"{max(len(analyzed) - index, 0)} endpoint record(s) remain."
                                ),
                            }
                        )

                if not jwt_testing:
                    endpoint["jwt_selected"] = False
                    endpoint["jwt_selection_reason"] = (
                        "JWT authentication was not selected for this scan."
                    )
                    continue
                if endpoint.get("jwt_path_error"):
                    endpoint["jwt_selected"] = False
                    endpoint["jwt_selection_reason"] = endpoint["jwt_path_error"]
                    endpoint["test_results"].append(
                        self.authentication_test.skipped_result(
                            endpoint, endpoint["jwt_selection_reason"]
                        )
                    )
                    report_progress()
                    continue
                if not reason:
                    if identity in automatic_skip_reasons:
                        skip_reason = automatic_skip_reasons[identity]
                    elif (endpoint.get("method") or "") not in _READ_ONLY_METHODS:
                        skip_reason = (
                            f"{endpoint.get('method') or 'Unknown'} is not enabled for JWT "
                            "testing; supported methods are GET, POST, PUT, PATCH, DELETE, HEAD, and OPTIONS."
                        )
                    elif auto_mode_reason:
                        skip_reason = auto_mode_reason
                    elif self.endpoint_selector.is_authentication_path(identity[2]):
                        skip_reason = (
                            "Authentication, login, and registration routes are excluded from "
                            "the JWT protected-resource matrix."
                        )
                    else:
                        skip_reason = (
                            "Discovery did not identify a protected-resource candidate or a "
                            "401/403 response."
                        )
                    endpoint["jwt_selected"] = False
                    endpoint["jwt_selection_reason"] = skip_reason
                    endpoint["test_results"].append(
                        self.authentication_test.skipped_result(
                            endpoint, skip_reason
                        )
                    )
                    report_progress()
                    continue

                if identity[1] not in _JWT_TEST_METHODS:
                    endpoint["jwt_selected"] = False
                    endpoint["jwt_selection_reason"] = (
                        f"{identity[1] or 'Unknown'} is not enabled for JWT testing; "
                        "supported methods are GET, POST, PUT, PATCH, DELETE, HEAD, and OPTIONS."
                    )
                    endpoint["test_results"].append(
                        self.authentication_test.skipped_result(
                            endpoint, endpoint["jwt_selection_reason"]
                        )
                    )
                    report_progress()
                    continue

                endpoint["jwt_selected"] = True
                endpoint["jwt_selection_reason"] = reason
                endpoint["applicable_tests"] = list(
                    dict.fromkeys(endpoint["applicable_tests"] + [self.TEST_MODULE])
                )
                candidate = {
                    "endpoint": endpoint,
                    "path": identity[2],
                    "method": identity[1],
                    "reason": reason,
                }
                resource_route = BolaAnalyzer._resource_route(endpoint)
                if (
                    scan_mode != "full"
                    and active_bola_budget is not None
                    and resource_route
                    and resource_route["is_collection"]
                    and resource_route["resource_type"]
                    in BolaAnalyzer.COLLECTION_TYPES
                ):
                    candidate["active_bola_context"] = {
                        "collection_path": resource_route["collection_path"],
                        "resource_type": resource_route["resource_type"],
                        "route_templates": [
                            route
                            for route in active_bola_route_templates
                            if route["collection_path"]
                            == resource_route["collection_path"]
                        ],
                        "budget_state": active_bola_budget,
                    }
                result = self.evaluate_authentication_test(
                    target,
                    authentication_inventory,
                    selected_candidate=candidate,
                )
                endpoint["test_results"].append(result)
                report_progress()
            discovered_rate_candidates = rate_limit_candidates

            if rate_limit_testing:
                rate_limit_selection = "user_opt_in"
                if scan_mode == "full":
                    selected_rate_candidates = discovered_rate_candidates
                else:
                    priority = {
                        "authentication": 0,
                        "user_or_account": 1,
                        "resource_collection": 2,
                        "resource_by_id": 3,
                    }
                    ordered_candidates = sorted(
                        discovered_rate_candidates,
                        key=lambda candidate: (
                            priority[candidate[3]],
                            candidate[0],
                        ),
                    )
                    selected_groups = set()
                    selected_rate_candidates = []
                    for candidate in ordered_candidates:
                        route_group = self._automatic_route_group(
                            candidate[2][2]
                        )
                        group = (
                            candidate[2][0],
                            candidate[2][1],
                            route_group,
                        )
                        if group in selected_groups:
                            continue
                        selected_groups.add(group)
                        selected_rate_candidates.append(candidate)
                        if (
                            len(selected_rate_candidates)
                            >= _MAX_AUTOMATIC_RATE_LIMIT_ENDPOINTS
                        ):
                            break
            else:
                rate_limit_selection = "not_enabled"
                selected_rate_candidates = []

            selected_rate_identities = {
                candidate[2] for candidate in selected_rate_candidates
            }
            selected_rate_endpoints = {
                id(candidate[1]) for candidate in selected_rate_candidates
            }
            rate_limit_tested_count = 0
            try:
                rate_limit_request_budget = (
                    RateLimitTest.SCAN_REQUEST_BUDGET
                    if rate_limit_request_budget is None
                    else max(1, min(int(rate_limit_request_budget), 1000))
                )
            except (TypeError, ValueError):
                rate_limit_request_budget = RateLimitTest.SCAN_REQUEST_BUDGET
            for endpoint in analyzed:
                identity = (
                    endpoint.get("origin") or self._endpoint_origin(endpoint, target),
                    str(endpoint.get("method") or "").upper(),
                    endpoint.get("path"),
                )
                is_discovered = endpoint.get("discovery_source") == "discovery"
                is_selected = (
                    identity in selected_rate_identities
                    and id(endpoint) in selected_rate_endpoints
                )
                endpoint["rate_limit_selected"] = is_selected
                endpoint["rate_limit_selection_mode"] = rate_limit_selection
                endpoint["rate_limit_selection_reason"] = (
                    "Selected from discovered GET authentication/resource endpoints."
                    if is_selected
                    else (
                        "Rate-limit checks only use endpoints returned by Discovery."
                        if not is_discovered
                        else (
                            "Rate-limit testing was not enabled for this scan."
                            if rate_limit_selection == "not_enabled"
                            else "Endpoint does not match the rate-limit selection criteria."
                        )
                    )
                )
                if (
                    not is_selected
                    or (cancellation_event and cancellation_event.is_set())
                    or rate_limit_request_budget <= 0
                ):
                    continue
                rate_limit_tested_count += 1
                authenticated_headers = (
                    self.authentication_test.get_cached_authenticated_headers(target)
                )
                result = self.rate_limit_test.analyze(
                    target,
                    endpoint,
                    scan_mode=scan_mode,
                    cancellation_event=cancellation_event,
                    request_budget=rate_limit_request_budget,
                    headers=authenticated_headers,
                )
                endpoint["applicable_tests"] = list(
                    dict.fromkeys(
                        endpoint["applicable_tests"] + [RateLimitTest.TEST_MODULE]
                    )
                )
                endpoint["test_results"].append(result)
                if progress_callback:
                    progress_callback(
                        {
                            "stage": "Rate Limit Testing",
                            "status": "running",
                            "detail": (
                                f"Tested {rate_limit_tested_count} of "
                                f"{len(selected_rate_endpoints)} selected endpoint(s)."
                            ),
                        }
                    )
            if bola_testing:
                cached_headers = (
                    self.authentication_test.get_cached_authenticated_headers(target)
                )
                full_bola_contexts = []
                if progress_callback:
                    progress_callback(
                        {
                            "stage": "BOLA Testing",
                            "status": "running",
                            "detail": (
                                f"Collecting authenticated evidence from "
                                f"{len(selected_bola_endpoints)} selected endpoint(s)."
                            ),
                        }
                    )
                for _, endpoint, resource_route in ordered_bola_candidates:
                    identity = (
                        endpoint.get("origin") or self._endpoint_origin(endpoint, target),
                        str(endpoint.get("method") or "").upper(),
                        endpoint.get("path"),
                    )
                    is_selected = identity in selected_bola_endpoints
                    endpoint["bola_selected"] = is_selected
                    endpoint["bola_selection_reason"] = (
                        "Selected for authenticated BOLA evidence collection."
                        if is_selected
                        else "BOLA endpoint-group selection limit was reached."
                    )
                    if not is_selected:
                        continue

                    endpoint["applicable_tests"] = list(
                        dict.fromkeys(
                            endpoint["applicable_tests"]
                            + [EndpointSelector.BOLA_MODULE]
                        )
                    )
                    if BolaAnalyzer._response_evidence(endpoint) is None:
                        if (
                            scan_mode == "full"
                            and cancellation_event
                            and cancellation_event.is_set()
                        ):
                            endpoint["authenticated_session_check"] = {
                                "status": "skipped",
                                "request_attempted": False,
                                "reason": (
                                    "Scan cancelled before the authenticated BOLA "
                                    "baseline request."
                                ),
                                "evidence": None,
                            }
                            endpoint["shared_authentication"] = (
                                shared_session["discovery"]
                                if shared_session
                                else {}
                            )
                        elif cached_headers:
                            endpoint["authenticated_session_check"] = (
                                self.authentication_test.probe_authenticated_endpoint(
                                    target,
                                    endpoint,
                                    cached_headers,
                                )
                            )
                            endpoint["shared_authentication"] = (
                                shared_session["discovery"]
                                if shared_session
                                else {}
                            )
                        elif not any(
                            result.get("test_module") == self.TEST_MODULE
                            for result in endpoint["test_results"]
                        ):
                            reason = (
                                shared_session["reason"]
                                if shared_session
                                else "No authenticated session was established for this scan."
                            )
                            endpoint["authenticated_session_check"] = {
                                "status": "skipped",
                                "request_attempted": False,
                                "reason": reason,
                                "evidence": None,
                            }
                            endpoint["shared_authentication"] = (
                                shared_session["discovery"]
                                if shared_session
                                else {}
                            )

                    if (
                        scan_mode != "full"
                        and active_bola_enabled
                        and resource_route["is_collection"]
                        and active_bola_budget is not None
                        and not any(
                            result.get("active_bola_tests")
                            for result in endpoint["test_results"]
                        )
                    ):
                        endpoint["active_bola_tests"] = self.authentication_test._active_bola_test_results(
                            target=target,
                            collection_path=resource_route["collection_path"],
                            resource_type=resource_route["resource_type"],
                            route_templates=[
                                route
                                for route in active_bola_route_templates
                                if route["collection_path"]
                                == resource_route["collection_path"]
                            ],
                            responses={},
                            authenticated_evidence=(
                                BolaAnalyzer._response_evidence(endpoint)
                            ),
                            authenticated_headers=cached_headers,
                            budget_state=active_bola_budget,
                        )
                        endpoint["active_bola_candidate_cap_reached"] = any(
                            item.get("candidate_cap_exceeded")
                            for item in endpoint["active_bola_tests"]
                        )
                    elif (
                        scan_mode == "full"
                        and active_bola_enabled
                        and resource_route["is_collection"]
                    ):
                        preflight = self.authentication_test._active_bola_test_results(
                            target=target,
                            collection_path=resource_route["collection_path"],
                            resource_type=resource_route["resource_type"],
                            route_templates=[
                                route
                                for route in active_bola_route_templates
                                if route["collection_path"]
                                == resource_route["collection_path"]
                            ],
                            responses={},
                            authenticated_evidence=(
                                BolaAnalyzer._response_evidence(endpoint)
                            ),
                            authenticated_headers=cached_headers,
                            budget_state={"configured": 0, "used": 0},
                        )
                        candidate_results = [
                            item for item in preflight if item.get("route_template")
                        ]
                        baseline_status = (
                            candidate_results[0].get("baseline_status")
                            if candidate_results
                            else preflight[0].get("baseline_status")
                            if preflight
                            else "unavailable"
                        )
                        can_test_details = (
                            isinstance(cached_headers, dict)
                            and baseline_status in {"complete", "partial"}
                        )
                        endpoint["active_bola_candidate_count"] = len(
                            candidate_results
                        )
                        endpoint["active_bola_candidate_cap_reached"] = any(
                            item.get("candidate_cap_exceeded")
                            for item in candidate_results
                        )
                        endpoint["active_bola_expected_candidate_count"] = (
                            len(candidate_results) if can_test_details else 0
                        )
                        full_bola_contexts.append(
                            {
                                "endpoint": endpoint,
                                "resource_route": resource_route,
                                "preflight": preflight,
                                "candidate_results": candidate_results,
                                "can_test_details": can_test_details,
                            }
                        )

                if scan_mode == "full" and active_bola_enabled:
                    discovered_detail_candidates = sum(
                        len(context["candidate_results"])
                        for context in full_bola_contexts
                    )
                    expected_detail_requests = sum(
                        len(context["candidate_results"])
                        for context in full_bola_contexts
                        if context["can_test_details"]
                    )
                    request_budget = active_bola_budget["configured"]
                    if progress_callback:
                        progress_callback(
                            {
                                "stage": "BOLA Budget Preview",
                                "status": "completed",
                                "detail": (
                                    f"Active BOLA detail candidates: {discovered_detail_candidates}; "
                                    f"ready after baseline/authentication: {expected_detail_requests}; "
                                    f"detail request budget: {request_budget}; "
                                    f"potentially not tested due to budget: "
                                    f"{max(expected_detail_requests - request_budget, 0)}. "
                                    "Baseline requests are reported separately."
                                ),
                                "expected_detail_requests": expected_detail_requests,
                                "discovered_detail_candidates": discovered_detail_candidates,
                                "candidates_not_ready": (
                                    discovered_detail_candidates
                                    - expected_detail_requests
                                ),
                                "configured_detail_budget": request_budget,
                                "detail_budget_warning": (
                                    expected_detail_requests > request_budget
                                ),
                            }
                        )

                    detail_requests_sent = 0
                    candidate_offset = 0
                    while (
                        detail_requests_sent < request_budget
                        and not (cancellation_event and cancellation_event.is_set())
                    ):
                        round_has_candidate = False
                        for context in full_bola_contexts:
                            if (
                                detail_requests_sent >= request_budget
                                or cancellation_event
                                and cancellation_event.is_set()
                            ):
                                break
                            candidates = context["candidate_results"]
                            if (
                                not context["can_test_details"]
                                or candidate_offset >= len(candidates)
                            ):
                                continue
                            endpoint = context["endpoint"]
                            resource_route = context["resource_route"]
                            result = self.authentication_test._active_bola_test_results(
                                target=target,
                                collection_path=resource_route["collection_path"],
                                resource_type=resource_route["resource_type"],
                                route_templates=[
                                    route
                                    for route in active_bola_route_templates
                                    if route["collection_path"]
                                    == resource_route["collection_path"]
                                ],
                                responses={},
                                authenticated_evidence=(
                                    BolaAnalyzer._response_evidence(endpoint)
                                ),
                                authenticated_headers=cached_headers,
                                budget_state={"configured": 1, "used": 0},
                                candidate_offset=candidate_offset,
                                candidate_limit=1,
                                cancellation_event=cancellation_event,
                            )
                            if not result:
                                continue
                            path = result[0].get("path")
                            preflight = context["preflight"]
                            match_index = next(
                                (
                                    index
                                    for index, item in enumerate(preflight)
                                    if item.get("path") == path
                                    and item.get("route_template")
                                ),
                                None,
                            )
                            if match_index is not None:
                                preflight[match_index] = result[0]
                            if result[0].get("sent"):
                                detail_requests_sent += 1
                                active_bola_budget["used"] = detail_requests_sent
                            round_has_candidate = True
                            if progress_callback and result[0].get("sent"):
                                progress_callback(
                                    {
                                        "stage": "BOLA Testing",
                                        "status": "running",
                                        "detail": (
                                            f"Sent {detail_requests_sent} of "
                                            f"{request_budget} Active BOLA detail request(s)."
                                        ),
                                    }
                                )
                        candidate_offset += 1
                        if not round_has_candidate:
                            break

                    for context in full_bola_contexts:
                        endpoint = context["endpoint"]
                        active_tests = context["preflight"]
                        for item in active_tests:
                            if not item.get("sent") and cancellation_event and cancellation_event.is_set():
                                item["reason"] = (
                                    "Scan cancelled before the BOLA detail request was sent."
                                )
                                item["outcome"] = "not_attempted"
                            item["request_budget"] = {
                                "configured": request_budget,
                                "used": detail_requests_sent,
                                "remaining": max(
                                    request_budget - detail_requests_sent,
                                    0,
                                ),
                            }
                        endpoint["active_bola_tests"] = active_tests
                    active_bola_budget["expected"] = expected_detail_requests
                    active_bola_budget["not_tested_due_budget"] = max(
                        expected_detail_requests - detail_requests_sent,
                        0,
                    )
                elif scan_mode == "full" and bola_testing:
                    for _, endpoint, resource_route in ordered_bola_candidates:
                        if not endpoint.get("bola_selected"):
                            continue
                        if not resource_route["is_collection"]:
                            continue
                        if endpoint.get("active_bola_tests"):
                            continue
                        reason = (
                            "Active BOLA detail checks are limited to local loopback targets; "
                            "authenticated credentials do not override this guardrail."
                            if not self._is_local_target(target)
                            else "Active BOLA detail checks were not enabled for this scan."
                        )
                        endpoint["active_bola_tests"] = [
                            {
                                "test_type": "active_bola_detail",
                                "method": "GET",
                                "path": resource_route["collection_path"],
                                "selected": False,
                                "sent": False,
                                "response_received": False,
                                "outcome": "not_applicable",
                                "assessment": "inconclusive",
                                "execution_status": "skipped",
                                "finding_status": "not_applicable",
                                "coverage_status": "not_tested",
                                "reason": reason,
                                "request_budget": None,
                            }
                        ]
                bola_data = BolaAnalyzer(self.endpoint_selector).analyze(analyzed)
                if progress_callback:
                    active_test_count = sum(
                        len(endpoint.get("active_bola_tests", []))
                        + sum(
                            len(result.get("active_bola_tests", []))
                            for result in endpoint.get("test_results", [])
                        )
                        for endpoint in analyzed
                    )
                    progress_callback(
                        {
                            "stage": "BOLA Testing",
                            "status": "completed",
                            "detail": (
                                f"Produced {len(bola_data['assessments'])} passive assessment(s) "
                                f"and {active_test_count} "
                                "active detail-check record(s)."
                            ),
                        }
                    )
            else:
                bola_data = {"baselines": [], "assessments": []}
            endpoints_by_identity = {
                (
                    endpoint.get("origin") or self._endpoint_origin(endpoint, target),
                    str(endpoint.get("method") or "").upper(),
                    endpoint.get("path"),
                ): endpoint
                for endpoint in analyzed
            }
            for baseline in bola_data["baselines"]:
                target_origin = self._endpoint_origin({}, target)
                endpoint = endpoints_by_identity.get(
                    (
                        target_origin,
                        str(baseline.get("method") or "").upper(),
                        baseline.get("collection_endpoint"),
                    )
                )
                if endpoint is not None:
                    endpoint["bola_baseline"] = baseline
            for assessment in bola_data["assessments"]:
                target_origin = self._endpoint_origin({}, target)
                endpoint = endpoints_by_identity.get(
                    (
                        target_origin,
                        str(assessment.get("method") or "").upper(),
                        assessment.get("resource_endpoint"),
                    )
                )
                if endpoint is not None:
                    endpoint["bola_assessment"] = assessment
        finally:
            self.authentication_test.reset_scan_state()

        rate_limit_candidate_identities = {
            candidate[2] for candidate in rate_limit_candidates
        }
        bola_candidate_identities = {
            (
                endpoint.get("origin") or self._endpoint_origin(endpoint, target),
                str(endpoint.get("method") or "").upper(),
                endpoint.get("path"),
            )
            for _, endpoint, _ in ordered_bola_candidates
        }
        active_detail_requests_by_identity = {}
        for collection_endpoint in analyzed:
            active_records = list(
                collection_endpoint.get("active_bola_tests", []) or []
            )
            active_records.extend(
                item
                for result in collection_endpoint.get("test_results", [])
                if isinstance(result, dict)
                for item in result.get("active_bola_tests", []) or []
            )
            seen_request_ids = set()
            for item in active_records:
                if not isinstance(item, dict) or not item.get("sent"):
                    continue
                request_id = item.get("request_id")
                if request_id and request_id in seen_request_ids:
                    continue
                if request_id:
                    seen_request_ids.add(request_id)
                request_identity = item.get("request_identity")
                if not isinstance(request_identity, dict):
                    request_identity = {
                        "origin": item.get("origin")
                        or collection_endpoint.get("origin")
                        or self._endpoint_origin(collection_endpoint, target),
                        "method": item.get("method") or "GET",
                        "path": item.get("path") or "/",
                        "query": "",
                    }
                request_key = self._request_identity_key(request_identity)
                if request_key is not None:
                    active_detail_requests_by_identity.setdefault(
                        request_key, []
                    ).append(item)
        for endpoint in analyzed:
            identity = (
                endpoint.get("origin") or self._endpoint_origin(endpoint, target),
                str(endpoint.get("method") or "").upper(),
                endpoint.get("path"),
            )

            def module_state(status, reason, request_count=0, **extra):
                state = {
                    "status": status,
                    "reason": reason,
                    "request_count": request_count,
                    **extra,
                }
                state.setdefault(
                    "applicable",
                    bool(state.get("enabled", True))
                    and status != "not_applicable",
                )
                state.setdefault("coverage_status", status)
                state.setdefault(
                    "execution_status",
                    {
                        "tested": "completed",
                        "passive_only": "completed",
                        "not_tested": "skipped",
                        "not_applicable": "not_applicable",
                    }.get(status, "unknown"),
                )
                return state

            jwt_result = next(
                (
                    result
                    for result in endpoint.get("test_results", [])
                    if result.get("test_module") == self.TEST_MODULE
                ),
                None,
            )
            jwt_request_count = sum(
                1
                for case in (jwt_result or {}).get("test_cases", []) or []
                if case.get("request_attempted")
            )
            if not jwt_testing:
                jwt_state = module_state(
                    "not_tested",
                    "JWT / Authentication module was not enabled.",
                    enabled=False,
                )
            elif jwt_request_count:
                jwt_state = module_state(
                    "tested",
                    "JWT / Authentication request(s) were sent.",
                    jwt_request_count,
                    enabled=True,
                    eligible=True,
                    selected=True,
                    execution_status=(
                        "error"
                        if any(
                            case.get("execution_status") == "error"
                            or case.get("status") == "error"
                            for case in (jwt_result or {}).get("test_cases", []) or []
                        )
                        else "completed"
                    ),
                )
            elif selection_mode == "explicit_allowlist" and identity not in eligible_identities:
                jwt_state = module_state(
                    "not_tested",
                    "Endpoint is outside the explicitly configured JWT allowlist.",
                    enabled=True,
                    applicable=False,
                    eligible=False,
                    selected=False,
                )
            elif identity in eligible_identities:
                jwt_state = module_state(
                    "not_tested",
                    endpoint.get("jwt_selection_reason")
                    or (jwt_result or {}).get("reason")
                    or "JWT test request was not sent.",
                    enabled=True,
                    eligible=True,
                    selected=identity in selected_reasons,
                )
            else:
                jwt_state = module_state(
                    "not_applicable",
                    endpoint.get("jwt_selection_reason")
                    or "Endpoint did not meet JWT protected-resource criteria.",
                    enabled=True,
                    eligible=False,
                    selected=False,
                )

            rate_result = next(
                (
                    result
                    for result in endpoint.get("test_results", [])
                    if result.get("test_module") == RateLimitTest.TEST_MODULE
                ),
                None,
            )
            rate_case = (
                ((rate_result or {}).get("test_cases") or [{}])[0]
                if isinstance((rate_result or {}).get("test_cases"), list)
                else {}
            )
            rate_request_count = rate_case.get("request_count", 0)
            rate_request_attempted = bool(
                rate_case.get("request_attempted") or rate_request_count
            )
            if not rate_limit_testing:
                rate_state = module_state(
                    "not_tested",
                    "Rate Limit module was not enabled.",
                    enabled=False,
                )
            elif rate_request_attempted:
                rate_state = module_state(
                    "tested",
                    (rate_result or {}).get("reason")
                    or "Rate Limit request(s) were sent.",
                    rate_request_count,
                    enabled=True,
                    eligible=True,
                    selected=True,
                    execution_status=rate_case.get("execution_status")
                    or "completed",
                )
            elif identity in rate_limit_candidate_identities:
                rate_state = module_state(
                    "not_tested",
                    endpoint.get("rate_limit_selection_reason")
                    or (rate_result or {}).get("reason")
                    or "Rate Limit request was not sent.",
                    enabled=True,
                    eligible=identity in selected_rate_identities,
                    selected=identity in selected_rate_identities,
                )
            else:
                rate_state = module_state(
                    "not_applicable",
                    endpoint.get("rate_limit_selection_reason")
                    or "Endpoint does not match Rate Limit applicability criteria.",
                    enabled=True,
                )

            active_tests = list(endpoint.get("active_bola_tests", []) or [])
            top_level_request_ids = {
                item.get("request_id")
                for item in active_tests
                if isinstance(item, dict) and item.get("request_id")
            }
            for result in endpoint.get("test_results", []):
                for item in result.get("active_bola_tests", []) or []:
                    if not isinstance(item, dict):
                        continue
                    if (
                        item.get("request_id")
                        and item.get("request_id") in top_level_request_ids
                    ):
                        continue
                    active_tests.append(item)
            endpoint_request_identity = self._request_identity(endpoint, target)
            endpoint_request_key = self._request_identity_key(
                endpoint_request_identity
            )
            detail_requests = active_detail_requests_by_identity.get(
                endpoint_request_key, []
            )
            baseline_request = None
            if (
                identity in bola_candidate_identities
                and identity[1] == "GET"
                and BolaAnalyzer._authenticated_request_attempted(endpoint)
            ):
                baseline_request = {
                    "request_id": BolaAnalyzer._authenticated_request_id(endpoint),
                    "request_identity": endpoint_request_identity,
                    "request_type": "baseline",
                    "sent": True,
                }
            baseline_request_count = int(baseline_request is not None)
            active_request_count = len(detail_requests)
            bola_request_count = active_request_count + baseline_request_count
            active_not_applicable = next(
                (
                    item
                    for item in active_tests
                    if item.get("outcome") == "not_applicable"
                    or (
                        not item.get("route_template")
                        and any(
                            marker in str(item.get("reason", "")).lower()
                            for marker in (
                                "no identifiers were observed",
                                "no discovered detail-route template",
                            )
                        )
                    )
                ),
                None,
            )
            bola_candidate_cap_reached = bool(
                endpoint.get("active_bola_candidate_cap_reached")
                or any(
                    item.get("candidate_cap_exceeded")
                    for item in active_tests
                )
            )
            if not bola_testing:
                bola_state = module_state(
                    "not_tested",
                    "BOLA module was not enabled.",
                    enabled=False,
                )
            elif bola_request_count:
                attributed_requests = (
                    ([baseline_request] if baseline_request else [])
                    + [
                        {
                            "request_id": item.get("request_id"),
                            "request_identity": item.get("request_identity"),
                            "request_type": "detail",
                            "sent": True,
                        }
                        for item in detail_requests
                    ]
                )
                bola_state = module_state(
                    "tested",
                    "BOLA baseline/detail request(s) were sent to this exact endpoint identity.",
                    bola_request_count,
                    enabled=True,
                    eligible=True,
                    selected=True,
                    requests=attributed_requests,
                    active_status="tested" if active_request_count else "not_tested",
                    execution_status=(
                        "error"
                        if any(
                            item.get("execution_status") == "error"
                            for item in detail_requests
                        )
                        or (
                            endpoint.get("authenticated_session_check") or {}
                        ).get("status")
                        == "error"
                        else "completed"
                    ),
                    candidate_cap_reached=bola_candidate_cap_reached,
                    candidate_cap_unenumerated_minimum=(
                        1 if bola_candidate_cap_reached else 0
                    ),
                )
            elif identity not in bola_candidate_identities:
                method = identity[1]
                if method != "GET":
                    reason = "BOLA analysis applies to discovered GET endpoints only."
                elif endpoint.get("jwt_path_error"):
                    reason = endpoint.get("jwt_path_error")
                else:
                    reason = (
                        "Endpoint path does not match a supported BOLA resource type."
                    )
                bola_state = module_state(
                    "not_applicable",
                    reason,
                    enabled=True,
                    eligible=False,
                    selected=False,
                )
            elif not endpoint.get("bola_selected"):
                bola_state = module_state(
                    "not_tested",
                    endpoint.get("bola_selection_reason")
                    or "BOLA endpoint was not selected for this scan mode.",
                    enabled=True,
                    eligible=False,
                    selected=False,
                )
            else:
                bola_state = module_state(
                    "passive_only",
                    (
                        active_not_applicable.get("reason")
                        if active_not_applicable
                        else "BOLA analysis used collected evidence only; no BOLA request was sent."
                    ),
                    enabled=True,
                    eligible=identity in selected_bola_endpoints,
                    selected=identity in selected_bola_endpoints,
                    active_status=(
                        "not_applicable"
                        if active_not_applicable
                        else "not_tested"
                    ),
                    active_reason=(
                        active_not_applicable.get("reason")
                        if active_not_applicable
                        else None
                    ),
                    execution_status=(
                        "error"
                        if any(
                            item.get("execution_status") == "error"
                            for item in active_tests
                        )
                        or (endpoint.get("authenticated_session_check") or {}).get(
                            "status"
                        )
                        == "error"
                        else "completed"
                    ),
                    candidate_cap_reached=bola_candidate_cap_reached,
                    candidate_cap_unenumerated_minimum=(
                        1 if bola_candidate_cap_reached else 0
                    ),
                )

            endpoint["module_assessments"] = {
                "jwt_authentication": jwt_state,
                "bola": bola_state,
                "rate_limit": rate_state,
            }
        return analyzed
