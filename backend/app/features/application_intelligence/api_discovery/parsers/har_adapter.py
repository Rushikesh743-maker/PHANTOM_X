import json
from typing import Union, Dict, Any, List, Optional
from urllib.parse import urlparse

from shared.enums.common import (
    HttpMethod,
    EndpointRiskLevel,
    DiscoverySource,
    SpecType,
)
from shared.contracts.models import EndpointParameter
from app.features.application_intelligence.api_discovery.parsers.base_parser import (
    BaseApiParser,
    sanitize_raw_metadata,
)
from app.features.application_intelligence.api_discovery.normalization.url_normalizer import (
    UrlNormalizer,
)
from app.features.application_intelligence.api_discovery.normalization.parameter_extractor import (
    ParameterExtractor,
)
from app.features.application_intelligence.api_discovery.schemas.discovery_result import (
    DiscoveredEndpointDraft,
    SpecificationParseResult,
)

# Robust import of existing HarTrafficParser from security-engine
try:
    from traffic.har_parser import HarTrafficParser, ParsedHarEntry
except ImportError:
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent.parent.parent.parent.parent
    sys.path.insert(0, str(root / "security-engine"))
    from traffic.har_parser import HarTrafficParser, ParsedHarEntry

SUPPORTED_HAR_METHODS = {
    "GET": HttpMethod.GET,
    "POST": HttpMethod.POST,
    "PUT": HttpMethod.PUT,
    "DELETE": HttpMethod.DELETE,
    "PATCH": HttpMethod.PATCH,
    "HEAD": HttpMethod.HEAD,
    "OPTIONS": HttpMethod.OPTIONS,
}


class HarAdapter(BaseApiParser):
    """Adapter wrapping HarTrafficParser to produce unified DiscoveredEndpointDraft results."""

    def can_parse(self, content: Union[str, bytes, Dict[str, Any]]) -> bool:
        """Determines if content represents an HTTP Archive (.har) structure."""
        try:
            doc = self.load_document(content)
            return "log" in doc and "entries" in doc["log"]
        except Exception:
            return False

    def parse(self, content: Union[str, bytes, Dict[str, Any]]) -> SpecificationParseResult:
        """Parses HAR content and aggregates observed HTTP transactions into endpoints."""
        doc = self.load_document(content)

        log = doc.get("log", {})
        if not log or not isinstance(log, dict) or "entries" not in log:
            raise ValueError("Invalid HAR structure: missing root 'log' or 'entries' array.")

        har_str = json.dumps(doc)
        entries: List[ParsedHarEntry] = HarTrafficParser.parse_har_content(har_str)

        if not entries:
            # Check if there were entries in raw log that HarTrafficParser skipped
            raw_entries = log.get("entries", [])
            if not raw_entries:
                return SpecificationParseResult(
                    spec_type=SpecType.HAR.value,
                    title="HAR Traffic Export",
                    version="1.2",
                    endpoints=[],
                    errors=["HAR log contains no entries."],
                    raw_metadata={},
                )
            raise ValueError("Failed to parse HAR entries.")

        creator = log.get("creator", {})
        title = f"HAR Traffic ({creator.get('name', 'Export')})"
        version = str(log.get("version", "1.2"))

        # Group entries by (method, normalized_path) to aggregate multiple requests into unified endpoints
        grouped: Dict[tuple, Dict[str, Any]] = {}
        errors: List[str] = []

        for e in entries:
            try:
                method_str = e.method.upper().strip()
                method_enum = SUPPORTED_HAR_METHODS.get(method_str, HttpMethod.GET)

                raw_url = e.url
                parsed_url = urlparse(raw_url)
                raw_path = parsed_url.path or "/"

                normalized_path = UrlNormalizer.normalize(raw_path)
                group_key = (method_enum, normalized_path)

                # Query parameters
                query_params = ParameterExtractor.extract_from_query_string(raw_url)
                # Header parameters (sanitized)
                header_params = ParameterExtractor.extract_from_headers(e.request_headers)
                # Path template parameters
                path_params = ParameterExtractor.extract_from_path(normalized_path)

                all_params = ParameterExtractor.merge_parameters(path_params, query_params, header_params)

                # Check authentication presence
                req_headers_lower = {k.lower(): v for k, v in e.request_headers.items()}
                has_auth = any(
                    h in req_headers_lower
                    for h in ("authorization", "cookie", "x-api-key", "token", "proxy-authorization")
                )

                # Try to parse request body schema
                req_schema = {}
                if e.request_body and e.request_body.strip().startswith(("{", "[")):
                    try:
                        parsed_body = json.loads(e.request_body)
                        if isinstance(parsed_body, dict):
                            req_schema = {"type": "object", "properties": {k: {"type": "string"} for k in parsed_body.keys()}}
                    except Exception:
                        pass

                # Try to parse response body schema
                resp_schema = {}
                if e.response_body and e.response_body.strip().startswith(("{", "[")):
                    try:
                        parsed_resp = json.loads(e.response_body)
                        if isinstance(parsed_resp, dict):
                            resp_schema = {"type": "object", "properties": {k: {"type": "string"} for k in parsed_resp.keys()}}
                    except Exception:
                        pass

                if group_key not in grouped:
                    grouped[group_key] = {
                        "method": method_enum,
                        "original_path": raw_path,
                        "normalized_path": normalized_path,
                        "parameters": all_params,
                        "request_schema": req_schema,
                        "response_schema": resp_schema,
                        "response_codes": {e.status} if e.status > 0 else set(),
                        "auth_required": has_auth,
                        "occurrences": 1,
                        "content_types": {e.response_headers.get("content-type", "application/json")},
                    }
                else:
                    g = grouped[group_key]
                    g["occurrences"] += 1
                    if e.status > 0:
                        g["response_codes"].add(e.status)
                    if has_auth:
                        g["auth_required"] = True
                    if not g["request_schema"] and req_schema:
                        g["request_schema"] = req_schema
                    if not g["response_schema"] and resp_schema:
                        g["response_schema"] = resp_schema
                    g["parameters"] = ParameterExtractor.merge_parameters(g["parameters"], all_params)
                    if "content-type" in e.response_headers:
                        g["content_types"].add(e.response_headers["content-type"])
            except Exception as ex:
                errors.append(f"Failed to process HAR entry {e.method} {e.url}: {ex}")

        endpoints: List[DiscoveredEndpointDraft] = []
        for g in grouped.values():
            resp_codes = sorted(list(g["response_codes"])) or [200]
            raw_meta = {
                "observed_occurrences": g["occurrences"],
                "content_types": list(g["content_types"]),
            }

            endpoints.append(
                DiscoveredEndpointDraft(
                    method=g["method"],
                    original_path=g["original_path"],
                    normalized_path=g["normalized_path"],
                    parameters=g["parameters"],
                    request_schema=g["request_schema"],
                    response_schema=g["response_schema"],
                    response_codes=resp_codes,
                    auth_required=g["auth_required"],
                    risk_level=EndpointRiskLevel.UNASSESSED,
                    discovery_source=DiscoverySource.HAR_IMPORT.value,
                    confidence_score=0.8,
                    raw_metadata=sanitize_raw_metadata(raw_meta),
                )
            )

        return SpecificationParseResult(
            spec_type=SpecType.HAR.value,
            title=title,
            version=version,
            endpoints=endpoints,
            errors=errors,
            raw_metadata=sanitize_raw_metadata(creator),
        )

