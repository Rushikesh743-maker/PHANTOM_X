import json
from typing import Union, Dict, Any, List, Optional, Set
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
    MAX_RECURSION_DEPTH,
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

SUPPORTED_HTTP_METHODS = {
    "get": HttpMethod.GET,
    "post": HttpMethod.POST,
    "put": HttpMethod.PUT,
    "delete": HttpMethod.DELETE,
    "patch": HttpMethod.PATCH,
    "head": HttpMethod.HEAD,
    "options": HttpMethod.OPTIONS,
}


class OpenApiParser(BaseApiParser):
    """Authoritative parser for OpenAPI 2.0 (Swagger), 3.0.x, and 3.1.x specifications."""

    def can_parse(self, content: Union[str, bytes, Dict[str, Any]]) -> bool:
        """Determines if content represents an OpenAPI or Swagger document."""
        try:
            doc = self.load_document(content)
            return "openapi" in doc or "swagger" in doc
        except Exception:
            return False

    def parse(self, content: Union[str, bytes, Dict[str, Any]]) -> SpecificationParseResult:
        """Parses an OpenAPI / Swagger document into a unified SpecificationParseResult."""
        doc = self.load_document(content)

        # Detect specification version
        version: Optional[str] = None
        spec_type = SpecType.OPENAPI_V3.value

        if "openapi" in doc:
            version = str(doc["openapi"]).strip()
            if not (version.startswith("3.0") or version.startswith("3.1")):
                raise ValueError(f"Unsupported OpenAPI version '{version}'. Supported: 3.0.x, 3.1.x.")
            spec_type = SpecType.OPENAPI_V3.value
        elif "swagger" in doc:
            version = str(doc["swagger"]).strip()
            if not version.startswith("2."):
                raise ValueError(f"Unsupported Swagger version '{version}'. Supported: 2.0.")
            spec_type = SpecType.OPENAPI_V2.value
        else:
            raise ValueError("Document is not a valid OpenAPI or Swagger specification (missing 'openapi' or 'swagger' key).")

        info = doc.get("info", {})
        title = info.get("title", "Untitled API")
        api_version = info.get("version", version)

        paths = doc.get("paths", {})
        if not paths or not isinstance(paths, dict):
            return SpecificationParseResult(
                spec_type=spec_type,
                title=title,
                version=api_version,
                endpoints=[],
                errors=["Specification contains no paths or empty paths object."],
                raw_metadata=sanitize_raw_metadata(info),
            )

        root_security = doc.get("security", [])
        has_root_security = isinstance(root_security, list) and len(root_security) > 0

        endpoints: List[DiscoveredEndpointDraft] = []
        errors: List[str] = []

        for raw_path, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue

            # Resolve $ref on path item itself if present
            resolved_path_item = path_item
            if "$ref" in path_item:
                resolved = self._resolve_ref(path_item, doc, set(), 0)
                if isinstance(resolved, dict):
                    resolved_path_item = resolved

            path_params_raw = resolved_path_item.get("parameters", [])

            for method_str, method_enum in SUPPORTED_HTTP_METHODS.items():
                if method_str not in resolved_path_item:
                    continue

                operation = resolved_path_item[method_str]
                if not isinstance(operation, dict):
                    continue

                try:
                    endpoint_draft = self._parse_operation(
                        raw_path=raw_path,
                        method_enum=method_enum,
                        operation=operation,
                        path_params_raw=path_params_raw,
                        doc=doc,
                        has_root_security=has_root_security,
                        spec_type=spec_type,
                    )
                    endpoints.append(endpoint_draft)
                except Exception as e:
                    errors.append(f"Failed to parse operation {method_str.upper()} {raw_path}: {e}")

        return SpecificationParseResult(
            spec_type=spec_type,
            title=title,
            version=api_version,
            endpoints=endpoints,
            errors=errors,
            raw_metadata=sanitize_raw_metadata(info),
        )

    def _parse_operation(
        self,
        raw_path: str,
        method_enum: HttpMethod,
        operation: Dict[str, Any],
        path_params_raw: List[Any],
        doc: Dict[str, Any],
        has_root_security: bool,
        spec_type: str,
    ) -> DiscoveredEndpointDraft:
        """Parses a single HTTP operation on a path into a DiscoveredEndpointDraft."""
        normalized_path = UrlNormalizer.normalize(raw_path)

        # 1. Combine path-level and operation-level parameters
        op_params_raw = operation.get("parameters", [])
        combined_params_raw = []
        if isinstance(path_params_raw, list):
            combined_params_raw.extend(path_params_raw)
        if isinstance(op_params_raw, list):
            combined_params_raw.extend(op_params_raw)

        extracted_params: List[EndpointParameter] = []
        request_schema: Dict[str, Any] = {}

        for p_raw in combined_params_raw:
            p = self._resolve_ref(p_raw, doc, set(), 0)
            if not isinstance(p, dict):
                continue

            location = p.get("in", "query")
            name = p.get("name", "")
            if not name:
                continue

            # Swagger 2.0 body parameter
            if location == "body" and spec_type == SpecType.OPENAPI_V2.value:
                request_schema = p.get("schema", {})
                continue

            # Extract schema type
            param_type = "string"
            if "type" in p:
                param_type = str(p["type"])
            elif "schema" in p and isinstance(p["schema"], dict):
                schema_resolved = p["schema"]
                param_type = str(schema_resolved.get("type", "string"))

            required = bool(p.get("required", location == "path"))
            example = p.get("example", None)

            extracted_params.append(
                EndpointParameter(
                    name=name,
                    location=location,
                    param_type=param_type,
                    required=required,
                    example=example,
                )
            )

        # Ensure parameters declared in the path template are captured
        path_template_params = ParameterExtractor.extract_from_path(raw_path)
        all_params = ParameterExtractor.merge_parameters(extracted_params, path_template_params)

        # 2. OpenAPI 3.x request body
        if spec_type == SpecType.OPENAPI_V3.value and "requestBody" in operation:
            raw_req_body = operation["requestBody"]
            if isinstance(raw_req_body, dict) and "$ref" in raw_req_body:
                resolved_rb = self._resolve_ref(raw_req_body, doc, set(), 0)
                if isinstance(resolved_rb, dict):
                    raw_req_body = resolved_rb

            if isinstance(raw_req_body, dict):
                content = raw_req_body.get("content", {})
                if isinstance(content, dict) and content:
                    media_type = content.get("application/json") or next(iter(content.values()), {})
                    if isinstance(media_type, dict) and "schema" in media_type:
                        request_schema = self._resolve_ref(media_type["schema"], doc, set(), 0)

        # 3. Response schemas and status codes
        response_codes: List[int] = []
        response_schema: Dict[str, Any] = {}
        responses = operation.get("responses", {})

        if isinstance(responses, dict):
            for code_key, resp_obj in responses.items():
                if str(code_key).isdigit():
                    response_codes.append(int(code_key))

                # Extract schema for primary success response
                if str(code_key) in ("200", "201", "default") and not response_schema:
                    raw_resp = resp_obj
                    if isinstance(raw_resp, dict) and "$ref" in raw_resp:
                        resolved_r = self._resolve_ref(raw_resp, doc, set(), 0)
                        if isinstance(resolved_r, dict):
                            raw_resp = resolved_r

                    if isinstance(raw_resp, dict):
                        if spec_type == SpecType.OPENAPI_V2.value and "schema" in raw_resp:
                            response_schema = self._resolve_ref(raw_resp["schema"], doc, set(), 0)
                        elif spec_type == SpecType.OPENAPI_V3.value and "content" in raw_resp:
                            content = raw_resp.get("content", {})
                            if isinstance(content, dict) and content:
                                media_type = content.get("application/json") or next(iter(content.values()), {})
                                if isinstance(media_type, dict) and "schema" in media_type:
                                    response_schema = self._resolve_ref(media_type["schema"], doc, set(), 0)

        if not response_codes:
            response_codes = [200]
        response_codes.sort()

        # 4. Security / Authentication requirement
        # Operation security overrides root security. Empty list means public endpoint.
        auth_required = has_root_security
        if "security" in operation:
            op_sec = operation["security"]
            if isinstance(op_sec, list):
                auth_required = len(op_sec) > 0

        # 5. Metadata
        raw_meta = {
            "operationId": operation.get("operationId"),
            "summary": operation.get("summary"),
            "description": operation.get("description"),
            "tags": operation.get("tags", []),
            "deprecated": operation.get("deprecated", False),
        }
        # Filter None values
        raw_meta = {k: v for k, v in raw_meta.items() if v is not None}

        return DiscoveredEndpointDraft(
            method=method_enum,
            original_path=raw_path,
            normalized_path=normalized_path,
            parameters=all_params,
            request_schema=request_schema if isinstance(request_schema, dict) else {},
            response_schema=response_schema if isinstance(response_schema, dict) else {},
            response_codes=response_codes,
            auth_required=auth_required,
            risk_level=EndpointRiskLevel.UNASSESSED,
            discovery_source=DiscoverySource.OPENAPI_SPEC.value,
            confidence_score=1.0,
            raw_metadata=sanitize_raw_metadata(raw_meta),
        )

    def _resolve_ref(
        self,
        node: Any,
        root_doc: Dict[str, Any],
        visited: Set[str],
        depth: int,
    ) -> Any:
        """Resolves JSON references ($ref) safely without uncontrolled recursion or external requests."""
        if depth > MAX_RECURSION_DEPTH or not isinstance(node, dict):
            return node

        if "$ref" not in node:
            # Recursively resolve any child dicts or lists
            resolved_dict = {}
            for k, v in node.items():
                if isinstance(v, dict):
                    resolved_dict[k] = self._resolve_ref(v, root_doc, visited, depth + 1)
                elif isinstance(v, list):
                    resolved_dict[k] = [
                        self._resolve_ref(item, root_doc, visited, depth + 1)
                        if isinstance(item, dict) else item
                        for item in v
                    ]
                else:
                    resolved_dict[k] = v
            return resolved_dict

        ref: str = str(node["$ref"])

        # Cycle detection
        if ref in visited:
            return {"$ref": ref, "circular": True}

        # Guard against external references (remote URL or file path)
        if not ref.startswith("#"):
            return {"$ref": ref, "external": True}

        # Resolve internal pointer e.g. #/components/schemas/Pet
        parts = [p.replace("~1", "/").replace("~0", "~") for p in ref.lstrip("#/").split("/") if p]
        curr: Any = root_doc
        for part in parts:
            if isinstance(curr, dict) and part in curr:
                curr = curr[part]
            else:
                return node  # Unresolvable pointer, return intact

        new_visited = set(visited)
        new_visited.add(ref)
        return self._resolve_ref(curr, root_doc, new_visited, depth + 1)
