import json
from typing import Union, Dict, Any, List, Optional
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

SUPPORTED_POSTMAN_METHODS = {
    "GET": HttpMethod.GET,
    "POST": HttpMethod.POST,
    "PUT": HttpMethod.PUT,
    "DELETE": HttpMethod.DELETE,
    "PATCH": HttpMethod.PATCH,
    "HEAD": HttpMethod.HEAD,
    "OPTIONS": HttpMethod.OPTIONS,
}


class PostmanParser(BaseApiParser):
    """Parses Postman Collection v2.0 and v2.1 files into normalized endpoint definitions."""

    def can_parse(self, content: Union[str, bytes, Dict[str, Any]]) -> bool:
        """Determines if content represents a Postman collection."""
        try:
            doc = self.load_document(content)
            info = doc.get("info", {})
            schema = str(info.get("schema", ""))
            return "schema.getpostman.com" in schema or ("item" in doc and "info" in doc)
        except Exception:
            return False

    def parse(self, content: Union[str, bytes, Dict[str, Any]]) -> SpecificationParseResult:
        """Parses a Postman Collection into a unified SpecificationParseResult."""
        doc = self.load_document(content)

        info = doc.get("info", {})
        if not info or not isinstance(info, dict):
            raise ValueError("Invalid Postman Collection: missing 'info' metadata object.")

        schema_url = str(info.get("schema", ""))
        title = info.get("name", "Postman Collection")
        version = "2.1.0" if "v2.1.0" in schema_url else ("2.0.0" if "v2.0.0" in schema_url else "2.1.0")

        # Check collection-level authentication
        collection_auth = doc.get("auth", {})
        has_collection_auth = bool(collection_auth and collection_auth.get("type") != "noauth")

        items = doc.get("item", [])
        if not items or not isinstance(items, list):
            return SpecificationParseResult(
                spec_type=SpecType.POSTMAN.value,
                title=title,
                version=version,
                endpoints=[],
                errors=["Postman collection contains no items."],
                raw_metadata=sanitize_raw_metadata(info),
            )

        endpoints: List[DiscoveredEndpointDraft] = []
        errors: List[str] = []

        self._traverse_items(
            items=items,
            folder_hierarchy=[],
            has_parent_auth=has_collection_auth,
            endpoints=endpoints,
            errors=errors,
        )

        return SpecificationParseResult(
            spec_type=SpecType.POSTMAN.value,
            title=title,
            version=version,
            endpoints=endpoints,
            errors=errors,
            raw_metadata=sanitize_raw_metadata(info),
        )

    def _traverse_items(
        self,
        items: List[Any],
        folder_hierarchy: List[str],
        has_parent_auth: bool,
        endpoints: List[DiscoveredEndpointDraft],
        errors: List[str],
    ) -> None:
        """Recursively traverses folders and requests within a Postman Collection."""
        for item in items:
            if not isinstance(item, dict):
                continue

            item_name = item.get("name", "Unnamed Item")

            # Check if this is a subfolder containing more items
            if "item" in item and isinstance(item["item"], list):
                sub_auth = item.get("auth", {})
                folder_has_auth = has_parent_auth
                if sub_auth and isinstance(sub_auth, dict):
                    folder_has_auth = sub_auth.get("type") != "noauth"

                self._traverse_items(
                    items=item["item"],
                    folder_hierarchy=folder_hierarchy + [item_name],
                    has_parent_auth=folder_has_auth,
                    endpoints=endpoints,
                    errors=errors,
                )
                continue

            # Check if this item is a request
            if "request" in item:
                try:
                    endpoint_draft = self._parse_request_item(
                        item=item,
                        folder_hierarchy=folder_hierarchy,
                        has_parent_auth=has_parent_auth,
                    )
                    if endpoint_draft:
                        endpoints.append(endpoint_draft)
                except Exception as e:
                    errors.append(f"Failed to parse Postman request '{item_name}': {e}")

    def _parse_request_item(
        self,
        item: Dict[str, Any],
        folder_hierarchy: List[str],
        has_parent_auth: bool,
    ) -> Optional[DiscoveredEndpointDraft]:
        """Parses an individual Postman request item into a DiscoveredEndpointDraft."""
        req = item["request"]
        item_name = item.get("name", "")

        # Method
        raw_method = "GET"
        if isinstance(req, dict):
            raw_method = str(req.get("method", "GET")).upper().strip()
        method_enum = SUPPORTED_POSTMAN_METHODS.get(raw_method, HttpMethod.GET)

        # URL resolution
        url_obj = req.get("url", "") if isinstance(req, dict) else str(req)
        raw_path, query_params, path_vars = self._extract_url_components(url_obj)

        if not raw_path or raw_path == "/":
            raw_path = "/"

        normalized_path = UrlNormalizer.normalize(raw_path)

        # Header extraction & sanitization
        header_params: List[EndpointParameter] = []
        if isinstance(req, dict):
            raw_headers = req.get("header", [])
            if isinstance(raw_headers, list):
                header_dict = {}
                for h in raw_headers:
                    if isinstance(h, dict) and "key" in h:
                        header_dict[str(h["key"])] = h.get("value", "")
                header_params = ParameterExtractor.extract_from_headers(header_dict)

        # Path parameters declared in template
        path_template_params = ParameterExtractor.extract_from_path(raw_path)

        # Combine all extracted parameters
        all_params = ParameterExtractor.merge_parameters(
            path_vars,
            path_template_params,
            query_params,
            header_params,
        )

        # Request body
        request_schema: Dict[str, Any] = {}
        if isinstance(req, dict) and "body" in req:
            body = req["body"]
            if isinstance(body, dict):
                mode = body.get("mode")
                if mode == "raw":
                    raw_text = body.get("raw", "")
                    if raw_text and isinstance(raw_text, str):
                        try:
                            parsed_body = json.loads(raw_text)
                            if isinstance(parsed_body, dict):
                                request_schema = {"type": "object", "properties": {k: {"type": "string"} for k in parsed_body.keys()}}
                        except Exception:
                            request_schema = {"type": "string", "example": "[RAW_DATA]"}
                elif mode in ("formdata", "urlencoded"):
                    form_items = body.get(mode, [])
                    if isinstance(form_items, list):
                        props = {}
                        for f in form_items:
                            if isinstance(f, dict) and "key" in f:
                                props[str(f["key"])] = {"type": "string"}
                        request_schema = {"type": "object", "properties": props}

        # Response examples
        response_codes: List[int] = []
        response_schema: Dict[str, Any] = {}
        examples = item.get("response", [])
        if isinstance(examples, list):
            for resp in examples:
                if isinstance(resp, dict):
                    code = resp.get("code")
                    if isinstance(code, int):
                        response_codes.append(code)
                    raw_resp_body = resp.get("body", "")
                    if raw_resp_body and not response_schema:
                        try:
                            parsed_resp = json.loads(raw_resp_body)
                            if isinstance(parsed_resp, dict):
                                response_schema = {"type": "object", "properties": {k: {"type": "string"} for k in parsed_resp.keys()}}
                        except Exception:
                            pass

        if not response_codes:
            response_codes = [200]
        response_codes.sort()

        # Auth calculation
        req_auth = req.get("auth", {}) if isinstance(req, dict) else {}
        auth_required = has_parent_auth
        if req_auth and isinstance(req_auth, dict):
            auth_required = req_auth.get("type") != "noauth"

        raw_meta = {
            "name": item_name,
            "folder_hierarchy": folder_hierarchy,
            "description": req.get("description") if isinstance(req, dict) else None,
        }
        raw_meta = {k: v for k, v in raw_meta.items() if v is not None}

        return DiscoveredEndpointDraft(
            method=method_enum,
            original_path=raw_path,
            normalized_path=normalized_path,
            parameters=all_params,
            request_schema=request_schema,
            response_schema=response_schema,
            response_codes=response_codes,
            auth_required=auth_required,
            risk_level=EndpointRiskLevel.UNASSESSED,
            discovery_source=DiscoverySource.POSTMAN_COLLECTION.value,
            confidence_score=0.9,
            raw_metadata=sanitize_raw_metadata(raw_meta),
        )

    def _extract_url_components(
        self,
        url_obj: Union[str, Dict[str, Any]],
    ) -> tuple[str, List[EndpointParameter], List[EndpointParameter]]:
        """Extracts the raw path, query parameters, and path variables from a Postman URL."""
        raw_path = "/"
        query_params: List[EndpointParameter] = []
        path_vars: List[EndpointParameter] = []

        if isinstance(url_obj, str):
            raw_path = url_obj
            query_params = ParameterExtractor.extract_from_query_string(url_obj)
        elif isinstance(url_obj, dict):
            # Extract path
            path_segments = url_obj.get("path", [])
            if isinstance(path_segments, list) and path_segments:
                path_parts = []
                for seg in path_segments:
                    seg_str = str(seg).strip()
                    # Convert :param to {param}
                    if seg_str.startswith(":"):
                        seg_str = f"{{{seg_str[1:]}}}"
                    path_parts.append(seg_str)
                raw_path = "/" + "/".join(path_parts)
            elif "raw" in url_obj:
                raw_path = str(url_obj["raw"])

            # Extract query parameters
            raw_query = url_obj.get("query", [])
            if isinstance(raw_query, list):
                for q in raw_query:
                    if isinstance(q, dict) and "key" in q:
                        k = str(q["key"])
                        v = q.get("value")
                        query_params.extend(ParameterExtractor.extract_from_query_string(f"?{k}={v or ''}"))
            elif "raw" in url_obj and "?" in str(url_obj["raw"]):
                query_params = ParameterExtractor.extract_from_query_string(str(url_obj["raw"]))

            # Extract variable declarations
            raw_variables = url_obj.get("variable", [])
            if isinstance(raw_variables, list):
                for v in raw_variables:
                    if isinstance(v, dict) and "key" in v:
                        v_key = str(v["key"]).strip().lstrip(":")
                        path_vars.append(
                            EndpointParameter(
                                name=v_key,
                                location="path",
                                param_type="string",
                                required=True,
                                example=v.get("value"),
                            )
                        )

        # Convert remaining :var to {var} in raw_path
        raw_path = raw_path.split("?")[0].split("#")[0]
        # Clean leading {{host}} or {{baseUrl}}
        if raw_path.startswith("{{") and "}}" in raw_path:
            raw_path = raw_path[raw_path.find("}}") + 2:]
        if not raw_path.startswith("/"):
            raw_path = "/" + raw_path

        return raw_path, query_params, path_vars

