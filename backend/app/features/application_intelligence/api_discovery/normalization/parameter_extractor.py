import re
from urllib.parse import parse_qs, urlparse
from typing import List, Dict, Any, Optional
from shared.contracts.models import EndpointParameter

SENSITIVE_PARAM_NAMES = {
    "token", "access_token", "refresh_token", "auth", "authorization",
    "secret", "api_key", "apikey", "key", "password", "passwd",
    "private_key", "client_secret", "session", "cookie",
}


class ParameterExtractor:
    """Extracts, types, and sanitizes endpoint parameters from paths, queries, and headers."""

    @classmethod
    def extract_from_path(cls, path_template: str) -> List[EndpointParameter]:
        """Extracts path parameters declared in `{param}` syntax."""
        params: List[EndpointParameter] = []
        param_names = re.findall(r"\{([^}]+)\}", path_template)
        for name in param_names:
            name_clean = name.strip()
            param_type = "integer" if name_clean == "id" else "string"
            params.append(
                EndpointParameter(
                    name=name_clean,
                    location="path",
                    param_type=param_type,
                    required=True,
                    example=None,
                )
            )
        return params

    @classmethod
    def extract_from_query_string(cls, query_string_or_url: str) -> List[EndpointParameter]:
        """Extracts and sanitizes query parameters from a query string or full URL."""
        if not query_string_or_url:
            return []

        qs = query_string_or_url
        if "?" in qs:
            qs = qs.split("?", 1)[1]
        qs = qs.split("#", 1)[0]

        parsed = parse_qs(qs, keep_blank_values=True)
        params: List[EndpointParameter] = []

        for name, values in parsed.items():
            name_lower = name.lower()
            is_sensitive = any(s in name_lower for s in SENSITIVE_PARAM_NAMES)
            sample_val = values[0] if values else None

            if is_sensitive:
                example_val = "[REDACTED]"
            elif sample_val is not None and sample_val != "":
                example_val = sample_val
            else:
                example_val = None

            # Infer type
            if sample_val and sample_val.isdigit():
                p_type = "integer"
            elif sample_val and sample_val.lower() in ("true", "false"):
                p_type = "boolean"
            else:
                p_type = "string"

            params.append(
                EndpointParameter(
                    name=name,
                    location="query",
                    param_type=p_type,
                    required=False,
                    example=example_val,
                )
            )

        return params

    @classmethod
    def extract_from_headers(cls, headers: Dict[str, Any]) -> List[EndpointParameter]:
        """Extracts header parameters with value redaction for sensitive keys."""
        params: List[EndpointParameter] = []
        for name, value in headers.items():
            name_lower = name.lower()
            is_sensitive = any(s in name_lower for s in SENSITIVE_PARAM_NAMES)
            example_val = "[REDACTED]" if is_sensitive else (str(value) if value is not None else None)

            params.append(
                EndpointParameter(
                    name=name,
                    location="header",
                    param_type="string",
                    required=False,
                    example=example_val,
                )
            )
        return params

    @classmethod
    def merge_parameters(cls, *param_lists: List[EndpointParameter]) -> List[EndpointParameter]:
        """Merges multiple parameter lists, deduplicating on (name, location)."""
        merged: Dict[tuple, EndpointParameter] = {}
        for p_list in param_lists:
            for p in p_list:
                key = (p.name.lower(), p.location.lower())
                if key not in merged:
                    merged[key] = p
                else:
                    # Update with richer metadata if existing was sparse
                    existing = merged[key]
                    if not existing.required and p.required:
                        existing.required = True
                    if existing.example is None and p.example is not None:
                        existing.example = p.example
        return list(merged.values())

