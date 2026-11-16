import json
import yaml
from abc import ABC, abstractmethod
from typing import Union, Dict, Any, List
from app.features.application_intelligence.api_discovery.schemas.discovery_result import (
    SpecificationParseResult,
)

SENSITIVE_HEADER_NAMES = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "apikey",
    "x-auth-token",
    "token",
    "proxy-authorization",
    "secret",
    "password",
    "passwd",
    "x-csrf-token",
    "x-xsrf-token",
}

MAX_SPEC_FILE_SIZE = 10 * 1024 * 1024  # 10 MB
MAX_RECURSION_DEPTH = 10


def sanitize_headers(headers: Dict[str, Any]) -> Dict[str, str]:
    """Redacts sensitive header values while preserving header keys."""
    sanitized: Dict[str, str] = {}
    for k, v in headers.items():
        k_lower = str(k).lower().strip()
        if k_lower in SENSITIVE_HEADER_NAMES or any(s in k_lower for s in ("token", "secret", "password", "auth", "key")):
            sanitized[str(k)] = "[REDACTED]"
        else:
            sanitized[str(k)] = str(v)
    return sanitized


def sanitize_raw_metadata(data: Any, depth: int = 0) -> Any:
    """Recursively redacts sensitive keys and values from raw metadata dicts."""
    if depth > MAX_RECURSION_DEPTH:
        return "[DEPTH_LIMIT]"

    if isinstance(data, dict):
        sanitized = {}
        for k, v in data.items():
            k_lower = str(k).lower().strip()
            if any(s in k_lower for s in ("password", "secret", "token", "auth", "api_key", "apikey", "cookie")):
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = sanitize_raw_metadata(v, depth + 1)
        return sanitized
    elif isinstance(data, list):
        return [sanitize_raw_metadata(item, depth + 1) for item in data[:100]]
    else:
        return data


class BaseApiParser(ABC):
    """Abstract base class for all API specification and traffic parsers."""

    @abstractmethod
    def parse(self, content: Union[str, bytes, Dict[str, Any]]) -> SpecificationParseResult:
        """Parses the specification content into a unified SpecificationParseResult."""
        pass

    @abstractmethod
    def can_parse(self, content: Union[str, bytes, Dict[str, Any]]) -> bool:
        """Returns True if this parser can handle the provided specification content."""
        pass

    @staticmethod
    def load_document(content: Union[str, bytes, Dict[str, Any]]) -> Dict[str, Any]:
        """Loads and parses raw content (JSON string, YAML string, or Dict) into a Python dict."""
        if isinstance(content, dict):
            return content

        if isinstance(content, bytes):
            if len(content) > MAX_SPEC_FILE_SIZE:
                raise ValueError(f"Specification content exceeds maximum limit of {MAX_SPEC_FILE_SIZE} bytes.")
            content = content.decode("utf-8", errors="replace")

        if not isinstance(content, str):
            raise ValueError(f"Expected str, bytes, or dict, got {type(content).__name__}")

        if len(content) > MAX_SPEC_FILE_SIZE:
            raise ValueError(f"Specification content exceeds maximum limit of {MAX_SPEC_FILE_SIZE} bytes.")

        text_content = content.strip()
        if not text_content:
            raise ValueError("Specification content is empty.")

        # Try JSON first
        if text_content.startswith("{") or text_content.startswith("["):
            try:
                parsed = json.loads(text_content)
                if isinstance(parsed, dict):
                    return parsed
                raise ValueError("JSON specification root must be an object.")
            except json.JSONDecodeError as e:
                # If it looks like JSON but failed, try YAML as fallback or re-raise
                pass

        # Try YAML
        try:
            parsed = yaml.safe_load(text_content)
            if isinstance(parsed, dict):
                return parsed
            raise ValueError("Specification document root must be a dictionary/mapping.")
        except Exception as e:
            raise ValueError(f"Failed to parse specification as JSON or YAML: {e}")

