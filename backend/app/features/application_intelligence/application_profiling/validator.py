import re
import json
import ipaddress
from urllib.parse import urlparse, urlunparse
from typing import Dict, Any, Optional, NamedTuple, List, Set


class TargetValidationError(ValueError):
    """Raised when a target URL fails passive registration validation."""
    pass


class MetadataValidationError(ValueError):
    """Raised when application metadata violates schema, size, or security constraints."""
    pass


class NormalizedTarget(NamedTuple):
    target_url: str
    base_url: str
    host: str
    port: Optional[int]
    scheme: str


# Disallowed domain suffixes and exact names for registration
PROHIBITED_HOSTNAMES: Set[str] = {
    "localhost",
    "metadata.google.internal",
}

PROHIBITED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home",
    ".corp",
)

# Standard metadata allowlist (strictly 7 keys)
ALLOWED_METADATA_KEYS: Set[str] = {
    "framework",
    "tech_stack",
    "openapi_url",
    "documentation_url",
    "repository_url",
    "business_criticality",
    "custom_tags",
}

ALLOWED_BUSINESS_CRITICALITY: Set[str] = {
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
}

# Sensitive key names rejected in metadata (exact match or underscore/hyphen boundaries)
SENSITIVE_KEY_NAMES: Set[str] = {
    "password",
    "passwd",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "access_token",
    "auth_token",
    "authorization",
    "private_key",
    "token",
    "credential",
    "session_cookie",
}

# Credential patterns in string values
BEARER_PATTERN = re.compile(r"(?i)^bearer\s+[a-zA-Z0-9_\-\.]{20,}$")
PEM_KEY_PATTERN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
KNOWN_TOKEN_PREFIX_PATTERN = re.compile(r"\b(AKIA[0-9A-Z]{16}|ghp_[0-9a-zA-Z]{36}|sk_live_[0-9a-zA-Z]{24})\b")


class PassiveTargetValidator:
    """
    Passive pre-flight validator for target registration.
    Performs zero network I/O and zero DNS resolution.
    Guarantees syntactically valid HTTP/HTTPS URLs with normalized hostnames
    and rejects prohibited IP literals and local hostnames.
    """

    @classmethod
    def validate_and_normalize(cls, raw_url: str) -> NormalizedTarget:
        if not raw_url or not isinstance(raw_url, str):
            raise TargetValidationError("Target URL must be a non-empty string.")

        url_str = raw_url.strip()
        if len(url_str) > 500:
            raise TargetValidationError("Target URL exceeds maximum length of 500 characters.")

        if any(c in url_str for c in " \t\r\n"):
            raise TargetValidationError("Target URL must not contain unencoded whitespace characters.")

        # Parse URL
        try:
            parsed = urlparse(url_str)
        except Exception as e:
            raise TargetValidationError(f"Invalid URL structure: {e}") from e

        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise TargetValidationError(
                f"Unsupported URL scheme '{parsed.scheme}'. Target URL must use HTTP or HTTPS."
            )

        # Reject embedded username / password
        if parsed.username or parsed.password:
            raise TargetValidationError("Target URL must not contain embedded username or password credentials.")

        # Extract and validate hostname
        netloc = parsed.netloc
        if not netloc:
            raise TargetValidationError("Target URL is missing a valid host.")

        # Handle port and IPv6 bracketed host
        host = parsed.hostname
        if not host:
            raise TargetValidationError("Target URL does not contain a valid hostname.")

        try:
            port = parsed.port
        except ValueError as e:
            raise TargetValidationError(f"Invalid target port number: {e}") from e

        # Validate port range if specified
        if port is not None and not (1 <= port <= 65535):
            raise TargetValidationError(f"Invalid target port number: {port}.")

        # Normalize host: lowercase, strip trailing dot
        clean_host = host.lower().rstrip(".")
        if not clean_host:
            raise TargetValidationError("Target host cannot be empty.")

        # Check for whitespace or invalid characters in host
        if any(c in clean_host for c in " \t\r\n/\\"):
            raise TargetValidationError("Target host contains invalid whitespace or path separators.")

        # Reject prohibited hostnames and suffixes
        if clean_host in PROHIBITED_HOSTNAMES or clean_host.endswith(PROHIBITED_HOST_SUFFIXES):
            raise TargetValidationError(
                f"Target host '{clean_host}' is prohibited (internal or local domain)."
            )

        # Inspect if host is an IP literal
        cls._validate_ip_literal(clean_host)

        # Normalize port representation (omit default ports)
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            port = None

        # Build clean netloc
        if ":" in clean_host and not clean_host.startswith("["):
            # IPv6 formatting
            display_host = f"[{clean_host}]"
        else:
            display_host = clean_host

        clean_netloc = f"{display_host}:{port}" if port else display_host

        # Normalize path: strip trailing slash for base target, preserve root path '/'
        clean_path = parsed.path or ""
        if clean_path.endswith("/") and clean_path != "/":
            clean_path = clean_path.rstrip("/")

        # Reconstruct normalized target URL and base URL (scheme + netloc)
        base_url = f"{scheme}://{clean_netloc}"
        normalized_url = urlunparse((
            scheme,
            clean_netloc,
            clean_path or "/",
            "",  # params
            parsed.query,
            ""   # fragment stripped
        ))

        return NormalizedTarget(
            target_url=normalized_url,
            base_url=base_url,
            host=clean_host,
            port=port,
            scheme=scheme,
        )

    @classmethod
    def _validate_ip_literal(cls, host: str) -> None:
        """
        Detects if host is an IP literal and rejects prohibited IP address spaces.
        Zero DNS calls are performed.
        """
        # Strip brackets if IPv6 bracketed host
        ip_str = host.strip("[]")

        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            # Not an IP literal; host is a domain name
            return

        # Explicitly prohibited IP ranges
        if ip.is_loopback:
            raise TargetValidationError(f"Target host '{host}' is a prohibited loopback IP address.")

        if ip.is_private:
            raise TargetValidationError(f"Target host '{host}' is a prohibited private IP address.")

        if ip.is_link_local:
            raise TargetValidationError(f"Target host '{host}' is a prohibited link-local IP address.")

        if ip.is_multicast:
            raise TargetValidationError(f"Target host '{host}' is a prohibited multicast IP address.")

        if ip.is_reserved:
            raise TargetValidationError(f"Target host '{host}' is a prohibited reserved IP address.")

        if ip.is_unspecified:
            raise TargetValidationError(f"Target host '{host}' is a prohibited unspecified IP address.")

        # Cloud metadata literal checks
        if str(ip) in ("169.254.169.254", "fd00:ec2::254"):
            raise TargetValidationError(f"Target host '{host}' is a prohibited cloud instance metadata IP.")


def validate_app_metadata(raw_metadata: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Validates application metadata dictionary against strict non-secret allowlist schema.
    Rejects sensitive keys and recognizable credential values.
    Enforces a 32 KB maximum serialized payload limit.
    Zero outbound network requests are made.
    """
    if raw_metadata is None:
        return {}

    if not isinstance(raw_metadata, dict):
        raise MetadataValidationError("Application metadata must be a JSON object (dictionary).")

    if not raw_metadata:
        return {}

    # Size check (32 KB = 32,768 bytes)
    try:
        serialized = json.dumps(raw_metadata)
    except (TypeError, ValueError) as e:
        raise MetadataValidationError(f"Metadata must be JSON-serializable: {e}") from e

    if len(serialized.encode("utf-8")) > 32768:
        raise MetadataValidationError("Application metadata exceeds the 32 KB serialized limit.")

    # Recursive sensitive check on keys and values (checked before unknown keys)
    _scan_dict_for_secrets(raw_metadata)

    # Check for unknown root keys
    unknown_keys = set(raw_metadata.keys()) - ALLOWED_METADATA_KEYS
    if unknown_keys:
        raise MetadataValidationError(
            f"Unsupported metadata key(s): {sorted(list(unknown_keys))}. "
            f"Allowed keys are: {sorted(list(ALLOWED_METADATA_KEYS))}."
        )

    # Value-specific validation
    clean: Dict[str, Any] = {}

    if "framework" in raw_metadata:
        val = raw_metadata["framework"]
        if val is not None:
            if not isinstance(val, str) or len(val) > 100:
                raise MetadataValidationError("'framework' must be a string of at most 100 characters.")
            clean["framework"] = val.strip()

    if "tech_stack" in raw_metadata:
        val = raw_metadata["tech_stack"]
        if val is not None:
            if not isinstance(val, list) or len(val) > 50 or not all(isinstance(x, str) and len(x) <= 100 for x in val):
                raise MetadataValidationError("'tech_stack' must be a list of at most 50 strings (each max 100 characters).")
            clean["tech_stack"] = [x.strip() for x in val if x.strip()]

    if "openapi_url" in raw_metadata:
        val = raw_metadata["openapi_url"]
        if val is not None:
            if not isinstance(val, str) or len(val) > 500 or not val.startswith(("http://", "https://")):
                raise MetadataValidationError("'openapi_url' must be a valid HTTP/HTTPS URL string of at most 500 characters.")
            clean["openapi_url"] = val.strip()

    if "documentation_url" in raw_metadata:
        val = raw_metadata["documentation_url"]
        if val is not None:
            if not isinstance(val, str) or len(val) > 500 or not val.startswith(("http://", "https://")):
                raise MetadataValidationError("'documentation_url' must be a valid HTTP/HTTPS URL string of at most 500 characters.")
            clean["documentation_url"] = val.strip()

    if "repository_url" in raw_metadata:
        val = raw_metadata["repository_url"]
        if val is not None:
            if not isinstance(val, str) or len(val) > 500 or not val.startswith(("http://", "https://")):
                raise MetadataValidationError("'repository_url' must be a valid HTTP/HTTPS URL string of at most 500 characters.")
            clean["repository_url"] = val.strip()

    if "business_criticality" in raw_metadata:
        val = raw_metadata["business_criticality"]
        if val is not None:
            if not isinstance(val, str) or val.upper() not in ALLOWED_BUSINESS_CRITICALITY:
                raise MetadataValidationError(
                    f"'business_criticality' must be one of: {sorted(list(ALLOWED_BUSINESS_CRITICALITY))}."
                )
            clean["business_criticality"] = val.upper()

    if "custom_tags" in raw_metadata:
        val = raw_metadata["custom_tags"]
        if val is not None:
            if not isinstance(val, list) or len(val) > 50 or not all(isinstance(x, str) and len(x) <= 50 for x in val):
                raise MetadataValidationError("'custom_tags' must be a list of at most 50 strings (each max 50 characters).")
            clean["custom_tags"] = [x.strip() for x in val if x.strip()]

    return clean


def _scan_dict_for_secrets(data: Any) -> None:
    """
    Recursively scans keys and values for credential markers.
    Uses deliberate exact/boundary checks on key names to avoid rejecting
    harmless ordinary words such as 'keyboard' or 'key_features'.
    """
    if isinstance(data, dict):
        for k, v in data.items():
            k_lower = str(k).lower().strip()
            # Deliberate key name check: exact match or underscore/hyphen separator
            normalized_key_parts = set(re.split(r"[_\-\s]+", k_lower))
            if k_lower in SENSITIVE_KEY_NAMES or any(part in SENSITIVE_KEY_NAMES for part in normalized_key_parts):
                raise MetadataValidationError(f"Metadata key '{k}' matches a prohibited sensitive credential pattern.")
            _scan_dict_for_secrets(v)
    elif isinstance(data, list):
        for item in data:
            _scan_dict_for_secrets(item)
    elif isinstance(data, str):
        # Value pattern checks
        if BEARER_PATTERN.search(data):
            raise MetadataValidationError("Metadata value matches a prohibited Bearer token format.")
        if PEM_KEY_PATTERN.search(data):
            raise MetadataValidationError("Metadata value matches a prohibited PEM private key block.")
        if KNOWN_TOKEN_PREFIX_PATTERN.search(data):
            raise MetadataValidationError("Metadata value matches a prohibited high-entropy API key format.")
