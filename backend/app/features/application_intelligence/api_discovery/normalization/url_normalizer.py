import re
from urllib.parse import urlparse
from typing import List


class UrlNormalizer:
    """Deterministic URL and path normalizer for API endpoint cataloging.

    Transforms dynamic resource identifiers (UUIDs, integer IDs, hashes) into canonical
    parameterized templates (`{id}`) while preserving static path hierarchy and explicit
    parameter declarations (`{param}`).
    """

    UUID_REGEX = re.compile(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )
    INTEGER_REGEX = re.compile(r"^\d+$")
    HEX_HASH_REGEX = re.compile(r"^[0-9a-fA-F]{12,64}$")

    # Static segment words that should NEVER be converted to `{id}` even if hex-like
    STATIC_WORDS = {
        "api", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10",
        "auth", "login", "logout", "token", "session", "user", "users",
        "order", "orders", "item", "items", "product", "products",
        "status", "health", "metrics", "ready", "live", "info", "ping",
        "create", "update", "delete", "search", "query", "filter", "find",
        "upload", "download", "export", "import", "report", "reports",
        "detail", "details", "summary", "batch", "bulk", "default",
        "checkout", "payment", "callback", "webhook", "config", "settings",
        "admin", "internal", "public", "private", "test", "docs", "schema",
        "feedback", "profile", "account", "roles", "permissions", "scopes",
    }

    @classmethod
    def normalize(cls, raw_path_or_url: str) -> str:
        """Normalizes a raw path or full URL into a canonical parameterized API path."""
        if not raw_path_or_url or not str(raw_path_or_url).strip():
            return "/"

        cleaned = str(raw_path_or_url).strip()

        # 1. Handle full URLs (e.g. http://host:port/path?query)
        if "://" in cleaned:
            parsed = urlparse(cleaned)
            cleaned = parsed.path or "/"

        # 2. Strip Postman environment variable prefix e.g. {{baseUrl}}/api/...
        if cleaned.startswith("{{") and "}}" in cleaned:
            end_idx = cleaned.find("}}")
            cleaned = cleaned[end_idx + 2:]
            if not cleaned:
                return "/"

        # 3. Strip query string and fragments
        cleaned = cleaned.split("?")[0].split("#")[0].strip()

        # 4. Ensure leading slash and collapse multiple slashes
        if not cleaned.startswith("/"):
            cleaned = "/" + cleaned
        cleaned = re.sub(r"/+", "/", cleaned)

        # 5. Remove trailing slash (except root)
        if len(cleaned) > 1 and cleaned.endswith("/"):
            cleaned = cleaned.rstrip("/")

        if cleaned == "/":
            return "/"

        # 6. Process path segments
        segments = cleaned.split("/")[1:]  # skip empty leading segment
        normalized_segments: List[str] = []

        for seg in segments:
            norm_seg = cls._normalize_segment(seg)
            normalized_segments.append(norm_seg)

        return "/" + "/".join(normalized_segments)

    @classmethod
    def _normalize_segment(cls, segment: str) -> str:
        """Normalizes an individual path segment."""
        # A. Already explicit OpenAPI path template e.g. {userId}
        if segment.startswith("{") and segment.endswith("}"):
            inner = segment[1:-1].strip()
            # If inner was {{foo}}, e.g. Postman variable
            if inner.startswith("{") and inner.endswith("}"):
                inner = inner[1:-1].strip()
            return f"{{{inner}}}"

        # B. Postman / Express colon param e.g. :userId -> {userId}
        if segment.startswith(":") and len(segment) > 1:
            param_name = segment[1:].strip()
            return f"{{{param_name}}}"

        # C. Postman double-bracket variable e.g. {{orderId}} -> {orderId}
        if segment.startswith("{{") and segment.endswith("}}"):
            param_name = segment[2:-2].strip()
            return f"{{{param_name}}}"

        # D. Static segment check
        seg_lower = segment.lower()
        if seg_lower in cls.STATIC_WORDS:
            return segment

        # E. UUID check
        if cls.UUID_REGEX.match(segment):
            return "{id}"

        # F. Pure integer ID check
        if cls.INTEGER_REGEX.match(segment):
            return "{id}"

        # G. Hash-like ID check (e.g. abc123def456 or 32/40/64 hex hashes)
        if cls.HEX_HASH_REGEX.match(segment):
            has_digit = any(c.isdigit() for c in segment)
            has_letter = any(c.isalpha() for c in segment)
            # If length >= 20 pure hex, or length >= 12 with mix of letters and digits
            if len(segment) >= 20 or (has_digit and has_letter):
                return "{id}"

        # Otherwise preserve static segment
        return segment

