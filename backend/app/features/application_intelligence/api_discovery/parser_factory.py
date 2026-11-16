from typing import Union, Dict, Any, Optional
from shared.enums.common import SpecType
from app.features.application_intelligence.api_discovery.parsers.base_parser import (
    BaseApiParser,
)
from app.features.application_intelligence.api_discovery.parsers.openapi_parser import (
    OpenApiParser,
)
from app.features.application_intelligence.api_discovery.parsers.postman_parser import (
    PostmanParser,
)
from app.features.application_intelligence.api_discovery.parsers.har_adapter import (
    HarAdapter,
)
from app.features.application_intelligence.api_discovery.schemas.discovery_result import (
    SpecificationParseResult,
)


def get_parser(
    spec_type: Optional[str] = None,
    content: Optional[Union[str, bytes, Dict[str, Any]]] = None,
) -> BaseApiParser:
    """Selects and instantiates the appropriate parser based on explicit spec_type or content auto-detection."""
    if spec_type:
        st_upper = spec_type.upper().strip()
        if st_upper in (SpecType.OPENAPI_V3.value, SpecType.OPENAPI_V2.value, "OPENAPI", "SWAGGER"):
            return OpenApiParser()
        elif st_upper in (SpecType.POSTMAN.value, "POSTMAN_COLLECTION"):
            return PostmanParser()
        elif st_upper in (SpecType.HAR.value, "HAR_ARCHIVE", "HTTP_ARCHIVE"):
            return HarAdapter()
        elif st_upper != "AUTO":
            raise ValueError(
                f"Unsupported specification type '{spec_type}'. "
                f"Supported types: {[t.value for t in SpecType]}"
            )

    # Auto-detection from content
    if content is None:
        raise ValueError("Cannot determine specification parser: neither spec_type nor content was provided.")

    openapi_parser = OpenApiParser()
    if openapi_parser.can_parse(content):
        return openapi_parser

    postman_parser = PostmanParser()
    if postman_parser.can_parse(content):
        return postman_parser

    har_adapter = HarAdapter()
    if har_adapter.can_parse(content):
        return har_adapter

    raise ValueError(
        "Unable to automatically detect specification format. "
        "The document is neither a recognized OpenAPI (v2/v3), Postman Collection (v2/v2.1), nor HAR archive."
    )


def parse_specification(
    content: Union[str, bytes, Dict[str, Any]],
    spec_type: Optional[str] = None,
) -> SpecificationParseResult:
    """Unified entry point to parse any supported API specification or traffic file."""
    parser = get_parser(spec_type=spec_type, content=content)
    result = parser.parse(content)

    if not result.endpoints:
        error_detail = f": {'; '.join(result.errors)}" if result.errors else "."
        raise ValueError(f"Specification parsing resulted in 0 endpoints{error_detail}")

    return result
