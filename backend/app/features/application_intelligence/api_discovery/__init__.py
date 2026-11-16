"""API Endpoint Discovery Engine.

Autonomous multi-source API endpoint ingestion, normalization, and surface cataloging.
Supports OpenAPI (v2, v3, v3.1), Postman Collections (v2, v2.1), and HAR traffic logs.
"""

from app.features.application_intelligence.api_discovery.schemas.discovery_result import (
    DiscoveredEndpointDraft,
    SpecificationParseResult,
)
from app.features.application_intelligence.api_discovery.normalization.url_normalizer import (
    UrlNormalizer,
)
from app.features.application_intelligence.api_discovery.normalization.parameter_extractor import (
    ParameterExtractor,
)
from app.features.application_intelligence.api_discovery.parser_factory import (
    get_parser,
    parse_specification,
)
from app.features.application_intelligence.api_discovery.runtime import (
    RuntimeDiscoveryService,
    SSRFNetworkGuard,
    DiscoveryJobResult,
    DiscoveryJobConfig,
    DiscoveryJobStatus,
)
from app.features.application_intelligence.api_discovery.service import (
    DiscoveryApiService,
)

__all__ = [
    "DiscoveredEndpointDraft",
    "SpecificationParseResult",
    "UrlNormalizer",
    "ParameterExtractor",
    "get_parser",
    "parse_specification",
    "RuntimeDiscoveryService",
    "SSRFNetworkGuard",
    "DiscoveryJobResult",
    "DiscoveryJobConfig",
    "DiscoveryJobStatus",
    "DiscoveryApiService",
]

