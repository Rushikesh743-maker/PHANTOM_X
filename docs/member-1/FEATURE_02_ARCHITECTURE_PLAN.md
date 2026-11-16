# PHANTOM-X Feature 2 — API Endpoint Discovery
## Architecture Inspection & Implementation Plan (Milestone 1)

---

### Document Control
- **Feature Name:** Feature 2 — API Endpoint Discovery
- **Document Version:** 1.0.0
- **Status:** APPROVED & READY FOR IMPLEMENTATION
- **Author:** Member 1 (Core Platform & Backend Architecture)
- **Target Release:** Sprint 2 / Milestone 1 Deliverable
- **Branch Constraint:** `main` (Strictly preserve all uncommitted Feature 1 changes)

---

## 1. Executive Summary & Objective

The objective of **Feature 2: API Endpoint Discovery** is to build an autonomous, controlled, multi-source API discovery engine within the PHANTOM-X platform. The system continuously discovers, normalizes, catalogs, and manages an exhaustive inventory of API endpoints for registered applications.

### Core Capabilities
1. **Multi-Source Ingestion:** Ingest OpenAPI/Swagger (v2.0, v3.0, v3.1 in JSON/YAML), Postman Collections (v2.0, v2.1), and HTTP Archive (HAR) files.
2. **Controlled Runtime Crawling:** Safely discover active endpoints via controlled crawling and probing, strictly governed by Feature 26 scope policies, rate limits, concurrency controls, and anti-SSRF protections.
3. **URL Normalization & Parameter Extraction:** Parse dynamic URL fragments (e.g., `/api/v1/users/550e8400-e29b-41d4-a716-446655440000` or `/orders/12345`) into canonical parameterized routes (`/api/v1/users/{id}`, `/orders/{order_id}`) with typed schema extractions.
4. **Deduplication & Drift Tracking:** Deduplicate overlapping endpoints across diverse discovery sources using composite keys (`application_id`, `method`, `normalized_path`) and maintain lifecycle state (`ACTIVE`, `DEPRECATED`, `STALE`, `UNREACHABLE`).
5. **Downstream Enablement:** Provide high-fidelity endpoint nodes and metadata to Feature 4 (Behavioral Digital Twin), Feature 5 (Workflow Discovery Engine), and Feature 6 (Role-Resource Mapping).

---

## 2. Repository & Architectural Inspection Findings

### 2.1 Existing Database Models & Schemas

1. **`discovered_endpoints` Table (`backend/app/models/endpoint.py`):**
   - Created in initial migration `001_initial_schema.py`.
   - Existing columns:
     - `id`: GUID (Primary Key)
     - `application_id`: GUID (Foreign Key `applications.id` on delete CASCADE, indexed)
     - `path`: String(500), indexed
     - `method`: SQLEnum(HttpMethod), default `GET`
     - `auth_required`: Boolean, default `True`
     - `parameters`: JSON (List of Dicts)
     - `response_codes`: JSON (List of ints)
     - `risk_level`: SQLEnum(EndpointRiskLevel), default `UNASSESSED`
     - `raw_metadata`: JSON (Dict)
     - `created_at` / `updated_at`: DateTime(timezone=True) via `ModelBase`
   - Existing Relationships:
     - `application`: Relationship to `Application` (back_populates `endpoints`)
     - `security_tests`: Relationship to `SecurityTest` (back_populates `endpoint`)

2. **Downstream Foreign Key Dependencies:**
   - **Feature 4 (Behavioral Digital Twin):**
     - `behavioral_observations.endpoint_id` -> FK `discovered_endpoints.id`
     - `workflow_transitions.from_endpoint_id` -> FK `discovered_endpoints.id`
     - `workflow_transitions.to_endpoint_id` -> FK `discovered_endpoints.id`
     - `behavioral_anomalies.endpoint_id` -> FK `discovered_endpoints.id`
   - **Feature 5 (Workflow Discovery Engine):**
     - `discovered_workflows.entry_endpoint_id` -> FK `discovered_endpoints.id`
     - `discovered_workflows.terminal_endpoint_id` -> FK `discovered_endpoints.id`
   - **Feature 6 (Role-Resource Mapping):**
     - References endpoints via `ObjectType.ENDPOINT` and matches `endpoint.id` to construct `ROLE_ACCESSES_ENDPOINT` edges.
   - **Security Engine:**
     - `security_tests.endpoint_id` -> FK `discovered_endpoints.id`

3. **Missing Schema Elements for Feature 2:**
   - `organization_id`: Currently missing from `discovered_endpoints`. Multi-tenant security requires direct foreign key linkage to `organizations.id` for fast query scoping without requiring joins through `applications`.
   - `environment_id`: Nullable FK to `application_environments.id` to bind endpoints to specific runtime environments (staging, sandbox, dev).
   - `normalized_path`: String(500) column storing canonical parameterized routes (e.g., `/api/v1/users/{id}`) distinct from literal paths observed in traffic.
   - `discovery_source`: Categorical string/enum tracking origin (`OPENAPI_SPEC`, `RUNTIME_PASSIVE`, `HAR_IMPORT`, `POSTMAN_COLLECTION`, `CONTROLLED_PROBE`, `MANUAL`).
   - `discovery_status`: Categorical string/enum tracking endpoint lifecycle (`ACTIVE`, `DEPRECATED`, `STALE`, `UNREACHABLE`).
   - `request_schema` & `response_schema`: JSON fields storing structured JSON Schemas for payloads and responses.
   - `last_seen_at`: DateTime tracking freshness.
   - `confidence_score`: Float (0.0–1.0) indicating certainty of endpoint existence and contract accuracy.
   - **Dedicated `api_specifications` Table:** A persistent entity to store uploaded or ingested specifications (OpenAPI, Postman, HAR metadata) with checksums, parse statuses, and endpoint counts.

### 2.2 Reusable Project Modules

| Module / Class | Path | Reusable Capability |
| :--- | :--- | :--- |
| `PassiveTargetValidator` | `backend/app/features/application_intelligence/application_profiling/target_validator.py` | Validates target URL syntax and ensures no loopback/private IPs without network calls. |
| `ScopeSafetyService` | `backend/app/services/scope_safety_service.py` | Enforces active scope policy, authorized and unexpired state, permitted/excluded paths, allowed HTTP methods, and destructive pattern prohibitions. |
| `rate_tracker` | `backend/app/services/scope_safety_service.py` | In-memory token-bucket / sliding-window rate limiter per target domain. |
| `AuditEventRecorder` | `backend/app/services/audit_service.py` | Records structured, non-repudiable audit events in `audit_events` table. |
| `HarTrafficParser` | `security-engine/traffic/har_parser.py` | High-performance HAR entry parsing, header sanitization, and request/response extraction. |
| `ResourceRelationship` | `backend/app/models/application.py` | Persists discovered relationships (`OWNS`, `CONTAINS`, `REFERENCES`) between resources. |
| `DiscoveryAgent` | `ai-engine/agents/discovery_agent/agent.py` | LLM-assisted endpoint discovery and attack surface mapping workflows. |

### 2.3 Existing API Router & Contracts

- **Router:** `backend/app/api/v1/endpoints/discovery.py`
  - Current routes: `GET /endpoints`, `POST /endpoints`, `POST /trigger`.
  - **Limitations:** Lacks tenant isolation, lacks JWT authentication dependency (`get_current_user`), lacks request body validation for bulk imports, and `POST /trigger` is an unauthenticated placeholder.
- **Contracts (`shared/contracts/models.py`):**
  - `EndpointParameter`, `EndpointAuthentication`, `EndpointCreate`, `EndpointResponse`.
  - **Needs Extension:** Additional fields for `normalized_path`, `discovery_source`, `discovery_status`, `request_schema`, `response_schema`, and `confidence_score`.

### 2.4 Existing Frontend Implementation

- **Page:** `frontend/src/pages/ApiDiscoveryPage.tsx`
  - Rendered at `/discovery` route in `App.tsx`.
  - Current implementation has a search bar and basic table showing `METHOD`, `PATH`, `AUTH`, `RISK LEVEL`, and `DISCOVERED` date.
  - Action buttons currently trigger browser `alert()` popups.
  - **Needs Enhancement:**
    - Specification Upload & Ingestion modal (OpenAPI JSON/YAML, Postman JSON, HAR files).
    - Ingest from URL modal (with passive validation feedback).
    - Controlled Crawl Trigger modal (displaying scope constraints, allowed paths, and rate limits).
    - Deep Endpoint Detail drawer showing request/response schemas, extracted parameters, and discovered resource relationships.
    - Advanced filtering by `application_id`, `environment_id`, `discovery_source`, `risk_level`, `auth_required`.

---

## 3. Component Architecture & System Design

```
                                  ┌─────────────────────────────────────────────────────────────┐
                                  │                  Discovery Sources                          │
                                  ├─────────────────┬─────────────────────┬─────────────────────┤
                                  │  OpenAPI Specs  │ Postman Collections │     HAR Archives    │
                                  │  (JSON / YAML)  │     (v2.0 / v2.1)   │   (Passive Traffic) │
                                  └────────┬────────┴──────────┬──────────┴──────────┬──────────┘
                                           │                   │                     │
                                           ▼                   ▼                     ▼
                                  ┌─────────────────────────────────────────────────────────────┐
                                  │          Specification & Parser Ingestion Engine            │
                                  │  - OpenApiParser (v2/v3/v3.1)                               │
                                  │  - PostmanParser                                            │
                                  │  - HarIngestionAdapter (HarTrafficParser)                   │
                                  └────────────────────────────┬────────────────────────────────┘
                                                               │
                                                               ▼
                                  ┌─────────────────────────────────────────────────────────────┐
                                  │             Endpoint Normalization Engine                   │
                                  │  - Dynamic Path Segment Detection (UUIDs, Integers, Hashes) │
                                  │  - Parameter Extractor (Path, Query, Header, Body)          │
                                  │  - Schema Generator & Contract Synthesizer                  │
                                  └────────────────────────────┬────────────────────────────────┘
                                                               │
┌─────────────────────────────────┐                            ▼                            ┌──────────────────────────────────┐
│   Controlled Runtime Discovery  │                  ┌───────────────────┐                  │      Downstream Integrations     │
│   (Active Probing / Crawling)   │                  │ Endpoint Inventory│                  │ - Feature 4 (Behavioral Twin)    │
│  - Zero-Trust Scope Gate        │ ───────────────> │  & Deduplication  │ ───────────────> │ - Feature 5 (Workflow Discovery) │
│  - ScopeSafetyService Validator │                  │      Service      │                  │ - Feature 6 (Role-Resource Map)  │
│  - Anti-SSRF Socket Connector   │                  └─────────┬─────────┘                  │ - Security Test Execution Engine │
│  - Token-Bucket Rate Limiter    │                            │                            └──────────────────────────────────┘
└─────────────────────────────────┘                            ▼
                                  ┌─────────────────────────────────────────────────────────────┐
                                  │                PostgreSQL / SQLite Database                 │
                                  │  - discovered_endpoints (Composite Index: app_id, method,   │
                                  │                         normalized_path)                    │
                                  │  - api_specifications (Specs, Checksums, Metadata)          │
                                  │  - resource_relationships (Resource Hierarchy & Graph)      │
                                  └─────────────────────────────────────────────────────────────┘
```

### 3.1 Specification Ingestion Engine

The Ingestion Engine processes machine-readable API specifications and network traffic files:

1. **`OpenApiParser`:**
   - Supports OpenAPI 2.0 (Swagger), 3.0.x, and 3.1.x in both JSON and YAML formats.
   - Extracts all paths, methods, operation IDs, parameter definitions (`in: path`, `in: query`, `in: header`, `in: cookie`), request body schemas (JSON Schema), response status codes, response schemas, security schemes (Bearer, OAuth2, Basic, ApiKey), and servers/base paths.
   - Resolves internal `$ref` pointers (e.g., `#/components/schemas/UserProfile`).

2. **`PostmanCollectionParser`:**
   - Parses Postman Collections v2.0 and v2.1 format.
   - Extracts URLs, resolves collection variables (e.g., `{{baseUrl}}/api/v1/items`), extracts headers, query parameters, authorization headers, and raw JSON request body samples.

3. **`HarIngestionAdapter`:**
   - Wraps the existing `HarTrafficParser` (`security-engine/traffic/har_parser.py`).
   - Extracts observed HTTP transactions, strips ephemeral headers (cookies, auth tokens, session IDs), infers content types, parses request/response payloads, and identifies observed HTTP response codes.

### 3.2 Endpoint Normalization & Parameter Extraction Engine

Real-world API traffic contains literal values in URL path segments (e.g., `/api/users/9821`, `/orders/f47ac10b-58cc-4372-a567-0e02b2c3d479/items`). If cataloged as literal paths, the inventory would explode into thousands of duplicate entries.

The **`UrlNormalizer`** applies deterministic heuristic rules:
1. **UUID Detection:** Regular expression matching standard 8-4-4-4-12 hex UUID formats (`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`) -> converts segment to `{uuid}` or `{resource_id}`.
2. **Integer ID Detection:** Pure numeric segments (`^\d+$`) -> converts segment to `{id}` or `{parent_singular_id}`.
3. **Hex / Hash Detection:** 32, 40, or 64 hex character hashes (MD5, SHA1, SHA256) -> converts to `{hash}`.
4. **Path Parameter Inference:** Names the parameter based on the preceding path segment (e.g., `/organizations/12/users/99` becomes `/organizations/{organization_id}/users/{user_id}`).
5. **Query String Stripping:** Strips query strings from the endpoint path and stores parameters in the structured `parameters` field.

### 3.3 Endpoint Inventory & Deduplication Service

To prevent duplicate entries when an endpoint is discovered through multiple sources:
- **Canonical Key:** `(application_id, method, normalized_path)`.
- **Upsert Rules:**
  - If the endpoint does not exist: create with `discovery_source`, `confidence_score=1.0` (for specs) or `0.8` (for passive traffic), `discovery_status=ACTIVE`.
  - If the endpoint already exists:
    - Update `last_seen_at = now()`.
    - Merge parameters (union of parameter names and types).
    - Merge response codes (union of status codes).
    - Update `request_schema` and `response_schema` if incoming specification provides higher precision.
    - If previously `DEPRECATED` or `STALE`, transition back to `ACTIVE`.

### 3.4 Resource Relationship Synthesizer

Endpoints represent operations on business entities. The Synthesizer infers entity relationships to populate `resource_relationships` for Feature 5 and Feature 6:
- **Parent-Child URL Nesting:** `/users/{id}/orders` implies `users` `CONTAINS` `orders`.
- **CRUD Clustering:** Grouping `GET /items`, `POST /items`, `GET /items/{id}`, `PUT /items/{id}`, `DELETE /items/{id}` identifies `items` as a managed business resource.

---

## 4. Database Schema & Migration Plan (`013_endpoint_discovery`)

### 4.1 Schema Migration Details

The migration `013_endpoint_discovery.py` will apply two main alterations:
1. Extend `discovered_endpoints` with enterprise multi-tenancy, normalization, schema storage, and freshness tracking.
2. Create `api_specifications` table for document provenance and auditability.

```sql
-- 1. Extend discovered_endpoints
ALTER TABLE discovered_endpoints ADD COLUMN organization_id CHAR(36) REFERENCES organizations(id) ON DELETE CASCADE;
ALTER TABLE discovered_endpoints ADD COLUMN environment_id CHAR(36) REFERENCES application_environments(id) ON DELETE SET NULL;
ALTER TABLE discovered_endpoints ADD COLUMN normalized_path VARCHAR(500);
ALTER TABLE discovered_endpoints ADD COLUMN discovery_source VARCHAR(50) DEFAULT 'MANUAL' NOT NULL;
ALTER TABLE discovered_endpoints ADD COLUMN discovery_status VARCHAR(50) DEFAULT 'ACTIVE' NOT NULL;
ALTER TABLE discovered_endpoints ADD COLUMN request_schema JSON DEFAULT '{}';
ALTER TABLE discovered_endpoints ADD COLUMN response_schema JSON DEFAULT '{}';
ALTER TABLE discovered_endpoints ADD COLUMN last_seen_at TIMESTAMP WITH TIME ZONE;
ALTER TABLE discovered_endpoints ADD COLUMN confidence_score FLOAT DEFAULT 1.0 NOT NULL;

-- 2. Indexes and Deduplication
CREATE INDEX ix_discovered_endpoints_org ON discovered_endpoints(organization_id);
CREATE INDEX ix_discovered_endpoints_env ON discovered_endpoints(environment_id);
CREATE INDEX ix_discovered_endpoints_norm_path ON discovered_endpoints(normalized_path);
CREATE INDEX ix_discovered_endpoints_status ON discovered_endpoints(discovery_status);
CREATE UNIQUE INDEX uq_endpoint_app_method_normpath ON discovered_endpoints(application_id, method, normalized_path);

-- 3. Create api_specifications table
CREATE TABLE api_specifications (
    id CHAR(36) PRIMARY KEY,
    organization_id CHAR(36) NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    application_id CHAR(36) NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    spec_type VARCHAR(50) NOT NULL, -- OPENAPI_V2, OPENAPI_V3, POSTMAN, HAR
    version VARCHAR(50),
    title VARCHAR(255),
    raw_spec JSON NOT NULL,
    source_url VARCHAR(1000),
    checksum_sha256 VARCHAR(64) NOT NULL,
    endpoints_count INTEGER DEFAULT 0 NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP NOT NULL
);
CREATE INDEX ix_api_specs_org ON api_specifications(organization_id);
CREATE INDEX ix_api_specs_app ON api_specifications(application_id);
CREATE INDEX ix_api_specs_checksum ON api_specifications(checksum_sha256);
```

### 4.2 SQLAlchemy Models

#### 4.2.1 Updated `DiscoveredEndpoint` (`backend/app/models/endpoint.py`)

```python
class DiscoveredEndpoint(ModelBase):
    __tablename__ = "discovered_endpoints"
    __table_args__ = (
        UniqueConstraint("application_id", "method", "normalized_path", name="uq_endpoint_app_method_normpath"),
    )

    organization_id: Mapped[Optional[uuid.UUID]] = mapped_column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=True)
    application_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("applications.id", ondelete="CASCADE"), index=True, nullable=False)
    environment_id: Mapped[Optional[uuid.UUID]] = mapped_column(GUID(), ForeignKey("application_environments.id", ondelete="SET NULL"), index=True, nullable=True)

    path: Mapped[str] = mapped_column(String(500), index=True, nullable=False)
    normalized_path: Mapped[str] = mapped_column(String(500), index=True, nullable=False)
    method: Mapped[HttpMethod] = mapped_column(SQLEnum(HttpMethod), default=HttpMethod.GET, nullable=False)
    auth_required: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    parameters: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    response_codes: Mapped[List[int]] = mapped_column(JSON, default=list, nullable=False)
    risk_level: Mapped[EndpointRiskLevel] = mapped_column(SQLEnum(EndpointRiskLevel), default=EndpointRiskLevel.UNASSESSED, nullable=False)
    discovery_source: Mapped[str] = mapped_column(String(50), default="MANUAL", nullable=False)
    discovery_status: Mapped[str] = mapped_column(String(50), default="ACTIVE", nullable=False)
    request_schema: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    response_schema: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    confidence_score: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    raw_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    application: Mapped["Application"] = relationship("Application", back_populates="endpoints")
    environment: Mapped[Optional["ApplicationEnvironment"]] = relationship("ApplicationEnvironment")
    security_tests: Mapped[List["SecurityTest"]] = relationship("SecurityTest", back_populates="endpoint", cascade="all, delete-orphan")
```

#### 4.2.2 New `ApiSpecification` (`backend/app/models/specification.py`)

```python
class ApiSpecification(ModelBase):
    __tablename__ = "api_specifications"

    organization_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False)
    application_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("applications.id", ondelete="CASCADE"), index=True, nullable=False)
    spec_type: Mapped[str] = mapped_column(String(50), nullable=False)  # OPENAPI_V2, OPENAPI_V3, POSTMAN, HAR
    version: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    title: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    raw_spec: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    source_url: Mapped[Optional[str]] = mapped_column(String(1000), nullable=True)
    checksum_sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    endpoints_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    application: Mapped["Application"] = relationship("Application")
```

---

## 5. Scope Safety & Boundary Enforcement (Feature 26 Integration)

Controlled runtime discovery (active crawling or parameter probing) interacts directly with target applications over HTTP/S. To ensure execution safety, Feature 2 implements strict zero-trust boundary controls integrated with Feature 26:

### 5.1 Pre-Flight Scope Safety Verification Contract

Prior to making **any** outbound network request, the Discovery Engine must pass the request through `ScopeSafetyService.validate_test_execution`:

```python
# Mandatory pre-execution check:
safety_check = await scope_safety_service.validate_test_execution(
    db=db,
    target_url=target_url,
    http_method=http_method,
    app_id=application_id,
    user_roles=current_user.roles
)

if not safety_check["allowed"]:
    # Block outbound execution immediately
    await audit_recorder.record(
        event_type="DISCOVERY_PROBE_BLOCKED",
        severity="WARNING",
        details={
            "application_id": str(application_id),
            "target_url": target_url,
            "method": http_method,
            "reason": safety_check["reason"]
        }
    )
    raise ScopeViolationException(safety_check["reason"])
```

### 5.2 Mandatory Scope Validation Rules
1. **Scope Policy Status:** The application must have an `ApplicationScopePolicy` with `scope_status = ACTIVE`.
2. **Authorization Status:** The policy must have an associated `AuthorizationRecord` with `authorization_status = AUTHORIZED` and `valid_until >= now()`.
3. **Path Authorization:** Target path must strictly match one of the globs in `permitted_paths` and must not match any glob in `excluded_paths`.
4. **HTTP Verb Filtering:** Active probing during discovery is restricted to read-only/safe methods (`GET`, `HEAD`, `OPTIONS`) unless explicit testing configuration is activated. Destructive verbs (`DELETE`, `DROP`, `PURGE`) are prohibited.
5. **Rate Limiting & Concurrency Control:**
   - Every outbound request must consume tokens via `rate_tracker.check_rate_limit(target_domain, limit_rps)`.
   - Concurrency per application target must not exceed `max_concurrency` (default 5 concurrent connections).
6. **SSRF & DNS Rebinding Protection:**
   - Target domain must be verified to prevent DNS rebinding attacks.
   - Socket connections must resolve IPs and abort if the IP belongs to private, loopback, or cloud-metadata ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254`, `::1`).

---

## 6. API Endpoint Contracts & Specifications

All Feature 2 endpoints are registered under `/api/v1/discovery` and enforce multi-tenant authentication (`Depends(get_current_user)`).

### 6.1 Specification Ingestion

#### `POST /api/v1/discovery/specifications/upload`
Upload an OpenAPI JSON/YAML, Postman Collection JSON, or HAR file.
- **Request:** `multipart/form-data` with fields:
  - `application_id`: UUID
  - `file`: Binary file
  - `spec_type`: Optional string (`AUTO`, `OPENAPI`, `POSTMAN`, `HAR`)
- **Response:** `HTTP 201 Created`
  ```json
  {
    "id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
    "application_id": "7ca85f64-5717-4562-b3fc-2c963f66afa1",
    "spec_type": "OPENAPI_V3",
    "title": "Petstore API",
    "version": "1.0.0",
    "endpoints_discovered": 24,
    "endpoints_created": 20,
    "endpoints_updated": 4,
    "created_at": "2026-11-13T10:00:00Z"
  }
  ```

#### `POST /api/v1/discovery/specifications/url`
Ingest specification from an authorized remote URL (e.g., Swagger JSON endpoint).
- **Request:**
  ```json
  {
    "application_id": "7ca85f64-5717-4562-b3fc-2c963f66afa1",
    "source_url": "https://api.example.com/v3/api-docs"
  }
  ```
- **Validation:** `source_url` is validated against SSRF restrictions and scope policy before fetching.
- **Response:** `HTTP 201 Created`

#### `GET /api/v1/discovery/specifications`
List ingested specifications for an application.
- **Query Params:** `app_id` (UUID, required), `skip`, `limit`
- **Response:** List of specification metadata.

### 6.2 Controlled Runtime Crawl

#### `POST /api/v1/discovery/crawl`
Trigger controlled discovery crawl.
- **Request:**
  ```json
  {
    "application_id": "7ca85f64-5717-4562-b3fc-2c963f66afa1",
    "environment_id": "8fa85f64-5717-4562-b3fc-2c963f66afa2",
    "max_depth": 3,
    "max_endpoints": 100
  }
  ```
- **Prerequisites:** Validates readiness (`discovery_ready = True`), active scope policy, and unexpired authorization.
- **Response:** `HTTP 202 Accepted`
  ```json
  {
    "job_id": "9fa85f64-5717-4562-b3fc-2c963f66afa3",
    "status": "DISCOVERY_IN_PROGRESS",
    "application_id": "7ca85f64-5717-4562-b3fc-2c963f66afa1",
    "permitted_paths_count": 5
  }
  ```

### 6.3 Endpoint Inventory Management

#### `GET /api/v1/discovery/endpoints`
Query discovered endpoint inventory with filtering and pagination.
- **Query Params:**
  - `application_id`: UUID (required)
  - `environment_id`: Optional UUID
  - `method`: Optional HttpMethod (`GET`, `POST`, etc.)
  - `risk_level`: Optional EndpointRiskLevel
  - `auth_required`: Optional bool
  - `discovery_source`: Optional string
  - `discovery_status`: Optional string (`ACTIVE`, `DEPRECATED`, `STALE`)
  - `search`: Optional string (matches path or normalized_path)
  - `skip`: int (default 0)
  - `limit`: int (default 50, max 200)
- **Response:** `HTTP 200 OK`
  ```json
  {
    "items": [
      {
        "id": "1fa85f64-5717-4562-b3fc-2c963f66afa1",
        "application_id": "7ca85f64-5717-4562-b3fc-2c963f66afa1",
        "path": "/api/v1/users/{id}",
        "normalized_path": "/api/v1/users/{id}",
        "method": "GET",
        "auth_required": true,
        "risk_level": "LOW",
        "discovery_source": "OPENAPI_SPEC",
        "discovery_status": "ACTIVE",
        "parameters_count": 1,
        "response_codes": [200, 401, 404],
        "confidence_score": 1.0,
        "last_seen_at": "2026-11-13T10:00:00Z"
      }
    ],
    "total": 42,
    "skip": 0,
    "limit": 50
  }
  ```

#### `GET /api/v1/discovery/endpoints/{id}`
Retrieve full details for an endpoint including parameters, request schema, and response schema.

#### `PATCH /api/v1/discovery/endpoints/{id}`
Update endpoint metadata (e.g., mark as `DEPRECATED`, manual risk level override, adjust auth requirement).

#### `DELETE /api/v1/discovery/endpoints/{id}`
Soft-delete or decommission an endpoint from the active attack surface.

#### `GET /api/v1/discovery/relationships`
Retrieve discovered resource hierarchy and relationships for visualization in Feature 5/6.
- **Query Params:** `application_id` (UUID, required)
- **Response:** List of `ResourceRelationship` items.

---

## 7. Downstream Feature Compatibility & Integration

1. **Feature 4 (Behavioral Digital Twin):**
   - Feature 4 models (`BehavioralObservation`, `WorkflowTransition`, `BehavioralAnomaly`) hold foreign keys to `discovered_endpoints.id`.
   - Feature 2 guarantees that `discovered_endpoints.id` is immutable and that deduplication preserves existing primary keys across re-discoveries.

2. **Feature 5 (Workflow Discovery Engine):**
   - Workflows connect endpoints into business sequences (`discovered_workflows.entry_endpoint_id`, `terminal_endpoint_id`).
   - Feature 2 provides `normalized_path` and `parameters` schemas, enabling Feature 5 to map state passing between endpoints (e.g., ID returned from `POST /orders` fed into `GET /orders/{id}/status`).

3. **Feature 6 (Role-Resource Mapping):**
   - Maps user roles to endpoints and underlying resources (`ROLE_ACCESSES_ENDPOINT`).
   - Feature 2 generates canonical resource names (e.g., resource `orders` from `/orders/{id}`) and associates discovered authentication requirements (`roles_permitted`, `auth_required`).

---

## 8. Frontend Integration Plan (`frontend/src/pages/ApiDiscoveryPage.tsx`)

### 8.1 UI Component Architecture

```
ApiDiscoveryPage
├── PageHeader (Actions: "Import Specification", "Trigger Controlled Crawl")
├── ApplicationSelector (Dropdown selecting target registered application)
├── DiscoverySummaryCards (Total Endpoints, Auth Required %, High Risk Count, Discovered Specs)
├── SearchFilterBar (Search input, Method filter dropdown, Risk filter, Source filter)
├── EndpointInventoryTable
│   ├── MethodBadge (Color-coded GET/POST/PUT/DELETE)
│   ├── PathCell (Normalized path with parameter highlighting)
│   ├── AuthBadge (Public vs Protected with role popover)
│   ├── RiskBadge (UNASSESSED, LOW, MEDIUM, HIGH, CRITICAL)
│   ├── SourceTag (OPENAPI, HAR, CRAWL)
│   └── ActionsCell (Inspect Details button)
├── SpecificationUploadModal
│   ├── Tab: File Upload (Drag & drop JSON/YAML/HAR)
│   ├── Tab: Remote URL (Target URL with passive validation check)
│   └── Ingestion Progress / Results Summary
├── ControlledCrawlModal
│   ├── Target Environment Selector
│   ├── Scope Verification Card (Shows Active Policy & Permitted Paths)
│   └── Crawl Execution Trigger
└── EndpointDetailDrawer (Slide-over panel)
    ├── Parameter Table (Query, Path, Header, Body)
    ├── Request Schema (Interactive JSON tree)
    ├── Response Schemas (Status code tabs: 200, 400, 404, 500)
    └── Inferred Resource Relationships
```

### 8.2 API Client Extensions (`frontend/src/services/api.ts`)
Extend `api.discovery` with:
- `getSpecifications(appId)`
- `uploadSpecification(appId, file)`
- `importSpecificationUrl(appId, url)`
- `triggerCrawl(appId, environmentId)`
- `listEndpoints(params: EndpointQueryParams)`
- `getEndpointDetails(endpointId)`
- `updateEndpoint(endpointId, updateData)`
- `getResourceRelationships(appId)`

---

## 9. Testing & Verification Strategy

### 9.1 Unit Tests
- **`test_openapi_parser.py`:**
  - Validates OpenAPI 2.0 and 3.0 specs (JSON and YAML).
  - Tests parameter extraction from query, path, and header.
  - Tests `$ref` schema resolution.
- **`test_postman_parser.py`:**
  - Validates Postman collection parsing with variable interpolation.
- **`test_url_normalizer.py`:**
  - Validates parameterized path conversion (UUIDs, integers, hashes).
- **`test_har_ingestion.py`:**
  - Validates conversion of HAR entries to discovered endpoints.

### 9.2 Scope Safety & Security Tests (`test_discovery_scope_safety.py`)
- Test outbound probe blocking when application has no scope policy.
- Test outbound probe blocking when scope policy is `DRAFT`.
- Test outbound probe blocking when authorization is expired.
- Test outbound probe blocking when path is not in `permitted_paths`.
- Test outbound probe blocking when path matches `excluded_paths`.
- Test SSRF protection blocking attempts to fetch specs from `127.0.0.1`, `169.254.169.254`, or private subnets.
- Test rate limit throttling via `rate_tracker`.

### 9.3 Service & API Integration Tests (`test_discovery_service.py`, `test_discovery_api.py`)
- Test deduplication logic (re-ingesting an updated spec updates existing records without duplicating IDs).
- Test multi-tenant isolation (user in Org A cannot query or import endpoints for Org B).
- Test audit log generation for spec ingestions and crawl executions.

### 9.4 Frontend Component Tests (`ApiDiscoveryPage.test.tsx`)
- Test rendering empty state, loading state, and populated inventory table.
- Test filter by method, search query, and risk level.
- Test opening and submitting the specification upload modal.
- Test opening the endpoint detail drawer.

---

## 10. Milestone Implementation Roadmap

| Milestone | Scope | Deliverables |
| :--- | :--- | :--- |
| **Milestone 1** (Current) | Architecture Inspection & Implementation Plan | Authoritative plan `docs/member-1/FEATURE_02_ARCHITECTURE_PLAN.md`. |
| **Milestone 2** | Database Migration & Models | Migration `013_endpoint_discovery`, updated `DiscoveredEndpoint`, new `ApiSpecification` model. |
| **Milestone 3** | Core Parsers & Normalization Engine | `OpenApiParser`, `PostmanParser`, `UrlNormalizer`, and `EndpointDiscoveryService`. |
| **Milestone 4** | Controlled Runtime Discovery & Scope Safety | Scope-gated crawler, SSRF protection, rate limiting, and Feature 26 integration. |
| **Milestone 5** | API Hardening & Multi-Tenant Routing | Hardened `/api/v1/discovery` routes with JWT auth, Pydantic schemas, and audit logging. |
| **Milestone 6** | Frontend Integration & UI Overhaul | `ApiDiscoveryPage.tsx`, Ingestion Modal, Crawl Modal, and Endpoint Detail Drawer. |
| **Milestone 7** | End-to-End Verification & Downstream Testing | Full test suite execution across Features 1, 2, 4, 5, 6, and final signoff. |

---

## 11. Risks & Mitigations

1. **Risk:** Spec Bomb / Schema Explosion (malicious or massive OpenAPI specs causing memory exhaustion).
   - **Mitigation:** Impose file upload limit (max 10MB), limit recursion depth during `$ref` resolution (max depth 10), and cap maximum endpoints per specification (max 2,000).
2. **Risk:** Outbound Crawler Runaway (crawler following infinite links or mutating server state).
   - **Mitigation:** Strict depth limit (default 3), strict domain matching, restriction to idempotent methods (`GET`, `HEAD`, `OPTIONS`), and per-domain rate limiting via `rate_tracker`.
3. **Risk:** SSRF through Remote Spec Ingestion.
   - **Mitigation:** Use `PassiveTargetValidator` and DNS resolution pre-checks before opening sockets; block all RFC 1918 / loopback / cloud-metadata IPs.
4. **Risk:** Breaking Feature 4/5 Downstream Foreign Keys.
   - **Mitigation:** In-place schema extensions only; preserve `discovered_endpoints.id` as canonical primary key.

---

## 12. Summary of Expected File Changes

### New Files to Create:
- `backend/migrations/versions/013_endpoint_discovery.py`
- `backend/app/models/specification.py`
- `backend/app/features/application_intelligence/endpoint_discovery/`
  - `normalizer.py`
  - `openapi_parser.py`
  - `postman_parser.py`
  - `discovery_service.py`
  - `crawler.py`
- `backend/app/schemas/discovery.py`
- `backend/tests/test_feature_02_parsers.py`
- `backend/tests/test_feature_02_discovery_service.py`
- `backend/tests/test_feature_02_api.py`
- `frontend/src/components/discovery/`
  - `SpecificationUploadModal.tsx`
  - `ControlledCrawlModal.tsx`
  - `EndpointDetailDrawer.tsx`
- `frontend/tests/Feature02_ApiDiscovery.test.tsx`

### Existing Files to Update:
- `backend/app/models/__init__.py`
- `backend/app/models/endpoint.py`
- `backend/app/api/v1/endpoints/discovery.py`
- `shared/contracts/models.py`
- `frontend/src/pages/ApiDiscoveryPage.tsx`
- `frontend/src/services/api.ts`
- `frontend/src/types/index.ts`

