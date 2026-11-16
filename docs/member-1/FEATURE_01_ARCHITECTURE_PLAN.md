# PHANTOM-X — Feature 1: Application Registration & Profiling
## Milestone 1: Architecture Inspection & Implementation Plan (Authoritative Specification)

**Feature:** Application Registration & Profiling  
**Owner:** Member 1 (Application Intelligence — Understanding the Application)  
**Date:** November 13, 2026  
**Status:** APPROVED ARCHITECTURE SPECIFICATION — READY FOR MILESTONE 2  
**Current Alembic Head:** `011_role_resource_mapping`  
**Target Migration:** `012_application_profiling`  

---

## Architecture Review Corrections & Resolution Summary

The Feature 1 architecture plan resolves all review items and establishes an authoritative specification:

1. **Strict Permitted Paths Isolation (Feature 26 Boundary):**
   - Registration strictly bootstraps `permitted_paths = []` (empty list). All default wildcard references (`["/*"]`) have been eliminated.
   - The registration request payload (`ApplicationRegisterRequest`) does **not** accept `permitted_paths`.
   - Path authorization is decoupled from registration and managed exclusively through Feature 26 (Scope, Permission & Safety Management). Registration establishes target identity only; it never authorizes attack or crawl paths.

2. **Deterministic Readiness Lifecycle & Passive Evaluation:**
   - State transitions are strictly standardized:
     - **Registration:** `profiling_status = "UNPROFILED"`, `discovery_ready = False`.
     - **Prerequisites Incomplete:** `profiling_status = "UNPROFILED"`, `discovery_ready = False`.
     - **All 6 Prerequisites Satisfied:** `profiling_status = "DISCOVERY_READY"`, `discovery_ready = True`.
     - **Profiling Initiated:** `profiling_status = "PROFILING_IN_PROGRESS"` (managed by Feature 2 discovery execution).
     - **Profiling Completed:** `profiling_status = "PROFILED"`.
     - **Profiling Failed:** `profiling_status = "ERROR"`.
   - The readiness endpoint (`GET /api/v1/applications/{app_id}/readiness`) is **strictly passive**: zero network I/O, zero DNS resolution, and zero database mutations. It calculates status in-memory and returns `(discovery_ready, profiling_status, missing_prerequisites)`.
   - Downstream crawling (Feature 2) independently validates scope policies and safety invariants at execution time. A `discovery_ready = True` flag indicates readiness only; it is **never** treated as runtime execution authorization.

3. **Database Migration Portability & Authoritative Definition:**
   - Migration `012_application_profiling.py` contains exactly one authoritative `upgrade()` and one `downgrade()`.
   - Each of the six application columns (`app_type`, `profiling_status`, `discovery_ready`, `is_archived`, `archived_at`, `app_metadata`) is added exactly once.
   - Uses portable SQLAlchemy expressions compatible with both SQLite (aiosqlite test suite) and PostgreSQL (production): `sa.false()` for booleans, `server_default='WEB_APP'`, `server_default='UNPROFILED'`, and `server_default=sa.text("'{}'")` for JSON.
   - JSON defaults must be verified against actual SQLite and PostgreSQL dialects during implementation.
   - Preserves all existing application rows and maintains foreign-key relationships to Features 4, 5, and 6.

4. **Consistent Non-Secret Metadata Schema:**
   - Standardized allowlist of exactly 7 keys: `framework`, `tech_stack`, `openapi_url`, `documentation_url`, `repository_url`, `business_criticality`, `custom_tags`.
   - Automatic fetching of `openapi_url` or `documentation_url` during registration is strictly prohibited (passive registration invariant).
   - Enforces a 32 KB serialized payload limit and deliberate key/value validation rejecting sensitive patterns (`auth`, `token`, `secret`, `key`, `password`, `cookie`, `credential`) and PEM blocks while avoiding substring false positives on harmless words.

5. **Elimination of Contradictions & Obsolete Semantics:**
   - User-facing `?permanent=true` parameter is removed. Hard deletion is isolated to an administrative purge endpoint (`DELETE /api/v1/admin/applications/{app_id}/purge`) requiring `UserRole.ADMIN`.
   - Removed all references to registration returning `DISCOVERY_READY` or defaulting to `["/*"]`.
   - Standardized `evaluate_discovery_readiness(app, scope_policy)` return contract across all sections.

---

## 1. Executive Summary

PHANTOM-X is an autonomous application security intelligence platform designed to discover attack surfaces, model application behavior, and execute safe, evidence-grounded security testing.

**Feature 1: Application Registration & Profiling** serves as the foundational entry point of the entire application intelligence pipeline. Before PHANTOM-X can map endpoints (Feature 2), compile an API inventory (Feature 3), build a Behavioral Digital Twin (Feature 4), reconstruct user journeys (Feature 5), map role-resource relationships (Feature 6), or perform security testing, it must establish:
1. **Target Identity:** What application is being assessed, its architecture type, and operating tier.
2. **Authorized Boundaries:** The exact base URL and host domain authorized by the application owner.
3. **Multi-Tenant Ownership:** Strict binding to the authenticated tenant organization with complete isolation from other organizations.
4. **Safety & SSRF Defense:** Rigorous syntax normalization and passive IP literal rejection at registration, backed by connection-time DNS validation and rebinding defense during active execution.
5. **Profiling Foundation:** Readiness tracking ensuring downstream discovery agents (Feature 2) observe targets only after formal configuration, scope authorization, and owner approval.

---

## 2. Existing Architecture & Repository Inspection

Inspection of the checked-out `main` branch confirms the following baseline:

### 2.1 Database Models (`backend/app/models/application.py`)
```python
class Application(ModelBase):
    __tablename__ = "applications"

    organization_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(1000), nullable=True)
    target_url: Mapped[str] = mapped_column(String(500), nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    status: Mapped[str] = mapped_column(String(50), default="ACTIVE", nullable=False)

    organization: Mapped["Organization"] = relationship("Organization", back_populates="applications")
    environments: Mapped[List["ApplicationEnvironment"]] = relationship("ApplicationEnvironment", back_populates="application", cascade="all, delete-orphan")
    endpoints: Mapped[List["DiscoveredEndpoint"]] = relationship("DiscoveredEndpoint", back_populates="application", cascade="all, delete-orphan")
    roles: Mapped[List["ApplicationRole"]] = relationship("ApplicationRole", back_populates="application", cascade="all, delete-orphan")
    relationships: Mapped[List["ResourceRelationship"]] = relationship("ResourceRelationship", back_populates="application", cascade="all, delete-orphan")
    scans: Mapped[List["Scan"]] = relationship("Scan", back_populates="application", cascade="all, delete-orphan")
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship("Vulnerability", back_populates="application", cascade="all, delete-orphan")
```

### 2.2 Scope & Safety Integration (`backend/app/models/scope_safety.py`)
Feature 26 establishes `ApplicationScopePolicy` with a strict 1-to-1 relationship to `Application`:
```python
application_id: Mapped[uuid.UUID] = mapped_column(
    GUID(), ForeignKey("applications.id", ondelete="CASCADE"), unique=True, index=True, nullable=False
)
```
Fields: `target_domain`, `base_url`, `permitted_paths`, `excluded_paths`, `scope_status`, `authorization_status`, `rate_limit_rps`.

### 2.3 Audit Logging (`backend/app/features/security_operations/audit_logs/event_recorder.py`)
Feature 25 provides `AuditEventRecorder.record_application_event()` for append-only, tamper-evident audit logging with SHA-256 hash chaining:
```python
await AuditEventRecorder.record_application_event(
    db=db,
    org_id=org_id,
    app_id=app_id,
    event_type="APP_REGISTERED",
    action="REGISTER_APPLICATION",
    user_id=current_user.id,
    actor_email=current_user.email,
    details={...}
)
```

### 2.4 Downstream Relationships (Features 4, 5, 6)
- **Feature 4:** `BehavioralObservation` and `BehavioralBaseline` link via `ForeignKey("applications.id", ondelete="CASCADE")`.
- **Feature 5:** `DiscoveredWorkflow` links via `ForeignKey("applications.id", ondelete="CASCADE")`.
- **Feature 6:** `RoleResourceMapping` links via `ForeignKey("applications.id", ondelete="CASCADE")`.
All foreign-key constraints and data relationships remain completely intact.

### 2.5 Migration History
The migration chain currently contains 11 version files (head: `011_role_resource_mapping.py`). Feature 1 introduces `012_application_profiling.py`.

---

## 3. Gaps & Missing Functionality

| Area | Existing Repository State | Required Feature 1 State |
| :--- | :--- | :--- |
| **Authentication & AuthZ** | `applications.py` endpoints omit `Depends(get_current_user)`. | All application routes enforce JWT authentication and tenant ownership derived from `current_user.organization_id`. |
| **Tenant Isolation** | `list_applications` returns records across all tenants; client `organization_id` is trusted. | All queries strictly filter by `current_user.organization_id`. Client-provided tenant IDs are ignored. |
| **SSRF Prevention** | No validation of `target_url`. | Two-stage SSRF defense: Passive syntax normalization and IP literal rejection at registration; socket-level DNS verification and rebinding protection at execution time. |
| **Application Type** | Field is absent. | Add `app_type` (`WEB_APP`, `REST_API`, `GRAPHQL_API`, `SINGLE_PAGE_APP`, `MICROSERVICE`, `INTERNAL_SERVICE`). |
| **Profiling Lifecycle** | Only generic `status = "ACTIVE"` exists. | Add `profiling_status` (`UNPROFILED`, `DISCOVERY_READY`, `PROFILING_IN_PROGRESS`, `PROFILED`, `ERROR`). |
| **Discovery Readiness** | Field is absent. | Add `discovery_ready: bool` flag with passive prerequisite evaluation. |
| **Application Metadata** | Field is absent. | Add `app_metadata: JSON` column (max 32 KB) for non-secret context. |
| **Scope Bootstrapping** | Registration leaves scope policy non-existent. | Automatically bootstrap `ApplicationScopePolicy` in `DRAFT` status with `permitted_paths = []`. |
| **Soft Delete / Archival** | Only hard delete exists (`DELETE /{app_id}`). | Add `is_archived: bool` and `archived_at`. Suspend scope on archive; require explicit re-authorization on restore. Hard purge restricted to admin. |
| **Service Layer** | Database queries inlined in route handlers. | Encapsulate logic in `ApplicationService`. |

---

## 4. Proposed Architecture & System Design

```
                                  +-------------------------------------------------+
                                  |         FastAPI Router (/api/v1/applications)   |
                                  |     Enforces JWT Auth & Role Dependencies       |
                                  +------------------------+------------------------+
                                                           |
                                                           v
                                  +-------------------------------------------------+
                                  |               ApplicationService                |
                                  |  - Multi-Tenant Scoping (current_user.org_id)   |
                                  |  - Passive Target Syntax & Literal Validation   |
                                  |  - Transactional Registration Orchestration     |
                                  |  - Passive Readiness Assessment (6 checks)      |
                                  +---+--------------------+--------------------+---+
                                      |                    |                    |
             +------------------------+                    |                    +------------------------+
             v                                             v                                             v
+-------------------------+               +---------------------------------+               +-------------------------+
|     Passive Validator   |               |     Database Persistence        |               |   AuditEventRecorder    |
| - URL Scheme Guard      |               | - Application (v1.1)            |               | - Record APP_REGISTERED |
| - Host Normalization    |               | - ApplicationEnvironment        |               | - Record APP_UPDATED    |
| - Literal IP Blocker    |               | - ApplicationScopePolicy(DRAFT) |               | - Record APP_ARCHIVED   |
| - Zero Network I/O      |               |   (permitted_paths = [])        |               | - Record APP_RESTORED   |
+-------------------------+               +---------------------------------+               +-------------------------+
                                                           |
                                                           v
                                  +-------------------------------------------------+
                                  | Downstream Application Intelligence Consumers   |
                                  | - Feature 2: API Endpoint Discovery             |
                                  |   (Gated by discovery_ready == True)            |
                                  |   (Executes Connection-Time DNS & SSRF Checks)  |
                                  | - Feature 3: API Inventory & Mapping            |
                                  | - Feature 4: Behavioral Digital Twin (Preserved)|
                                  | - Feature 5: Workflow Discovery (Preserved)     |
                                  | - Feature 6: Role & Resource Mapping (Preserved)|
                                  +-------------------------------------------------+
```

---

## 5. Profiling Lifecycle & Discovery Readiness

### 5.1 Formal Lifecycle State Machine

```
   [ Application Registered ]
               |
               v
  profiling_status: UNPROFILED
  discovery_ready:  False
  scope_status:     DRAFT
  authz_status:     PENDING
  permitted_paths:  []
               |
               | (Application Owner configures paths via Feature 26)
               | (Security Admin grants authorization via Feature 26)
               v
     [ Readiness Evaluated ]
       /                 \
(Checks Pass)       (Checks Incomplete)
     /                     \
    v                       v
profiling_status:       profiling_status: UNPROFILED
DISCOVERY_READY         discovery_ready:  False
discovery_ready: True
    |
    | (Feature 2 triggers discovery crawling)
    v
profiling_status: PROFILING_IN_PROGRESS
    |
    +-----------------------+
    |                       |
(Crawling Success)     (Crawling Failure)
    |                       |
    v                       v
profiling_status:       profiling_status: ERROR
PROFILED
```

### ### 5.2 Passive Readiness Evaluation Contract (`evaluate_discovery_readiness`)

The authoritative function contract is:

`evaluate_discovery_readiness(app, scope_policy) -> (discovery_ready, profiling_status, missing_prerequisites)`

```python
def evaluate_discovery_readiness(
    app: Application,
    scope_policy: Optional[ApplicationScopePolicy]
) -> Tuple[bool, str, List[str]]:
    """
    Passively evaluates whether an application meets Feature 2 discovery
    prerequisites.

    Read-only: no HTTP requests, DNS resolution, or database mutations.
    Returns (discovery_ready, profiling_status, missing_prerequisites).
    """
    missing: List[str] = []

    # 1. Application must be active and not archived.
    if app.is_archived or app.status != "ACTIVE":
        missing.append("Application must be active and not archived.")

    # 2. Target URL must be present and use HTTP or HTTPS.
    if not app.target_url or not app.target_url.startswith(("http://", "https://")):
        missing.append("Target URL must be a valid HTTP or HTTPS URL.")

    # 3. At least one active environment must exist.
    active_environments = [
        env for env in app.environments
        if env.status == "ACTIVE"
    ]
    if not active_environments:
        missing.append("At least one active environment must be configured.")

    # 4. Scope policy must exist and be ACTIVE.
    if scope_policy is None:
        missing.append("Scope policy is missing.")
    elif scope_policy.scope_status != "ACTIVE":
        missing.append(
            f"Scope policy status is '{scope_policy.scope_status}', must be 'ACTIVE'."
        )

    # 5. Authorization must be granted and not expired.
    if scope_policy is not None:
        if scope_policy.authorization_status != "AUTHORIZED":
            missing.append("Testing authorization must be granted (AUTHORIZED).")
        elif (
            scope_policy.valid_until is not None
            and scope_policy.valid_until <= datetime.now(timezone.utc)
        ):
            missing.append("Testing authorization window has expired.")

    # 6. At least one permitted path must be explicitly configured.
    if scope_policy is not None and not scope_policy.permitted_paths:
        missing.append(
            "At least one permitted path must be explicitly configured via Feature 26."
        )

    discovery_ready = len(missing) == 0
    profiling_status = "DISCOVERY_READY" if discovery_ready else "UNPROFILED"

    return discovery_ready, profiling_status, missing
```

Implementation note: Before using `env.status`, inspect the actual `ApplicationEnvironment` model. If its active-state field or representation differs, adapt the check to the existing model rather than inventing a field. Likewise, verify the actual authorization expiry field name and timezone behavior.

A missing scope policy must produce only the missing-policy error. Authorization and permitted-path checks are skipped when the policy does not exist.

The readiness endpoint must remain passive and must not persist the returned status.
### 5.3 Readiness Persistence & Execution Boundary
- **Readiness endpoint is passive:** `GET /api/v1/applications/{app_id}/readiness` executes the evaluation in-memory. It does **not** persist changes to the database and does not initiate network traffic.
- **Persisted transitions:** The actual profiling/discovery operation (Feature 2) manages persisted transitions to `PROFILING_IN_PROGRESS`, `PROFILED`, or `ERROR` upon execution.
- **Authorization decoupling:** A readiness result (`discovery_ready = True`) is an operational prerequisite checklist only. It **never** grants execution authorization. Feature 2 independently re-validates scope status and authorization validity immediately prior to outbound socket initialization.

---

## 6. Multi-Stage SSRF Defense Strategy

SSRF defense strictly separates passive registration validation from active outbound execution controls:

```
[STAGE 1: Registration (Passive)]                 [STAGE 2: Outbound Execution (Active)]
+---------------------------------------+         +---------------------------------------+
| 1. Validate URL syntax & HTTP/HTTPS   |         | 1. Pre-connection DNS resolution      |
| 2. Normalize hostname & strip ports   |         | 2. Validate all resolved IP addresses |
| 3. Reject prohibited IP literals      |  ====>  | 3. Socket-level IP pinning (Rebinding)|
| 4. ZERO outbound HTTP requests        |         | 4. Validate redirect hops & locations |
| 5. ZERO DNS lookups during reg        |         | 5. Reject loopback/private/metadata   |
+---------------------------------------+         +---------------------------------------+
```

### 6.1 Stage 1: Passive Registration Validation (Zero Network I/O)
1. **Scheme Validation:** Require `http://` or `https://`. Reject `file://`, `gopher://`, `ftp://`, `ldap://`, etc.
2. **Host Normalization:** Extract clean hostname, convert to lowercase, strip trailing dots, strip standard ports (`:80`, `:443`).
3. **Literal IP Prohibitions:** Reject IP literals without network calls:
   - IPv4 Loopback: `127.0.0.0/8`
   - IPv4 Private (RFC 1918): `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
   - IPv4 Link-Local: `169.254.0.0/16` (including cloud metadata `169.254.169.254`)
   - IPv4 Reserved/Broadcast: `0.0.0.0/8`, `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255`
   - IPv6 Loopback: `::1`
   - IPv6 Unique Local: `fc00::/7`
   - IPv6 Link-Local: `fe80::/10`
4. **Literal Hostname Prohibitions:** Reject `localhost`, `*.localhost`, `*.local`, `*.internal`, `*.lan`.
5. **No Outbound Network Operations:** No HTTP requests are sent and no DNS queries are executed.

### 6.2 Stage 2: Outbound Execution Defense (Feature 2 & Test Engines)
When active scanning or crawling is initiated:
1. **Pre-Connect DNS Resolution:** Resolve domain name immediately before socket establishment.
2. **Resolved IP Inspection:** Validate every resolved A and AAAA record against prohibited IP subnets.
3. **DNS Rebinding Mitigation:** Pin the socket connection directly to the verified IP address.
4. **Redirect Inspection:** Inspect every HTTP 3xx redirect destination. Never allow redirects to bypass scope restrictions or enter private IP space.
5. **Internal Service Rule:** Specifying `app_type = "INTERNAL_SERVICE"` does **not** bypass SSRF controls. Any testing against internal IP spaces requires an explicit `InternalTargetScopePolicy` approved by `UserRole.ADMIN`.

---

## 7. Scope Boundaries, Archival Lifecycle & Metadata Security

### 7.1 Scope Policy Bootstrapping
Application registration initializes an `ApplicationScopePolicy` with secure defaults:
- `target_domain`: Normalized domain of target URL.
- `base_url`: Normalized base URL.
- `permitted_paths`: `[]` (empty list — path authorization is configured via Feature 26).
- `excluded_paths`: `["/admin/*", "/logout", "/auth/reset-password"]`.
- `scope_status`: `"DRAFT"`.
- `authorization_status`: `"PENDING"`.
- `rate_limit_rps`: `10`.
- `allow_destructive`: `False`.

### 7.2 Archival, Restoration & Purge Lifecycle
- **Archive (`POST /api/v1/applications/{app_id}/archive`):**
  - Requires `UserRole.SECURITY_ENGINEER` or `UserRole.ADMIN`.
  - Sets `is_archived = True`, sets `archived_at = datetime.now(timezone.utc)`.
  - Suspends scope policy: `scope_status = "SUSPENDED"`.
  - Preserves historical scans, twin observations, workflows, and role mappings.
  - Logs `APP_ARCHIVED` event via `AuditEventRecorder`.
- **Restore (`POST /api/v1/applications/{app_id}/restore`):**
  - Sets `is_archived = False`, clears `archived_at = None`.
  - Scope policy remains `"SUSPENDED"`. Authorization is **never** automatically restored.
  - Explicit re-authorization via Feature 26 is mandatory before discovery or testing can resume.
  - Logs `APP_RESTORED` event via `AuditEventRecorder`.
- **Administrative Purge (`DELETE /api/v1/admin/applications/{app_id}/purge`):**
  - Permanently removes application and cascades deletions to child records.
  - Restricted to `UserRole.ADMIN` with explicit confirmation.

### 7.3 Metadata Schema & Secret Prohibition
`app_metadata` stores non-secret application properties (max 32 KB serialized JSON).

The allowed keys in `app_metadata` are strictly:
1. `framework`: Optional string (e.g., `"Next.js"`, `"FastAPI"`)
2. `tech_stack`: Optional list of strings (e.g., `["Node.js", "TypeScript", "PostgreSQL"]`)
3. `openapi_url`: Optional non-secret URL reference to an OpenAPI/Swagger spec (e.g., `"https://portal.example.com/api/openapi.json"`)
4. `documentation_url`: Optional non-secret URL reference to documentation (e.g., `"https://docs.example.com"`)
5. `repository_url`: Optional non-secret URL reference to source repository (e.g., `"https://github.com/example/customer-portal"`)
6. `business_criticality`: Optional string (`"LOW"`, `"MEDIUM"`, `"HIGH"`, `"CRITICAL"`)
7. `custom_tags`: Optional list of strings (e.g., `["customer-facing", "tier-1"]`)

- **Passive Invariant:** PHANTOM-X **never** automatically fetches `openapi_url` or `documentation_url` during registration.
- **Deliberate Key & Value Validation:** Metadata is rejected if:
  - Any root or nested key matches sensitive names: `api_key`, `apikey`, `secret`, `client_secret`, `password`, `passwd`, `access_token`, `auth_token`, `authorization`, `private_key`, `token`, `credential`, `session_cookie`.
  - Any string value matches recognizable secret formats: `(?i)^bearer\s+[a-zA-Z0-9_\-\.]{20,}$`, PEM private key blocks (`-----BEGIN [A-Z ]*PRIVATE KEY-----`), or high-entropy tokens.
  - Substrings in harmless ordinary words (such as "keyboard" or "key_features") are explicitly preserved and not falsely rejected.

---

## 8. Database Design & Migration Implementation

### 8.1 Schema Specification & Column Definitions
- **Target Table:** `applications`
- **Revision ID:** `012_application_profiling`
- **Revises:** `011_role_resource_mapping`

Six additive columns added exactly once:
1. `app_type`: `sa.String(length=50)`, `server_default='WEB_APP'`, `nullable=False`
2. `profiling_status`: `sa.String(length=50)`, `server_default='UNPROFILED'`, `nullable=False`
3. `discovery_ready`: `sa.Boolean()`, `server_default=sa.false()`, `nullable=False`
4. `is_archived`: `sa.Boolean()`, `server_default=sa.false()`, `nullable=False`
5. `archived_at`: `sa.DateTime(timezone=True)`, `nullable=True`
6. `app_metadata`: `sa.JSON()`, `server_default=sa.text("'{}'")`, `nullable=False`

Indexes added:
- `ix_applications_profiling_status` on `(profiling_status)`
- `ix_applications_is_archived` on `(is_archived)`
- `ix_applications_org_status` on `(organization_id, is_archived)`

### 8.2 Authoritative Migration Implementation (`012_application_profiling.py`)

```python
"""012_application_profiling

Revision ID: 012_application_profiling
Revises: 011_role_resource_mapping
Create Date: 2026-11-13 14:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '012_application_profiling'
down_revision: Union[str, None] = '011_role_resource_mapping'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Additive columns using dialect-portable defaults (added exactly once each)
    op.add_column(
        'applications',
        sa.Column('app_type', sa.String(length=50), server_default='WEB_APP', nullable=False)
    )
    op.add_column(
        'applications',
        sa.Column('profiling_status', sa.String(length=50), server_default='UNPROFILED', nullable=False)
    )
    op.add_column(
        'applications',
        sa.Column('discovery_ready', sa.Boolean(), server_default=sa.false(), nullable=False)
    )
    op.add_column(
        'applications',
        sa.Column('is_archived', sa.Boolean(), server_default=sa.false(), nullable=False)
    )
    op.add_column(
        'applications',
        sa.Column('archived_at', sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        'applications',
        sa.Column('app_metadata', sa.JSON(), server_default=sa.text("'{}'"), nullable=False)
    )

    # 2. Performance and isolation indexes
    op.create_index(op.f('ix_applications_profiling_status'), 'applications', ['profiling_status'], unique=False)
    op.create_index(op.f('ix_applications_is_archived'), 'applications', ['is_archived'], unique=False)
    op.create_index('ix_applications_org_status', 'applications', ['organization_id', 'is_archived'], unique=False)


def downgrade() -> None:
    op.drop_index('ix_applications_org_status', table_name='applications')
    op.drop_index(op.f('ix_applications_is_archived'), table_name='applications')
    op.drop_index(op.f('ix_applications_profiling_status'), table_name='applications')

    op.drop_column('applications', 'app_metadata')
    op.drop_column('applications', 'archived_at')
    op.drop_column('applications', 'is_archived')
    op.drop_column('applications', 'discovery_ready')
    op.drop_column('applications', 'profiling_status')
    op.drop_column('applications', 'app_type')
```

### 8.3 Dialect Portability Validation
- **SQLite (`sqlite+aiosqlite` in `test_phantom.db`):** `sa.false()` renders as `0` or `false`, string defaults are preserved, and `sa.text("'{}'")` renders as an empty JSON string literal.
- **PostgreSQL (Production):** `sa.false()` renders as `false`, varchar defaults render cleanly, and `sa.text("'{}'")` satisfies JSON/JSONB constraints.
- JSON defaults must be verified against actual SQLite and PostgreSQL dialects and column types during implementation. In Milestone 2, migration execution will be verified directly against the active SQLite test runner to validate that default values, indexes, and column types apply cleanly without schema errors.

---

## 9. API Design & Endpoint Contracts

### 9.1 Endpoints Specification

| Method | Endpoint | Description | Auth Required | Allowed Roles |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/applications/` | List applications for authenticated org (supports `include_archived`, `app_type`, `search`, pagination) | Bearer JWT | All authenticated |
| `POST` | `/api/v1/applications/` | Register target application, passively validate syntax/literals, create environment & DRAFT scope | Bearer JWT | Security Engineer, Admin |
| `GET` | `/api/v1/applications/{app_id}` | Retrieve application details, environments, and scope status | Bearer JWT | All authenticated |
| `PUT` | `/api/v1/applications/{app_id}` | Update application profile (name, description, app_type, metadata) | Bearer JWT | Security Engineer, Admin |
| `POST` | `/api/v1/applications/{app_id}/archive` | Soft-delete / archive application (suspends scope, preserves historical data) | Bearer JWT | Security Engineer, Admin |
| `POST` | `/api/v1/applications/{app_id}/restore` | Restore archived application (scope remains suspended until re-authorized) | Bearer JWT | Security Engineer, Admin |
| `GET` | `/api/v1/applications/{app_id}/readiness` | Passively evaluate the 6 discovery readiness criteria (read-only, zero network I/O, zero DB mutations) | Bearer JWT | All authenticated |
| `DELETE` | `/api/v1/applications/{app_id}` | Soft-delete alias (archives application) | Bearer JWT | Security Engineer, Admin |
| `DELETE` | `/api/v1/admin/applications/{app_id}/purge` | Permanent hard purge of application and cascading children | Bearer JWT | Admin only |

### 9.2 Request / Response Schemas

#### `ApplicationRegisterRequest`:
```json
{
  "name": "Production Customer Portal",
  "target_url": "https://portal.example.com",
  "description": "Customer self-service portal and REST API",
  "environment_name": "production",
  "app_type": "WEB_APP",
  "app_metadata": {
    "framework": "Next.js",
    "tech_stack": ["Node.js", "TypeScript", "PostgreSQL"],
    "openapi_url": "https://portal.example.com/api/openapi.json",
    "documentation_url": "https://docs.example.com",
    "repository_url": "https://github.com/example/customer-portal",
    "business_criticality": "HIGH",
    "custom_tags": ["customer-facing", "tier-1"]
  }
}
```

#### `ApplicationDetailResponse`:
```json
{
  "id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
  "organization_id": "4a761e38-8924-4447-9262-e78d6b976451",
  "name": "Production Customer Portal",
  "description": "Customer self-service portal and REST API",
  "target_url": "https://portal.example.com",
  "app_type": "WEB_APP",
  "profiling_status": "UNPROFILED",
  "discovery_ready": false,
  "risk_score": 0.0,
  "status": "ACTIVE",
  "is_archived": false,
  "archived_at": null,
  "app_metadata": {
    "framework": "Next.js",
    "tech_stack": ["Node.js", "TypeScript", "PostgreSQL"],
    "openapi_url": "https://portal.example.com/api/openapi.json",
    "documentation_url": "https://docs.example.com",
    "repository_url": "https://github.com/example/customer-portal",
    "business_criticality": "HIGH",
    "custom_tags": ["customer-facing", "tier-1"]
  },
  "environments": [
    {
      "id": "1e127391-7654-4a2e-8349-f02781b0a8cd",
      "name": "production",
      "base_url": "https://portal.example.com",
      "env_type": "production"
    }
  ],
  "scope_policy": {
    "scope_status": "DRAFT",
    "authorization_status": "PENDING",
    "target_domain": "portal.example.com",
    "permitted_paths": []
  },
  "created_at": "2026-11-13T12:00:00Z",
  "updated_at": "2026-11-13T12:00:00Z"
}
```

#### `DiscoveryReadinessResponse`:
```json
{
  "application_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
  "discovery_ready": false,
  "profiling_status": "UNPROFILED",
  "missing_prerequisites": [
    "Scope policy status is 'DRAFT', must be 'ACTIVE'.",
    "Testing authorization must be granted (AUTHORIZED).",
    "At least one permitted path must be explicitly configured via Feature 26."
  ]
}
```

---

## 10. Frontend Architecture & Design

### 10.1 Authoritative Registration Modal (`RegisterApplicationModal.tsx`)
- **Inputs:** Application Name, Target Base URL, Application Type dropdown (`WEB_APP`, `REST_API`, `GRAPHQL_API`, `SINGLE_PAGE_APP`, `MICROSERVICE`, `INTERNAL_SERVICE`), Environment Tier dropdown (`production`, `staging`, `development`, `sandbox`), Description, Non-secret Metadata inputs (`framework`, `tech_stack`, `openapi_url`, `documentation_url`, `repository_url`, `business_criticality`, `custom_tags`).
- **Form Notice:** *"Registration establishes target identity. Discovery and active testing require explicit scope path configuration and administrative authorization via Settings & Safety."*
- **Client-Side Validation:** Validates URL format, warns on prohibited literals, enforces the 32 KB metadata limit, and rejects sensitive keys.

### 10.2 Applications List (`ApplicationsPage.tsx`)
- Filters: Search bar, Application Type dropdown, Environment dropdown, "Show Archived" toggle.
- Card elements: Name, Active/Archived badge, App Type chip, Profiling Status badge (`UNPROFILED`, `DISCOVERY READY`, `PROFILED`), Scope Authorization badge (`PENDING`, `AUTHORIZED`, `SUSPENDED`), Base URL with copy button, Risk score meter.
- Action items: "Details", "Archive" / "Restore".

### 10.3 Application Details (`ApplicationDetailsPage.tsx`)
- **Target Profile Card (Left Column):**
  - Displays Base URL, App Type, Environment, Scope Status, Authorization Status, Registered Date.
  - **Discovery Readiness Gauge:** Dynamic visual checklist showing the 6 readiness requirements.
  - Action buttons: "Configure Scope" (navigates to Feature 26), "Archive Application".
- **Application Intelligence Tabs (Right Column):**
  - **Tab 1: Behavioral Digital Twin** (`BehavioralDigitalTwinPanel` — Feature 4) — preserved intact.
  - **Tab 2: Workflow Discovery** (`WorkflowDiscoveryPanel` — Feature 5) — preserved intact.
  - **Tab 3: Role & Resource Mapping** (`RoleResourceMappingPanel` — Feature 6) — preserved intact.

---

## 11. Testing Strategy

### 11.1 Backend Integration Tests (`test_feature_01_application_profiling.py`)
1. **Initial Registration State:** Verify newly registered application has `profiling_status == "UNPROFILED"`, `discovery_ready == False`, and bootstrapped scope with `scope_status == "DRAFT"` and `permitted_paths == []`.
2. **Passive Literal Validation:** Verify registration rejects `127.0.0.1`, `10.0.0.1`, `169.254.169.254`, `::1`, and `localhost` with HTTP 422.
3. **Passive Scheme Validation:** Verify registration rejects `file:///etc/passwd`, `gopher://`, `ftp://`.
4. **No Network Traffic at Registration:** Verify valid target URL registers without triggering outbound DNS or HTTP calls.
5. **Multi-Tenant Isolation (CRUD):** Verify Org A cannot read, update, or archive Org B applications.
6. **Client Organization ID Ignored:** Verify client-supplied `organization_id` in request body is ignored and bound to `current_user.organization_id`.
7. **Readiness Evaluation (Missing Prerequisites):** Verify `/readiness` returns `discovery_ready == False` and `profiling_status == "UNPROFILED"` when scope is in DRAFT/PENDING and paths are empty.
8. **Readiness Transition (All Prerequisites Satisfied):** Configure active scope with permitted paths and active authorization; verify `/readiness` returns `discovery_ready == True` and `profiling_status == "DISCOVERY_READY"`.
9. **Archival Workflow:** Call `/archive`; verify `is_archived == True`, `archived_at` is set, and associated scope policy is `SUSPENDED`.
10. **Restoration Workflow:** Call `/restore`; verify `is_archived == False`, `archived_at` is cleared, and scope policy remains `SUSPENDED`.
11. **Metadata Secret Scanning:** Verify registration rejects payload containing credential keys (`token`, `password`, `apiKey`) or values matching sensitive patterns while allowing harmless ordinary words.
12. **Audit Event Recording:** Verify `APP_REGISTERED`, `APP_ARCHIVED`, and `APP_RESTORED` events are recorded in `audit_logs`.
13. **Downstream Non-Regression:** Verify existing foreign keys to Features 4, 5, and 6 function seamlessly without integrity violations.

### 11.2 Frontend Component Tests (`ApplicationProfiling.test.tsx`)
1. Render applications grid with type badges, profiling status, and environment tags.
2. Registration modal submission and validation error handling.
3. Details page renders Discovery Readiness checklist and Target Profile card.
4. Verify tabs for Features 4, 5, and 6 render and switch properly without regressions.

---

## 12. Milestone-by-Milestone Implementation Plan

```
[Milestone 1: Plan & Corrections] ---> [Milestone 2: Migration & Service] ---> [Milestone 3: API & Auth]
        (Current - Approved)                 (Migration 012, SSRF, Service)          (Enforce Isolation)
                                                                                            |
                                                                                            v
[Milestone 5: Verification & Report] <--- [Milestone 4: Frontend UI] <----------------------+
    (Pytest, Vitest, Final Audit)           (Modal, Badges, Details)
```

- **Milestone 1: Architecture Inspection & Implementation Plan (Completed):** Read-only audit, gap analysis, and authoritative architectural specification.
- **Milestone 2: Database Migration & Core Service Layer:** Implement migration `012_application_profiling.py`, `PassiveTargetValidator`, `ApplicationService`, and audit logging.
- **Milestone 3: API Endpoint Hardening & Multi-Tenant Security:** Refactor `/api/v1/applications/` to use `ApplicationService`, enforce JWT auth and tenant scoping, add `/archive`, `/restore`, `/readiness`, and admin `/purge`.
- **Milestone 4: Frontend Profiling UI & Integration:** Implement registration modal, card badges, readiness gauge, and verify Features 4–6 tabs.
- **Milestone 5: Verification, Comprehensive Testing & Demonstration:** Run complete backend pytest suite and Vitest frontend suite, verify 100% pass rate, and deliver final implementation report.

---

## 13. Milestone 2 Implementation Constraints

Before initiating Milestone 2, the following implementation boundaries are established:

1. **Checked-Out `main` Branch Only:** Work directly on the currently checked-out `main` branch. Do not create new Git branches.
2. **No Merging or Cherry-Picking:** Do not inspect, merge, cherry-pick, or restore code from unmerged feature branches.
3. **Inspect Implementation Signatures First:** Check exact function signatures and model constraints (e.g., `AuditEventRecorder.record_application_event`, `ApplicationScopePolicy`, `UserRole`) before wiring services.
4. **Preserve Features 4, 5, and 6:** Do not modify `behavioral_digital_twin`, `workflow_discovery`, or `role_resource_mapping` files or tests.
5. **Scope Isolation:** Implement and test Milestone 2 only (database migration and service layer). Do not start Milestone 3 API hardening or Milestone 4 frontend UI prematurely.
6. **Empirical Execution Verification:** Do not claim a migration or test suite succeeded without executing the command and verifying the actual terminal exit code and output.
