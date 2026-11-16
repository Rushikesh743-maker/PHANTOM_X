# PHANTOM-X — Feature 3: API Inventory & Mapping
## Architecture Inspection & Implementation Proposal

**Domain:** Application Intelligence  
**Feature:** Feature 3 — API Inventory & Mapping  
**Author:** Member 1  
**Target Branch:** `main`  
**Date:** November 2026  

---

## 1. Executive Summary

Feature 3 (**API Inventory & Mapping**) builds upon the ingestion and reconnaissance capabilities completed in Feature 1 (**Application Registration & Profiling**) and Feature 2 (**API Endpoint Discovery**). 

While Feature 2 discovered, normalized, and persisted individual endpoints (`DiscoveredEndpoint`) and specifications (`ApiSpecification`), security testers and downstream autonomous attack agents require an **architectural map** of the application. They need to understand:
1. How endpoints cluster into cohesive **resource entities** and **domain boundaries**.
2. How endpoints connect via **data lineages**, **parameter passing**, and **producer-consumer relationships**.
3. Where **blind spots** exist (orphan routes, undocumented schemas, unauthenticated state-modifiers).
4. Which API clusters represent the highest-risk **attack surface hotspots** requiring immediate security test generation (e.g., BOLA/IDOR targets, privilege boundaries, and critical data sinks).

This proposal establishes a clean boundary between Feature 2 (discovery & storage) and Feature 3 (organization, topology mapping, and security surface analysis), reusing existing database records without unnecessary schema migrations.

---

## 2. Existing Architecture Findings

### 2.1 Feature 1: Application Registration & Profiling
- **Entities:** `Application`, `ApplicationEnvironment`, `ApplicationScopePolicy`.
- **Capabilities:** Multi-tenant scoping, baseline URL boundaries, environment management (dev/staging/prod), and passive discovery readiness checks.
- **Integration Touchpoint:** Feature 3 consumes the target `Application` and its `ApplicationEnvironment` to scope inventory views and respect multi-tenant boundaries.

### 2.2 Feature 2: API Endpoint Discovery & Storage
- **Entities:** 
  - `DiscoveredEndpoint`: Stores normalized paths (`normalized_path`), HTTP methods (`method`), parameters (`parameters` array of name/location/type/required), expected response codes (`response_codes`), risk level (`risk_level`), discovery source (`OPENAPI_V2`, `OPENAPI_V3`, `POSTMAN`, `RUNTIME_CRAWL`, `HAR`, `MANUAL`), status (`ACTIVE`, `DEPRECATED`), request/response JSON schemas (`request_schema`, `response_schema`), confidence score (`confidence_score`), and metadata (`raw_metadata`).
  - `ApiSpecification`: Tracks ingested schema documents with cryptographic SHA-256 checksums.
  - `ResourceRelationship`: Persists pairwise resource containment derived during discovery (`source_resource`, `target_resource`, `relationship_type`).
- **Endpoints:** `POST/GET /discovery/specifications/*`, `POST/GET /discovery/crawl`, `GET/PATCH/DELETE /discovery/endpoints/*`, `GET /discovery/relationships`.
- **Frontend:** `ApiDiscoveryPage.tsx` provides flat paginated inventory tables, specification file upload, URL ingestion, and crawl configuration.

### 2.3 Downstream Features (Features 4, 5, 6, 26)
- **Feature 4 (Behavioral Digital Twin):** Tracks `BehavioralObservation`, `BehavioralTransition`, and `BehavioralAnomaly` referencing `DiscoveredEndpoint.id`.
- **Feature 5 (Workflow Discovery):** Tracks `DiscoveredWorkflow` sequences linked to endpoint identities.
- **Feature 6 (Role-Resource Mapping):** Maps subjects to endpoints via `RoleResourceMapping.object_id = str(endpoint.id)` and `RelationshipType.ROLE_ACCESSES_ENDPOINT`.
- **Feature 26 (Scope & Permission Safety):** Enforces strict domain authorization, CIDR blocking, rate limiting, and DNS-pinned outbound traffic validation.
- **Downstream Security Testing:** `SecurityTest` records reference `DiscoveredEndpoint.id` via foreign key with cascade restriction.

### 2.4 Existing Visualization & UI Infrastructure
- **Libraries Available:** `@xyflow/react` (v12.3.6), `recharts` (v2.15.0), `lucide-react` (v0.468.0), Tailwind CSS.
- **Reference Visualization Patterns:**
  - `RoleResourceGraphView.tsx` (`frontend/src/components/role_resource_mapping/RoleResourceGraphView.tsx`): Successfully demonstrates React Flow integration using custom node mapping, provenance color coding, edge markers, and responsive controls.
  - `AttackChainsPage.tsx`: Uses `@xyflow/react` for linear and branching exploit chain graphs.

---

## 3. Feature 2 vs. Feature 3 Responsibility Boundary

A strict boundary prevents duplicate storage, redundant API endpoints, and architectural ambiguity:

| Dimension | Feature 2: API Endpoint Discovery (Completed) | Feature 3: API Inventory & Mapping (Proposed) |
| :--- | :--- | :--- |
| **Primary Goal** | Discover, parse, normalize, and store individual endpoints and raw specifications. | Organize, cluster, visualize relationships, analyze lineage, and prioritize security attack surfaces. |
| **Core Entity State** | Discrete endpoint records (`DiscoveredEndpoint`) and spec snapshots (`ApiSpecification`). | Composite architectural topologies, graph nodes & edges, entity containment trees, and testing priority rankings. |
| **Organization** | Flat paginated lists filtered by method, risk, or text query. | Multi-dimensional hierarchical grouping (by Resource, Path Prefix, Tag, Environment, and Risk Hotspot). |
| **Relationship Model** | Simple pairwise string synthesis (`users` CONTAINS `orders`). | Inter-endpoint data-flow dependencies, producer-consumer linkages, and structural hierarchy trees. |
| **Provenance Tracking**| Discovery source tag (`OPENAPI_V3`, `HAR`, etc.). | Explicit relationship classification: **Declared** (spec reference), **Synthesized** (path hierarchy), **Observed** (crawl flow), and **Unmapped** (orphan). |
| **User Experience** | Ingestion modals, raw specification parsers, and endpoint CRUD tables. | Interactive topology canvas (`ReactFlow`), lineage tree inspector, attack hotspot matrix, and coverage gap alerts. |
| **Security Role** | Verifies target scope boundaries during crawling. | Identifies high-risk blind spots, shadow APIs, unauthenticated mutation sinks, and BOLA attack candidates. |

---

## 4. Feature 3 Functional Requirements

### 4.1 Unified Hierarchical Inventory Explorer
1. **Multi-Dimensional Grouping:**
   - **By Resource Entity:** Cluster endpoints around central entities (e.g., `Users`, `Billing`, `Auth`, `Orders`).
   - **By Path Prefix / Hierarchy:** Collapsible folder-style path tree (`/api/v1` → `/users` → `/{id}` → `/permissions`).
   - **By OpenAPI Tag:** Group by tags defined in ingested specifications.
   - **By Risk Tier & Lifecycle:** Filter by risk level (`CRITICAL` to `LOW`) and lifecycle (`ACTIVE` vs. `DEPRECATED`).
2. **Advanced Filtering & Sorting:**
   - Multi-criteria filtering: Method, Auth state, Parameter presence (e.g., has Path Parameters), Schema completeness, Risk Level, Discovery Source.
   - Sorting: By parameter complexity, risk score, confidence score, and last seen timestamp.

### 4.2 Interactive API Topology & Dependency Graph (`ApiTopologyGraph`)
1. **Interactive Canvas (`@xyflow/react`):**
   - **Nodes:**
     - Endpoint Nodes: Method badge (GET/POST/PUT/DELETE), normalized path, risk border, auth icon.
     - Resource Cluster Nodes: Grouping containers bounding endpoints operating on the same entity.
   - **Edges:**
     - **Structural Containment (`CONTAINS`):** Parent resource to child sub-resource.
     - **Data Lineage / Producer-Consumer (`PRODUCES_ID_FOR` / `PASSES_PARAM_TO`):** An endpoint producing an identifier (e.g. `POST /orders` -> `order_id`) connecting to consumers (e.g. `GET /orders/{order_id}`, `POST /payments`).
     - **Workflow Sequence (`OBSERVED_NEXT`):** Transitions observed during crawl or runtime observation.
2. **Relationship Provenance:**
   - **DECLARED:** Explicitly defined via OpenAPI `$ref` or hypermedia links (solid cyan edge).
   - **SYNTHESIZED:** Inferred deterministically from normalized path hierarchies (dashed blue edge).
   - **OBSERVED:** Captured via runtime request sequences (emerald edge).
   - **UNKNOWN / UNMAPPED:** Orphan endpoints with zero incoming/outgoing connections (highlighted in amber/rose).

### 4.3 Endpoint Lineage & Dependency Inspector
- Selecting an endpoint displays its direct dependency profile:
  - **Incoming Lineage:** Endpoints that must typically be called before this route (e.g., login, parent resource creation).
  - **Outgoing Lineage:** Downstream endpoints that consume outputs from this route.
  - **Schema Completeness:** Visual diff of documented parameters versus observed parameters.

### 4.4 Shadow API & Coverage Gap Analysis
- Automated detection of attack surface gaps:
  - **Orphan Routes:** Endpoints with no incoming or outgoing connections (potential backdoors, forgotton routes).
  - **Schema Gaps:** Endpoints lacking request/response JSON schemas.
  - **Unauthenticated Sinks:** State-modifying endpoints (`POST`, `PUT`, `DELETE`, `PATCH`) operating without authentication (`auth_required = False`).
  - **Unassessed Risk:** Endpoints with `risk_level = "UNASSESSED"` or `confidence_score < 0.5`.

### 4.5 Security Testing Prioritization Matrix
- Scoring and ranking endpoints for autonomous security test generation:
  - **BOLA/IDOR Candidates:** Endpoints accepting path parameters (`{id}`, `{user_id}`) on state-modifying actions.
  - **Privilege Boundary Crossings:** Routes requiring elevated roles or touching administrative resources.
  - **Data Exposure Hotspots:** Endpoints returning complex objects with unauthenticated access.

---

## 5. Proposed Backend Architecture

Feature 3 will reside under `backend/app/features/application_intelligence/api_inventory_mapping/`.

### 5.1 Service Layer: `ApiInventoryMappingService`
Located at `backend/app/features/application_intelligence/api_inventory_mapping/service.py`:
1. `build_topology_graph(application_id, environment_id?, cluster_by)`:
   - Queries `DiscoveredEndpoint` and `ResourceRelationship` for the authenticated organization.
   - Computes graph nodes (endpoints and resource clusters).
   - Computes edges:
     - Resource containment edges from `ResourceRelationship`.
     - Parameter lineage edges by matching response schema identifiers to path parameter names.
   - Computes layout positions (hierarchical/layered dag layout).
2. `get_hierarchical_inventory(application_id, group_by)`:
   - Groups endpoints into structured tree nodes with aggregated stats (total endpoints, auth percentage, risk distribution).
3. `get_endpoint_lineage(application_id, endpoint_id)`:
   - Traces incoming producers and outgoing consumers for a specific endpoint.
4. `detect_coverage_gaps(application_id)`:
   - Analyzes the inventory for orphan routes, missing schemas, and unauthenticated state modifiers.
5. `calculate_testing_priorities(application_id)`:
   - Evaluates risk metrics to rank routes for automated security test generation.

### 5.2 API Router: `backend/app/api/v1/endpoints/inventory.py`
Mounted at `/api/v1/inventory`:
- `GET /api/v1/inventory/topology`: Returns complete graph nodes and edges for topology canvas.
- `GET /api/v1/inventory/grouped`: Returns hierarchical grouped inventory tree.
- `GET /api/v1/inventory/endpoints/{id}/lineage`: Returns upstream and downstream dependency graph for an endpoint.
- `GET /api/v1/inventory/gaps`: Returns shadow API and coverage gap metrics.
- `GET /api/v1/inventory/testing-priorities`: Returns prioritized attack surface targets.

### 5.3 Database Strategy: **Zero New Migrations Required**
- **Existing Tables Reused:**
  - `discovered_endpoints`: Primary endpoint catalog, schemas, and metadata.
  - `resource_relationships`: Entity-level relationships.
  - `applications`: Multi-tenant ownership and domain context.
  - `application_environments`: Environment scoping.
- **Why No Schema Changes are Needed:**
  - Graph topologies and lineages are dynamic computations over existing `DiscoveredEndpoint.normalized_path`, `parameters`, `request_schema`, and `response_schema`.
  - Computing relationships dynamically ensures the map always reflects real-time updates from specification uploads or runtime crawls without database sync drift.
  - Any user-defined metadata or custom cluster tags can be stored in the existing `raw_metadata` JSON field of `DiscoveredEndpoint`.

---

## 6. Proposed Frontend Architecture

### 6.1 Route & Page Registration
- Dedicated page: `frontend/src/pages/ApiInventoryPage.tsx`.
- Registered route: `/inventory` in `frontend/src/app/App.tsx`.
- Sidebar navigation link: "API Inventory & Map" (`/inventory`) using Lucide icon `Network` or `GitFork`.

### 6.2 Component Structure (`frontend/src/components/inventory/`)
1. `ApiInventoryPage.tsx`: Main page shell with application selector, mode toggles (Graph View, Tree View, Gap Inspector, Priority Matrix), and reconnaissance stat cards.
2. `ApiTopologyGraph.tsx`: Interactive React Flow canvas:
   - Custom Node: `EndpointNode` (shows method, path, risk border, auth badge).
   - Custom Node: `ResourceGroupNode` (bounding box surrounding entity endpoints).
   - Custom Controls: Zoom, fit-to-view, layout direction (left-to-right vs top-to-bottom), provenance legend.
3. `GroupedInventoryTree.tsx`: Hierarchical collapsible tree view grouping endpoints by resource, path prefix, or tag.
4. `EndpointLineageDrawer.tsx`: Slide-over panel displaying incoming producers, outgoing consumers, and parameter binding diffs.
5. `CoverageGapsPanel.tsx`: Dashboard highlighting orphan routes, unauthenticated mutations, and schema gaps.
6. `TestingPriorityMatrix.tsx`: Ranked table of BOLA/IDOR candidates with quick actions to launch targeted scans.

---

## 7. Security, Tenant Isolation & RBAC

1. **Multi-Tenant Isolation:**
   - Every service call and database query strictly filters by `current_user.organization_id`.
   - Applications, endpoints, and relationships belonging to other organizations are inaccessible (returning `404 Not Found`).
2. **Role-Based Access Control (RBAC):**
   - `ADMIN`, `SECURITY_ENGINEER`, `DEVELOPER`: Full access to view topology, grouped inventory, gaps, and lineage.
   - `AUDITOR`: Read-only access to inventory, topology, and gap reports.
3. **Safe Passive Operation:**
   - Feature 3 performs **zero outbound HTTP requests** and executes **no active security tests**.
   - Visualization and mapping are 100% passive computations over persisted discovery data.
4. **Secret Redaction:**
   - Any sensitive parameters or schema examples (e.g. `Authorization`, `token`, `password`, `secret`) are masked during lineage and topology rendering.

---

## 8. Performance Considerations for Large Inventories

Large enterprise APIs can contain 500+ endpoints:
1. **Dynamic Clustering / Level-of-Detail (LOD):**
   - For applications with >100 endpoints, the topology graph initial view collapses endpoints into **Resource Clusters** (e.g. `Users API [14 endpoints]`, `Orders API [22 endpoints]`).
   - Expanding a cluster dynamically loads and renders its member endpoint nodes.
2. **Server-Side Pagination & Aggregation:**
   - Grouped inventory tree queries aggregate endpoint counts at the SQL level rather than transferring hundreds of full schema blobs.
3. **Selective Schema Projection:**
   - Topology graph APIs return lightweight node/edge payloads (omitting large 50KB JSON schemas until an individual node's lineage drawer is opened).

---

## 9. Testing Strategy

1. **Backend Unit & Integration Tests (`backend/tests/test_feature_03_*.py`):**
   - Service unit tests for graph construction, parameter matching, lineage resolution, and orphan detection.
   - Multi-tenant boundary verification (Tenant B cannot view Tenant A topology or gaps).
   - RBAC verification across roles (`ADMIN`, `SECURITY_ENGINEER`, `DEVELOPER`, `AUDITOR`).
   - Performance benchmarks on large mock catalogs (500+ endpoints).
2. **Downstream Compatibility Verification:**
   - Verification that Feature 3 consumes `DiscoveredEndpoint` IDs identically to Features 4, 5, 6, and Security Testing.
   - Confirming zero side effects on Feature 1 and Feature 2 regression tests.
3. **Frontend Vitest Suite (`frontend/tests/Feature03_ApiInventory.test.tsx`):**
   - Topology graph rendering with mock nodes and edges.
   - Grouped tree view expansion, searching, and filtering.
   - Lineage drawer opening and parameter mapping display.
   - Gap inspector and testing priority matrix interaction.
4. **End-to-End Regression & Production Build:**
   - Full vitest run (`npm test --prefix frontend`).
   - TypeScript build check (`tsc && vite build`).

---

## 10. Proposed Milestone Breakdown

| Milestone | Title | Scope & Deliverables |
| :--- | :--- | :--- |
| **Milestone 1** | Existing Architecture Inspection & Implementation Proposal | Read-only inspection of Features 1, 2, 4, 5, 6, 26, boundary analysis, and approval of this architectural plan (`FEATURE_03_ARCHITECTURE_PROPOSAL.md`). *(This Milestone)* |
| **Milestone 2** | Domain Logic & Topology Graph Engine | Core backend service (`ApiInventoryMappingService`), lineage resolver, parameter matching engine, orphan/gap detector, and unit tests. |
| **Milestone 3** | REST API Layer & Multi-Tenant Hardening | FastAPI router `/api/v1/inventory/*`, Pydantic schemas, RBAC enforcement, multi-tenant isolation, audit logging, and API integration tests. |
| **Milestone 4** | Interactive Frontend Graph & Grouped Inventory UI | React Flow topology canvas (`ApiTopologyGraph`), custom nodes, grouped tree explorer, filters, and integration with `frontend/src/services/api.ts`. |
| **Milestone 5** | Lineage Inspector, Gap Analysis & Security Prioritization UI | Endpoint lineage drawer, shadow API coverage gap dashboard, testing priority ranking table, and frontend vitest suite. |
| **Milestone 6** | End-to-End Verification & Downstream Integration | Full regression across Features 1, 2, 3, 4, 5, 6, 26, production build verification, and final feature sign-off. |

---

## 11. Exact Files Expected to Change Across Milestones

### Milestone 1:
- `docs/member-1/FEATURE_03_ARCHITECTURE_PROPOSAL.md` (Created)

### Milestone 2:
- `backend/app/features/application_intelligence/api_inventory_mapping/__init__.py` (Created)
- `backend/app/features/application_intelligence/api_inventory_mapping/service.py` (Created)
- `backend/app/features/application_intelligence/api_inventory_mapping/lineage_engine.py` (Created)
- `backend/app/features/application_intelligence/api_inventory_mapping/schemas.py` (Created)
- `backend/tests/test_feature_03_milestone_02.py` (Created)

### Milestone 3:
- `backend/app/api/v1/endpoints/inventory.py` (Created)
- `backend/app/api/v1/api.py` (Register `/inventory` router)
- `shared/contracts/models.py` (Add shared inventory/topology models)
- `backend/tests/test_feature_03_milestone_03.py` (Created)

### Milestone 4:
- `frontend/src/types/index.ts` (Extend with Feature 3 types)
- `frontend/src/services/api.ts` (Add `api.inventory` client methods)
- `frontend/src/components/inventory/ApiTopologyGraph.tsx` (Created)
- `frontend/src/components/inventory/EndpointNode.tsx` (Created)
- `frontend/src/components/inventory/GroupedInventoryTree.tsx` (Created)
- `frontend/src/components/inventory/index.ts` (Created)
- `frontend/src/pages/ApiInventoryPage.tsx` (Created)
- `frontend/src/app/App.tsx` (Register `/inventory` route)
- `frontend/src/components/layout/Sidebar.tsx` (Add navigation item)

### Milestone 5:
- `frontend/src/components/inventory/EndpointLineageDrawer.tsx` (Created)
- `frontend/src/components/inventory/CoverageGapsPanel.tsx` (Created)
- `frontend/src/components/inventory/TestingPriorityMatrix.tsx` (Created)
- `frontend/tests/Feature03_ApiInventory.test.tsx` (Created)

### Milestone 6:
- `backend/tests/test_feature_03_milestone_06.py` (Created)
- Final documentation and verification reports.

---

## 12. Recommendation for Milestone 2

Upon approval of this architecture plan, proceed to **Feature 3 Milestone 2 (Domain Logic & Topology Graph Engine)**:
1. Construct `backend/app/features/application_intelligence/api_inventory_mapping/`.
2. Implement `ApiInventoryMappingService` to synthesize topology nodes, containment edges, and parameter producer-consumer dependencies directly from existing `DiscoveredEndpoint` and `ResourceRelationship` records.
3. Implement orphan route and coverage gap detection algorithms.
4. Verify with comprehensive unit tests in `backend/tests/test_feature_03_milestone_02.py` with zero database migrations.

