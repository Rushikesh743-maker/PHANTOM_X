# PHANTOM-X — Features 7–10: Consolidated Architecture & Implementation Proposal
## Autonomous Test Planning, Counterfactual Attack Laboratory, Attack Chain Intelligence, and AuthN/AuthZ Scenarios

**Domain:** Application Intelligence & Autonomous Security Operations  
**Features Covered:**
- **Feature 7:** Autonomous Test Planning  
- **Feature 8:** Counterfactual Attack Laboratory  
- **Feature 9:** Attack Chain Intelligence  
- **Feature 10:** Authentication & Authorization Scenarios  
**Author:** Member 1  
**Target Branch:** `main`  
**Date:** November 2026  
**Status:** Architecture Proposal Finalized (Documentation Only)  

---

## 1. Executive Summary

Features 1 through 6 established the application intelligence, discovery, and behavioral baseline foundation of PHANTOM-X:
- **Feature 1:** Application registration, multi-environment isolation, and profiling.
- **Feature 2:** Multi-source API endpoint discovery and OpenAPI/Postman specification ingestion.
- **Feature 3:** API topology mapping, parameter lineage analysis, coverage gaps, and testing priorities.
- **Feature 4:** Behavioral Digital Twin, traffic normalization, baseline compilation, and anomaly detection.
- **Feature 5:** Application workflow discovery and sequence graph reconstruction.
- **Feature 6:** Subject-to-resource role mapping, access overlap analysis, and permission discrepancies.

Features 7, 8, 9, and 10 transition PHANTOM-X from passive intelligence into **autonomous, safe, and explainable security operations**:
- **Feature 7 (Autonomous Test Planning):** Aggregates context across Features 1–6 to generate evidence-backed security hypotheses and deterministic, prioritized attack plans—*without executing them*.
- **Feature 8 (Counterfactual Attack Laboratory):** Conducts controlled, read-only differential experiments using synthetic identities to evaluate security invariants (BOLA, tenant isolation, role elevation)—*without unrestricted network execution or un-rollbackable mutations*.
- **Feature 9 (Attack Chain Intelligence):** Synthesizes verified, observed, and inferred findings into multi-stage exploit graphs with strict, granular provenance tracking (`OBSERVED`, `VERIFIED`, `INFERRED`, `HYPOTHETICAL`, `DISPUTED`), distinguishes mixed-evidence paths, and calculates remediation choke points—*without executing attack chains*.
- **Feature 10 (Authentication & Authorization Scenarios):** Compiles exhaustive AuthN/AuthZ scenario matrices (unauthenticated routes, malformed tokens, BOLA, BFLA, tenant leaks) and maps them to concrete endpoint definitions for execution handoff to Feature 8.

This proposal defines the unified architecture, data contracts, safety boundaries, and implementation milestones for all four features, guaranteeing zero duplication of existing infrastructure and full schema compatibility with prior migrations.

---

## 2. Existing Architecture Findings & Component Inventory

A rigorous repository inspection across `backend/app/`, `security-engine/`, `ai-engine/`, and `frontend/src/` revealed substantial existing infrastructure that must be directly reused:

### 2.1 Backend Models & Schema State (`backend/app/models/`)
1. **`AttackPlan` (`backend/app/models/security_test.py`):**
   - Defined in initial migration (`001_initial_schema.py`).
   - Fields: `id`, `scan_id`, `application_id`, `status` (`DRAFT`, `APPROVED`, `EXECUTED`), `scenarios` (JSON array), `approved_by`, `approved_at`, `created_at`, `updated_at`.
   - Reusability: `scenarios` JSON accommodates structured scenario definitions, hypotheses, preconditions, and priority metrics without schema changes.
2. **`SecurityTest` (`backend/app/models/security_test.py`):**
   - Defined in initial migration (`001_initial_schema.py`).
   - Fields: `id`, `plan_id`, `endpoint_id`, `test_category`, `test_parameters` (JSON), `safety_classification` (`SafetyClassification`), `status` (`SecurityTestStatus`), `result_summary`, `created_at`, `updated_at`.
   - Reusability: `test_parameters` JSON holds test hypotheses, synthetic identity assignments, execution fingerprints, and differential expectations.
3. **`AttackChain` (`backend/app/models/attack_chain.py`):**
   - Defined in initial migration (`001_initial_schema.py`).
   - Fields: `id`, `application_id`, `scan_id`, `title`, `description`, `severity` (`AttackChainSeverity`), `nodes` (JSON array), `edges` (JSON array), `is_verified` (Boolean), `created_at`, `updated_at`.
   - Reusability: `nodes` and `edges` JSON arrays store per-node and per-edge provenance labels (`OBSERVED`, `VERIFIED`, `INFERRED`, `HYPOTHETICAL`, `DISPUTED`), confidence scores, and choke-point flags.
4. **`Vulnerability` & `Evidence` (`backend/app/models/vulnerability.py`):**
   - Defined in initial migration (`001_initial_schema.py`).
   - `Vulnerability`: `id`, `organization_id`, `application_id`, `scan_id`, `test_id`, `title`, `severity`, `status` (`DISCOVERED`, `VERIFYING`, `VERIFIED`, `FALSE_POSITIVE`, `MITIGATED`, `RESOLVED`), `endpoint`, `confidence`, `recommendation`, `cwe_id`, `cvss_score`.
   - `Evidence`: `id`, `vulnerability_id`, `test_id`, `request_dump`, `response_dump`, `proof_data` (JSON), `screenshot_url`, `har_entry`.
   - Reusability: `proof_data` JSON stores the complete differential experiment outcome (baseline status, control status, attack status, `AccessDecision`, and field differences).
5. **`ApplicationScopePolicy` & `BlockedExecutionLog` (`backend/app/models/scope_safety.py`):**
   - Added in `002_scope_safety_management.py`. Enforces permitted/excluded URL patterns, rate limits, disallowed methods, and prohibited destructive payloads.

### 2.2 Security Engine Execution & Safety (`security-engine/`)
1. **`ControlledHttpRunner` (`security-engine/execution/http_runner.py`):**
   - Asynchronous, rate-limited HTTP runner integrated directly with `SecuritySafetyPolicy`. Captures raw request and response dumps with millisecond timing.
2. **`SecuritySafetyPolicy` (`security-engine/safety/policy.py`):**
   - The central Safety Guardian. Verifies target host authorization, enforces execution mode (`OBSERVE` vs `ACTIVE_VERIFY`), checks rate limits, and blocks destructive payloads.
3. **Evidence Redaction (`security-engine/evidence/redact.py`):**
   - Mature sanitization suite: `redact_headers`, `redact_body`, `redact_obj`, `redact_text`, and `build_response_dump`. Automatically strips `Authorization`, `Cookie`, `X-API-Key`, and JWT tokens from evidence.
4. **Authorization Probes (`security-engine/checks/authorization/access_probe.py`):**
   - `probe_access`: Implements 3-stage probing (Baseline $\rightarrow$ Control $\rightarrow$ Attack) and defines `AccessDecision` (`ACCESS_GRANTED`, `DENIED`, `PUBLIC`, `BODY_DIFFERS`, `BLOCKED`, `INCONCLUSIVE`).
   - `bodies_equal`: JSON-aware comparison with dynamic `ignore_fields` stripping.
5. **Canonical Verification Pipeline (`security-engine/verification/`):**
   - `SelfChallengingProofEngine` (`security-engine/verification/proof_engine.py`): Executes 4 independent negative-control challenges (reproducibility replays, unauthenticated control, corrupted-token control, and fresh-session control).
   - `verify_and_record()` (`security-engine/verification/pipeline.py`): Bridges check results with proof engine and evidence packaging, returning `VerificationRecord` and mapping outcomes via `to_vulnerability_status` to `VulnerabilityStatus` (`CONFIRMED` $\rightarrow$ `VERIFIED`, `REJECTED` $\rightarrow$ `FALSE_POSITIVE`, `INCONCLUSIVE` / `NEEDS_HUMAN_REVIEW` $\rightarrow$ `VERIFYING`).

### 2.3 AI Engine Intelligence Components (`ai-engine/`)
1. **`PlanningAgent` (`ai-engine/agents/planning_agent/agent.py`):**
   - Pre-existing skeleton for generating scenario lists from input context.
2. **`CounterfactualLab` (`ai-engine/intelligence/counterfactual_lab/lab.py`):**
   - Skeleton for generating differential hypotheses (`CounterfactualHypothesis`).
3. **`AttackGraph` (`ai-engine/intelligence/attack_chain/chain.py`):**
   - Graph representation linking nodes and transitions.

### 2.4 Frontend Visualization State (`frontend/src/`)
- **`@xyflow/react` (v12.3.6):** Fully configured with interactive canvas, controls, minimap, background grid, and edge markers.
- **Reference Graph Views:**
  - `RoleResourceGraphView.tsx`: Demonstrates custom node mapping, provenance color coding, and responsive controls.
  - `TopologyGraphView.tsx`: Demonstrates cluster layout, edge styling, and selection drawers.
  - `AttackChainsPage.tsx`: Currently hosts a hardcoded visual mockup that must be connected to real API contracts.

---

## 3. Feature-by-Feature Responsibilities & Strict Boundaries

To maintain clean modularity and avoid monolithic coupling, each feature is assigned an explicit domain responsibility:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                   FEATURE 7                                            │
│                          Autonomous Test Planning                                      │
│  Context Collection (F1-F6) ──> Hypothesis Generation ──> Deterministic Prioritization │
│  ──> Safety Classification ──> Plan Compilation (DRAFT) ──> Safety Guardian Check      │
│  * Strictly plans tests; NEVER executes HTTP requests or mutates application state *   │
└────────────────────────────────────────┬───────────────────────────────────────────────┘
                                         │ Handoff Approved Plan / Scenarios
                                         ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                   FEATURE 10                                           │
│                   Authentication & Authorization Scenarios                             │
│  Specialized Scenario Catalog:                                                         │
│  - Unauthenticated Routes            - Expired / Unsigned Tokens (alg:none)            │
│  - BFLA / Role Privilege Elevation   - BOLA / Object Resource Ownership Leaks          │
│  - Cross-Tenant Boundary Crossing    - Method-Inconsistent Enforcement                 │
│  * Compiles scenario matrices; delegates execution to Feature 8 *                      │
└────────────────────────────────────────┬───────────────────────────────────────────────┘
                                         │ Formulates Controlled Experiments
                                         ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                   FEATURE 8                                            │
│                      Counterfactual Attack Laboratory                                  │
│  Controlled Differential Experiments: Baseline (Owner) vs Control (None) vs Attack    │
│  - Synthetic Identity Selection      - Invariant Evaluation (AccessDecision)           │
│  - Gated Execution via Runner        - Sanitized Evidence Redaction                    │
│  - Verification Handoff (ProofEngine)- Stateful Gate: ONLY with Verified Reset/Rollback│
│  * Enforces read-only synthetic experiments; NO destructive calls, NO real money *     │
└────────────────────────────────────────┬───────────────────────────────────────────────┘
                                         │ Emits Confirmed Vulnerabilities & Lineage
                                         ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                   FEATURE 9                                            │
│                          Attack Chain Intelligence                                     │
│  Multi-Stage Exploit Graph Construction:                                               │
│  - Correlates Vulnerabilities, Endpoints, Workflows, Roles & Lineage                   │
│  - Strict 5-State Evidence Provenance per Node & Edge (Mixed-Evidence Display Allowed) │
│  - Composite Chain Invariant: Whole path VERIFIED only if all nodes & edges VERIFIED   │
│  - Choke-Point Remediation Analysis  - Interactive Graph Canvas (@xyflow/react)       │
│  * Synthesizes and visualizes exploit chains; NEVER executes attack chains *           │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### 3.1 Feature 7: Autonomous Test Planning
- **Primary Responsibility:** Intelligent test planning without execution.
- **Inputs:** Feature 1 (apps, envs, roles), Feature 2 (endpoints, schemas), Feature 3 (topology, parameter lineage, priority scores), Feature 4 (behavioral baselines, transitions), Feature 5 (workflows), Feature 6 (role mappings).
- **Core Processing:**
  - Evaluates attack surface hotspots and coverage gaps.
  - Generates verifiable security hypotheses based on structural and behavioral evidence.
  - Calculates deterministic priority scores (0–100) combining business impact, exposure risk, and confidence.
  - Classifies safety tier: `SAFE_READ_ONLY`, `LOW_RISK_PROBE`, `STATE_MODIFYING`, `HIGH_RISK_DESTRUCTIVE`.
  - Performs pre-execution validation against `ApplicationScopePolicy` (`ScopeSafetyService.validate_test_execution`).
- **Outputs:** Structured `AttackPlan` (in `DRAFT` status) containing detailed `SecurityTest` scenario records with preconditions, hypotheses, and rationale.

### 3.2 Feature 8: Counterfactual Attack Laboratory
- **Primary Responsibility:** Controlled, empirical invariant evaluation using synthetic identities.
- **Inputs:** Approved `AttackPlan` scenarios from Feature 7 or Feature 10; synthetic identity profiles.
- **Core Processing:**
  - **Read-Only Default:** All experiments default to `SafetyClassification.SAFE_READ_ONLY` (`GET`, `HEAD`, `OPTIONS`).
  - **Stateful Experiment Strict Gating:** Stateful operations (`POST`, `PUT`, `DELETE`, `PATCH`) are permitted **only** in isolated, authorized test environments with:
    1. Explicit human approval (`AttackPlan.status == "APPROVED"` by `ADMIN` or `SECURITY_ENGINEER`).
    2. Reliable, verified automated reset/rollback capability (e.g. database fixture reset, sandbox transaction rollback).
    3. **Enforcement:** If a reliable reset/rollback mechanism is absent, the stateful experiment **must be rejected** immediately with a `SafetyViolationError` logged to `blocked_execution_logs`.
  - Formulates 3-stage differential experiments:
    1. **Baseline:** Request as legitimate resource owner (User A / Tenant A).
    2. **Control:** Request with no authentication (unauthenticated baseline).
    3. **Attack:** Request as unauthorized synthetic identity (User B / Tenant B / lower role).
  - Uses `security-engine/checks/authorization/access_probe.py` and `bodies_equal` with field stripping to evaluate invariants.
  - Computes exact `AccessDecision` (`ACCESS_GRANTED`, `DENIED`, `PUBLIC`, `BODY_DIFFERS`, `BLOCKED`, `INCONCLUSIVE`).
  - Gated by `SecuritySafetyPolicy` via `ControlledHttpRunner`.
  - Redacts sensitive credentials through `security-engine/evidence/redact.py`.
  - **Verification Handoff:** Findings of broken invariants are submitted directly to `security-engine/verification/pipeline.py` (`verify_and_record()`) for self-challenging proof engine corroboration.
- **Outputs:** Sanitized `Evidence` records, invariant evaluation reports, and verified vulnerability findings.

### 3.3 Feature 9: Attack Chain Intelligence
- **Primary Responsibility:** Synthesizing discrete vulnerabilities and behavioral paths into multi-stage attack graphs.
- **Inputs:** Confirmed `Vulnerability` records, Feature 3 parameter lineage, Feature 4 transitions, Feature 5 workflows, Feature 6 role-resource mappings.
- **Core Processing:**
  - Correlates entry conditions (e.g., leaked IDs or unauthenticated endpoints), pivot steps (e.g., BOLA object access), and ultimate consequences (e.g., administrative role takeover or tenant data exfiltration).
  - **Granular Evidence Provenance:** Enforces mandatory evidence provenance on EVERY individual node and edge:
    - `OBSERVED`: Supported by recorded runtime traffic.
    - `VERIFIED`: Confirmed by an executed and passed counterfactual security test.
    - `INFERRED`: Derived from parameter name matching or structural schema overlap.
    - `HYPOTHETICAL`: Proposed attack vector or plausible exploit hypothesis.
    - `DISPUTED`: Contested or refuted edge.
  - **Mixed-Evidence Graph Display:** Graphs containing mixed-evidence paths (e.g., an `OBSERVED` entry leading through an `INFERRED` lineage to a `VERIFIED` finding) are fully displayed on the canvas, each node/edge marked with distinct styling.
  - **Composite Verification Invariant:** A complete attack path or chain is labeled `is_verified = True` **only if every single constituent vulnerability and every transitional edge** has independent `VERIFIED` supporting proof. If any step is `HYPOTHETICAL`, `INFERRED`, or unverified `OBSERVED`, the chain level status is set to `is_verified = False` (or `HYPOTHETICAL_CHAIN`).
  - Computes remediation choke points (minimal vertex cut) to advise where a single code fix disrupts the highest number of exploit paths.
- **Outputs:** `AttackChain` graph models and interactive `@xyflow/react` visualization.

### 3.4 Feature 10: Authentication & Authorization Scenarios
- **Primary Responsibility:** Cataloging, synthesizing, and mapping specialized AuthN/AuthZ test scenarios.
- **Inputs:** Feature 2 endpoints, Feature 6 role permissions, application environment credentials.
- **Core Processing:**
  - Categorizes endpoints into specialized scenario archetypes:
    1. *Unauthenticated access probes* (missing auth header, empty bearer, null bearer).
    2. *Token integrity & lifecycle probes* (expired token, invalid signature, `alg:none` unsigned JWT, malformed bearer).
    3. *Method authorization parity* (`GET` vs `POST` vs `OPTIONS` vs `HEAD`).
    4. *Broken Function Level Authorization (BFLA)* (role elevation probes using synthetic low-privilege roles).
    5. *Broken Object Level Authorization (BOLA/IDOR)* (cross-resource identifier tampering using synthetic peer roles).
    6. *Tenant isolation crossing* (cross-tenant header/organization ID injection).
  - **Safety & Boundary Rule:** Probes strictly utilize approved synthetic accounts provisioned for the application scope. Algorithm confusion (`alg:none`) and token tampering tests are strictly confined to authorized test/staging environments. **Never forge, manipulate, or replay arbitrary production credentials.**
  - Maps concrete endpoints to expected access decisions (`DENIED` vs `PUBLIC`).
  - Hands off structured scenarios to Feature 7 (for plan inclusion) or Feature 8 (for immediate execution).

---

## 4. Shared Architecture & Cross-Feature Data Flow

The following sequence diagram illustrates the lifecycle of autonomous testing from planning to attack graph visualization:

```mermaid
sequenceDiagram
    autonumber
    participant UI as Frontend (React UI)
    participant F7 as Feature 7 (Test Planning)
    participant F10 as Feature 10 (Auth Scenarios)
    participant SG as Feature 26 (Safety Guardian)
    participant F8 as Feature 8 (Counterfactual Lab)
    participant VE as Verification Engine (ProofEngine)
    participant F9 as Feature 9 (Attack Chains)
    participant DB as PostgreSQL Database

    Note over UI, F7: Phase 1: Autonomous Test Planning (No Execution)
    UI->>F7: POST /api/v1/planning/generate (app_id, scan_id)
    F7->>DB: Fetch Context (F1 Apps, F2 Endpoints, F3 Lineage, F4 Baselines, F5 Workflows, F6 Roles)
    F7->>F10: Request AuthN/AuthZ Scenario Matrix
    F10-->>F7: Return Specialized Scenarios (BOLA, BFLA, Token Variations)
    F7->>F7: Synthesize Hypotheses & Prioritize (0-100 deterministic scoring)
    F7->>SG: Validate Scenarios against ScopePolicy (ScopeSafetyService)
    SG-->>F7: Scope & Safety Validation Result (Approved/Blocked)
    F7->>DB: Persist AttackPlan (status: DRAFT) & SecurityTest records
    F7-->>UI: Return Structured Plan for Human / Policy Review

    Note over UI, F8: Phase 2: Human Review & Controlled Counterfactual Testing
    UI->>F7: POST /api/v1/attack-plans/{id}/approve (Human / Policy Sign-Off)
    F7->>DB: Update AttackPlan.status = APPROVED
    UI->>F8: POST /api/v1/counterfactual/execute-experiment (test_id)
    F8->>SG: Safety Gate Check (Target Scope, Rate Limits, Non-Destructive, Rollback Verification)
    alt Stateful without Rollback
        SG-->>F8: REJECT: Stateful experiment lacks reliable rollback mechanism
        F8->>DB: Record BlockedExecutionLog
        F8-->>UI: Experiment Blocked by Safety Guardian
    else Safe Read-Only or Verified Rollback
        SG-->>F8: Safety Gate OK
        F8->>F8: Run 3-Stage Probe (Baseline Owner -> Control None -> Attack Synthetic User)
        F8->>F8: Invariant Differential Evaluation (bodies_equal, AccessDecision)
        F8->>F8: Redact Credentials (security-engine/evidence/redact.py)
        F8->>VE: verify_and_record(result, context, proof_engine)
        VE-->>F8: VerificationRecord (outcome: CONFIRMED / REJECTED / NEEDS_REVIEW)
        F8->>DB: Persist Sanitized Evidence & Vulnerability (status: VERIFIED if CONFIRMED)
        F8-->>UI: Return Experiment Findings & Decision
    end

    Note over UI, F9: Phase 3: Attack Chain Synthesis & Graph Visualization
    UI->>F9: POST /api/v1/attack-chains/synthesize (app_id)
    F9->>DB: Query Vulnerabilities, Lineage Edges, Workflows & Role Discrepancies
    F9->>F9: Correlate Exploit Paths & Assign 5-Label Provenance per Node/Edge
    F9->>F9: Apply Composite Verification Rule (is_verified = True only if ALL steps verified)
    F9->>F9: Calculate Choke-Point Remediations
    F9->>DB: Persist AttackChain (nodes, edges, severity, is_verified)
    F9-->>UI: Return Attack Graph Data
    UI->>UI: Render React Flow Graph with Mixed-Evidence Badges & Legend
```

---

## 5. Database Compatibility & Migration Analysis

### 5.1 Thorough Model Inspection & Field Reusability Analysis

| Existing Model | Canonical Table | Existing Reusable Fields | Proposed Usage for Features 7–10 |
| :--- | :--- | :--- | :--- |
| **`AttackPlan`** | `attack_plans` | `id`, `scan_id`, `application_id`, `status` (`DRAFT`, `APPROVED`, `EXECUTED`), `scenarios` (JSON), `approved_by`, `approved_at` | Stores planned test scenarios inside `scenarios` JSON array (hypotheses, priority scores, safety tiers, and preconditions). Zero schema changes required. |
| **`SecurityTest`** | `security_tests` | `id`, `plan_id`, `endpoint_id`, `test_category`, `test_parameters` (JSON), `safety_classification`, `status`, `result_summary` | Stores experiment parameters, synthetic identity assignments, execution fingerprints, and differential expectations in `test_parameters` JSON. Zero schema changes required. |
| **`AttackChain`** | `attack_chains` | `id`, `application_id`, `scan_id`, `title`, `description`, `severity`, `nodes` (JSON), `edges` (JSON), `is_verified` (Boolean) | Stores graph topology. Each node and edge object inside `nodes` and `edges` JSON contains its own 5-label `provenance`, `confidence`, `evidence_refs`, and `choke_point` flags. Zero schema changes required. |
| **`Evidence`** | `evidences` | `id`, `vulnerability_id`, `test_id`, `request_dump`, `response_dump`, `proof_data` (JSON) | Stores sanitized differential test logs. `proof_data` JSON encapsulates baseline status, control status, attack status, `AccessDecision`, and field differences. Zero schema changes required. |
| **`Vulnerability`** | `vulnerabilities` | `id`, `organization_id`, `application_id`, `scan_id`, `test_id`, `title`, `severity`, `status` (`DISCOVERED`, `VERIFYING`, `VERIFIED`, `FALSE_POSITIVE`), `endpoint`, `confidence`, `recommendation`, `cwe_id`, `cvss_score` | Receives confirmed findings from Feature 8 / Verification Engine with `status=VERIFIED`. Reuses existing status enum values. |

### 5.2 Migration Compatibility: The Zero-Migration Strategy (Recommended)

By leveraging PostgreSQL/SQLite structured JSON columns (`AttackPlan.scenarios`, `SecurityTest.test_parameters`, `AttackChain.nodes`/`edges`, `Evidence.proof_data`), **all four features can be implemented with ZERO new database migrations**:
- **Backward Compatibility:** Preserves existing migration chain cleanly ending at `013_endpoint_discovery.py`.
- **Zero Risk of Migration Lock or Divergence:** Avoids ALTER TABLE locks and preserves all foreign key constraints.
- **Strict Pydantic Typing:** All JSON payloads are validated via strict Pydantic schemas in the application domain layer.

*Decision:* **No migration 014 will be created.** Existing models and JSON fields provide 100% of the storage requirements for Features 7, 8, 9, and 10.

---

## 6. Backend Package Structure

To maintain consistency with Features 1–6, packages are organized cleanly under `backend/app/features/`:

```
backend/app/features/
├── autonomous_testing/                               # Feature 7 & 10 Package
│   ├── __init__.py
│   ├── planning/                                     # Feature 7 Domain
│   │   ├── __init__.py
│   │   ├── service.py                                # Test planning service
│   │   ├── context_aggregator.py                     # Correlates F1-F6 signals
│   │   ├── hypothesis_generator.py                   # Generates hypothesis logic
│   │   ├── prioritizer.py                            # Deterministic 0-100 scoring
│   │   └── schemas.py                                # Pydantic request/response schemas
│   ├── auth_scenarios/                               # Feature 10 Domain
│   │   ├── __init__.py
│   │   ├── service.py                                # Scenario catalog service
│   │   ├── generators/                               # Archetype generators
│   │   │   ├── unauthenticated.py                   # Missing / empty tokens
│   │   │   ├── token_integrity.py                   # Expired / alg:none / garbage
│   │   │   ├── bola_matrix.py                       # Object ownership matrix
│   │   │   ├── bfla_matrix.py                       # Role privilege matrix
│   │   │   └── tenant_isolation.py                  # Cross-org matrix
│   │   └── schemas.py                                # Scenario contract schemas
│   └── routes.py                                     # FastAPI router for F7 & F10
│
├── counterfactual_lab/                               # Feature 8 Package
│   ├── __init__.py
│   ├── service.py                                    # Laboratory execution service
│   ├── experiment_runner.py                          # 3-phase differential probe
│   ├── invariant_evaluator.py                        # AccessDecision evaluator
│   ├── rollback_guard.py                             # Stateful rollback verification gate
│   ├── identity_provider.py                          # Approved synthetic identity selector
│   ├── verification_bridge.py                        # Handoff to ProofEngine
│   ├── schemas.py                                    # Experiment schemas
│   └── routes.py                                     # FastAPI router for F8
│
└── attack_chains/                                    # Feature 9 Package
    ├── __init__.py
    ├── service.py                                    # Attack chain synthesis service
    ├── graph_builder.py                              # Correlates findings & paths
    ├── provenance.py                                 # 5-label evidence provenance
    ├── choke_points.py                               # Graph cut / bottleneck analysis
    ├── schemas.py                                    # Attack graph schemas
    └── routes.py                                     # FastAPI router for F9
```

---

## 7. API Contracts & Endpoints

All endpoints adhere to existing FastAPI, JWT, multi-tenant, and RBAC conventions:

### 7.1 Feature 7: Autonomous Test Planning (`/api/v1/planning`)
- `POST /api/v1/planning/generate`: Generates an intelligent, prioritized `AttackPlan` with hypotheses and safety classifications.
- `GET /api/v1/planning/plans`: Lists generated attack plans filtered by application and scan.
- `GET /api/v1/planning/plans/{plan_id}`: Retrieves detailed plan with scenarios and explanations.
- `POST /api/v1/planning/plans/{plan_id}/approve`: Approves a draft plan for execution under Central Safety Policy.
- `POST /api/v1/planning/plans/{plan_id}/reject`: Rejects a plan or specific scenarios with notes.

### 7.2 Feature 8: Counterfactual Attack Laboratory (`/api/v1/counterfactual`)
- `POST /api/v1/counterfactual/experiments`: Defines a new controlled differential experiment.
- `POST /api/v1/counterfactual/experiments/{test_id}/run`: Executes an approved experiment through `ControlledHttpRunner` and records sanitized evidence. Enforces the stateful reset/rollback gate.
- `GET /api/v1/counterfactual/experiments`: Lists experiment results and invariant decisions.
- `GET /api/v1/counterfactual/experiments/{test_id}`: Retrieves differential breakdown and sanitized dumps.

### 7.3 Feature 9: Attack Chain Intelligence (`/api/v1/attack-chains`)
- `POST /api/v1/attack-chains/synthesize`: Synthesizes multi-stage exploit paths from confirmed findings and lineage.
- `GET /api/v1/attack-chains`: Lists synthesized attack chains with severity and verification status.
- `GET /api/v1/attack-chains/{chain_id}`: Retrieves the complete graph structure (nodes, edges, evidence labels, choke points).
- `GET /api/v1/attack-chains/{chain_id}/choke-points`: Retrieves prioritized mitigation recommendations.

### 7.4 Feature 10: Authentication & Authorization Scenarios (`/api/v1/auth-scenarios`)
- `GET /api/v1/auth-scenarios/matrix`: Compiles and retrieves the full AuthN/AuthZ scenario matrix for an application.
- `POST /api/v1/auth-scenarios/generate-tests`: Converts scenario definitions into structured `SecurityTest` candidates for Feature 7 planning.
- `GET /api/v1/auth-scenarios/summary`: Retrieves metric breakdown of routes by auth archetype (BOLA, BFLA, Public, Protected).

---

## 8. Frontend Component & Page Structure

Reuses `@xyflow/react`, Recharts, and Tailwind CSS conventions:

```
frontend/src/
├── pages/
│   ├── AttackChainsPage.tsx                          # Upgraded Feature 9 Exploit Canvas
│   ├── TestPlanningPage.tsx                          # Feature 7 Plan Review & Approval
│   └── CounterfactualLabPage.tsx                     # Feature 8 Experiment Inspector
│
├── components/
│   ├── attack-chains/                                # Feature 9 Components
│   │   ├── AttackChainGraphView.tsx                  # React Flow interactive canvas
│   │   ├── AttackNodeComponent.tsx                   # Custom node with severity & phase
│   │   ├── EvidenceBadge.tsx                         # OBSERVED, VERIFIED, INFERRED, etc.
│   │   ├── ChokePointAlert.tsx                       # Bottleneck mitigation drawer
│   │   └── ChainLegend.tsx                           # Provenance & severity legend
│   │
│   ├── planning/                                     # Feature 7 Components
│   │   ├── PlanGeneratorModal.tsx                    # Plan configuration dialog
│   │   ├── ScenarioPriorityTable.tsx                 # Deterministic ranking table
│   │   ├── HypothesisDetailDrawer.tsx                # Rationale & precondition viewer
│   │   └── SafetyGuardianBadge.tsx                   # Scope validation status
│   │
│   └── counterfactual/                               # Feature 8 & 10 Components
│       ├── ExperimentComparisonView.tsx              # Baseline vs Attack side-by-side
│       ├── AccessDecisionPill.tsx                    # ACCESS_GRANTED, DENIED badge
│       ├── AuthScenarioMatrixTable.tsx               # Feature 10 Archetype explorer
│       └── RedactedEvidenceViewer.tsx                # Sanitized request/response viewer
```

---

## 9. Feature 7–10 Integration Contracts & Verification Handoff

The contract interfaces between the four features are strictly typed using Pydantic:

### 9.1 Feature 7 $\rightarrow$ Feature 8 Contract (`PlannedScenarioContract`)
```python
class PlannedScenarioContract(BaseModel):
    scenario_id: str
    endpoint_id: uuid.UUID
    target_url: str
    http_method: str
    test_category: str  # BOLA, BFLA, BROKEN_AUTH, etc.
    safety_classification: SafetyClassification
    hypothesis: str
    priority_score: float
    required_identities: List[str]  # e.g. ["owner_token", "attacker_token"]
    expected_decision: str          # e.g. "DENIED"
    requires_state_rollback: bool = False
    rollback_mechanism: Optional[str] = None
```

### 9.2 Feature 8 $\rightarrow$ Verification Engine Contract
```python
# Feature 8 utilizes the canonical verification pipeline:
from verification.pipeline import verify_and_record, VerificationRecord
from verification.proof_engine import SelfChallengingProofEngine

async def handoff_to_verification(
    check_result: SecurityCheckResult,
    check_context: SecurityCheckContext,
    proof_engine: SelfChallengingProofEngine,
    collector: EvidenceCollector,
) -> Optional[VerificationRecord]:
    """Handoff confirmed finding to the canonical proof engine for independent reproduction."""
    return await verify_and_record(
        result=check_result,
        context=check_context,
        engine=proof_engine,
        collector=collector,
    )
```

### 9.3 Feature 9 Provenance Contract (`AttackEdgeContract`)
```python
class ProvenanceType(str, Enum):
    OBSERVED = "OBSERVED"
    VERIFIED = "VERIFIED"
    INFERRED = "INFERRED"
    HYPOTHETICAL = "HYPOTHETICAL"
    DISPUTED = "DISPUTED"

class AttackNodeContract(BaseModel):
    node_id: str
    label: str
    node_type: str  # ENDPOINT, VULNERABILITY, IDENTITY, ROLE, WORKFLOW
    provenance: ProvenanceType
    confidence: float
    evidence_refs: List[uuid.UUID] = Field(default_factory=list)
    is_choke_point: bool = False

class AttackEdgeContract(BaseModel):
    edge_id: str
    source_node_id: str
    target_node_id: str
    provenance: ProvenanceType
    confidence: float
    evidence_refs: List[uuid.UUID] = Field(default_factory=list)
    transition_mechanism: str
```

### 9.4 Feature 10 $\rightarrow$ Feature 7 Contract (`AuthScenarioCandidate`)
```python
class AuthScenarioArchetype(str, Enum):
    UNAUTHENTICATED = "UNAUTHENTICATED"
    INVALID_TOKEN = "INVALID_TOKEN"
    UNSIGNED_JWT = "UNSIGNED_JWT"
    BOLA_IDOR = "BOLA_IDOR"
    BFLA_ELEVATION = "BFLA_ELEVATION"
    TENANT_CROSSING = "TENANT_CROSSING"

class AuthScenarioCandidate(BaseModel):
    endpoint_id: uuid.UUID
    archetype: AuthScenarioArchetype
    recommended_parameters: Dict[str, Any]
    target_role: Optional[str]
    expected_safe_status: int
    is_read_only: bool = True
```

---

## 10. Safety & Authorization Boundaries

Security testing systems must be inherently safe by construction:

1. **Safety Guardian Gate:**
   - Every planned scenario is vetted against `ScopeSafetyService.validate_test_execution`.
   - Any scenario targeting an unapproved host, excluded path, or disallowed HTTP method is blocked with an audit entry in `blocked_execution_logs`.
2. **Strict Non-Destructive Invariant:**
   - Real money transactions, bookings, cancellations, deletions, payments, or balance transfers are **strictly prohibited**.
   - Probes use synthetic test objects in isolated staging/test environments.
3. **Stateful Experiment Rollback Gate:**
   - Read-only experiments (`GET`, `HEAD`, `OPTIONS`) are the default.
   - Stateful experiments (`POST`, `PUT`, `DELETE`, `PATCH`) require:
     1. Prior human approval (`status == "APPROVED"`).
     2. An explicit, verifiable rollback mechanism.
     3. If no rollback mechanism is available, the experiment **must be rejected** immediately.
4. **Execution Gating via Central Runner:**
   - Probes flow exclusively through `ControlledHttpRunner` with `SecuritySafetyPolicy`.
   - Direct calls to `httpx`, `requests`, or raw sockets outside the controlled runner are prohibited.
5. **Mandatory Credential Redaction:**
   - All Authorization headers, Cookies, API keys, and JWT signatures are redacted before persistence in database records or UI presentation.
6. **Authentication Testing Isolation:**
   - All credentials used must be pre-approved synthetic identities.
   - Token tampering, algorithm-confusion (`alg:none`), and expired token tests are strictly isolated to authorized test environments. **Never test or manipulate real production credentials.**

---

## 11. Detailed Implementation Milestones

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ MILESTONE 1: Consolidated Architecture Proposal Finalization (Current)                 │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ MILESTONE 2: Feature 7 — Autonomous Test Planning Backend                              │
│ - Exact Files:                                                                         │
│   backend/app/features/autonomous_testing/planning/service.py                          │
│   backend/app/features/autonomous_testing/planning/context_aggregator.py               │
│   backend/app/features/autonomous_testing/planning/hypothesis_generator.py             │
│   backend/app/features/autonomous_testing/planning/prioritizer.py                      │
│   backend/app/features/autonomous_testing/planning/schemas.py                          │
│   backend/app/api/v1/endpoints/attack_plans.py (router updates)                         │
│ - Reused Models/Services: AttackPlan, SecurityTest, DiscoveredEndpoint,                │
│   BehavioralBaseline, DiscoveredWorkflow, RoleResourceMapping, ScopeSafetyService.     │
│ - Database: Zero migrations. Scenarios persisted in AttackPlan.scenarios JSON.         │
│ - API Contracts: POST /api/v1/planning/generate, GET /api/v1/planning/plans,           │
│   POST /api/v1/planning/plans/{id}/approve.                                             │
│ - Smoke Check: Generate plan for multi-endpoint app; verify deterministic 0-100 score  │
│   and confirm ZERO network calls are made.                                             │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ MILESTONE 3: Feature 10 — Authentication & Authorization Scenarios Backend             │
│ - Exact Files:                                                                         │
│   backend/app/features/autonomous_testing/auth_scenarios/service.py                    │
│   backend/app/features/autonomous_testing/auth_scenarios/generators/*.py               │
│   backend/app/features/autonomous_testing/auth_scenarios/schemas.py                    │
│   backend/app/api/v1/endpoints/auth_scenarios.py (new router)                          │
│ - Reused Models/Services: DiscoveredEndpoint, RoleResourceMapping, UserRole.           │
│ - Database: Zero migrations.                                                           │
│ - API Contracts: GET /api/v1/auth-scenarios/matrix, POST /generate-tests.              │
│ - Smoke Check: Compile matrix; verify unauth, invalid token, BOLA, BFLA scenarios       │
│   generated with expected status 401/403/404.                                          │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ MILESTONE 4: Feature 8 — Counterfactual Attack Laboratory Backend                      │
│ - Exact Files:                                                                         │
│   backend/app/features/counterfactual_lab/service.py                                   │
│   backend/app/features/counterfactual_lab/experiment_runner.py                         │
│   backend/app/features/counterfactual_lab/invariant_evaluator.py                       │
│   backend/app/features/counterfactual_lab/rollback_guard.py                            │
│   backend/app/features/counterfactual_lab/schemas.py                                   │
│   backend/app/api/v1/endpoints/counterfactual.py (new router)                          │
│ - Reused Models/Services: ControlledHttpRunner, SecuritySafetyPolicy, access_probe,   │
│   redact.py, verify_and_record (ProofEngine), Evidence, Vulnerability.                 │
│ - Database: Zero migrations. Differential proof stored in Evidence.proof_data JSON.    │
│ - API Contracts: POST /api/v1/counterfactual/experiments/{id}/run.                     │
│ - Smoke Check: Execute read-only probe; verify AccessDecision, credential redaction,   │
│   and rejection of stateful test without rollback mechanism.                           │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ MILESTONE 5: Feature 9 — Attack Chain Intelligence Backend                             │
│ - Exact Files:                                                                         │
│   backend/app/features/attack_chains/service.py                                        │
│   backend/app/features/attack_chains/graph_builder.py                                  │
│   backend/app/features/attack_chains/provenance.py                                     │
│   backend/app/features/attack_chains/choke_points.py                                   │
│   backend/app/features/attack_chains/schemas.py                                        │
│   backend/app/api/v1/endpoints/attack_chains.py (router updates)                       │
│ - Reused Models/Services: AttackChain, Vulnerability, Evidence, ResourceRelationship,  │
│   DiscoveredWorkflow, LineageEngine.                                                   │
│ - Database: Zero migrations. Topology stored in AttackChain.nodes/edges JSON.          │
│ - API Contracts: POST /api/v1/attack-chains/synthesize, GET /attack-chains/{id}.       │
│ - Smoke Check: Synthesize chain; verify 5 evidence labels assigned per node/edge, and  │
│   confirm composite is_verified is False when intermediate steps are unverified.       │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ MILESTONE 6: Frontend Implementation (All 4 Features)                                  │
│ - Exact Files:                                                                         │
│   frontend/src/pages/AttackChainsPage.tsx (upgrade mock to live React Flow canvas)     │
│   frontend/src/pages/TestPlanningPage.tsx (new page)                                   │
│   frontend/src/pages/CounterfactualLabPage.tsx (new page)                              │
│   frontend/src/components/attack-chains/*.tsx                                          │
│   frontend/src/components/planning/*.tsx                                               │
│   frontend/src/components/counterfactual/*.tsx                                         │
│   frontend/src/services/api.ts (add planning, counterfactual, auth-scenarios)          │
│   frontend/src/types/*.ts                                                              │
│ - Reused Libraries: @xyflow/react, lucide-react, recharts, tailwindcss.                │
│ - Smoke Check: Render graph canvas with evidence badges; sort priority table; verify   │
│   production build passes (npm run build).                                             │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ MILESTONE 7: Consolidated Testing & Integration Closure                                │
│ - Exact Files:                                                                         │
│   backend/tests/test_feature_07_autonomous_planning.py                                 │
│   backend/tests/test_feature_08_counterfactual_lab.py                                  │
│   backend/tests/test_feature_09_attack_chains.py                                       │
│   backend/tests/test_feature_10_auth_scenarios.py                                      │
│   frontend/tests/Feature07_to_10_Integration.test.tsx                                  │
│ - Reused Test Infrastructure: conftest.py, TestingSessionLocal, ASGITransport.         │
│ - Smoke Check: Full cross-feature lifecycle passes: Plan -> Matrix -> Lab Experiment   │
│   -> Proof Engine Handoff -> Chain Synthesis -> UI Render.                             │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 13. Explicit List of Existing Components That Must NOT Be Duplicated

To preserve architectural integrity, engineers must reuse the following canonical implementations:

1. **Do NOT implement a raw HTTP client.**  
   *Must reuse:* `ControlledHttpRunner` (`security-engine/execution/http_runner.py`).
2. **Do NOT reimplement host authorization, rate limiting, or destructive checks.**  
   *Must reuse:* `SecuritySafetyPolicy` (`security-engine/safety/policy.py`) and `ScopeSafetyService` (`backend/app/services/scope_safety_service.py`).
3. **Do NOT implement credential masking or header redaction regexes.**  
   *Must reuse:* `security-engine/evidence/redact.py` (`redact_headers`, `redact_body`, `build_response_dump`).
4. **Do NOT reimplement BOLA, RBAC, or Tenant differential probing.**  
   *Must reuse:* `probe_access`, `bodies_equal`, and `AccessDecision` (`security-engine/checks/authorization/access_probe.py`).
5. **Do NOT invent a duplicate verification engine.**  
   *Must reuse:* `SelfChallengingProofEngine` (`security-engine/verification/proof_engine.py`) and `verify_and_record()` (`security-engine/verification/pipeline.py`).
6. **Do NOT create duplicate tables for attack plans, security tests, or chains.**  
   *Must reuse:* Existing `attack_plans`, `security_tests`, and `attack_chains` tables via their JSON fields.
7. **Do NOT build a second canvas library.**  
   *Must reuse:* Installed `@xyflow/react` and layout conventions from `TopologyGraphView.tsx` and `RoleResourceGraphView.tsx`.
8. **Do NOT execute tests during planning (Feature 7) or chain synthesis (Feature 9).**  
   *Must preserve:* Clear separation between planning (F7), scenario definition (F10), controlled execution (F8), and graph synthesis (F9).
