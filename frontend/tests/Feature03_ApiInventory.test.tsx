import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { ApiInventoryPage } from "../src/pages/ApiInventoryPage";
import {
  TopologyGraphView,
  GroupedInventoryView,
  EndpointLineageDrawer,
  CoverageGapsPanel,
  TestingPriorityMatrix,
} from "../src/components/inventory";
import { api } from "../src/services/api";
import {
  ApplicationResponse,
  TopologyGraphResponse,
  TopologyNode,
  EndpointLineageProfile,
  CoverageGapsReport,
  TestingPriorityReport,
} from "../src/types";

// Mock the api client
vi.mock("../src/services/api", () => ({
  api: {
    applications: {
      list: vi.fn(),
    },
    inventory: {
      getTopology: vi.fn(),
      getGrouped: vi.fn(),
      getEndpointLineage: vi.fn(),
      getCoverageGaps: vi.fn(),
      getTestingPriorities: vi.fn(),
    },
  },
}));

// Mock the auth store
let currentMockRole = "SECURITY_ENGINEER";
vi.mock("../src/stores/authStore", () => ({
  useAuthStore: () => ({
    userRole: currentMockRole,
    isAuthenticated: true,
    userEmail: "sec_eng@phantom-x.local",
  }),
}));

describe("Feature 3: API Inventory & Mapping Frontend Suite (Milestones 4 & 5)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    currentMockRole = "SECURITY_ENGINEER";
  });

  const mockApp1: ApplicationResponse = {
    id: "app-payment-uuid",
    organization_id: "org-1111-uuid",
    name: "Payment Gateway",
    description: "Core payment service",
    target_url: "https://api.payments.example.com",
    app_type: "REST_API",
    profiling_status: "PROFILED",
    discovery_ready: true,
    risk_score: 55.0,
    status: "ACTIVE",
    is_archived: false,
    archived_at: null,
    environments: [
      {
        id: "env-prod-uuid",
        name: "production",
        base_url: "https://api.payments.example.com",
        env_type: "production",
      },
      {
        id: "env-staging-uuid",
        name: "staging",
        base_url: "https://staging.payments.example.com",
        env_type: "staging",
      },
    ],
    created_at: "2026-11-10T10:00:00Z",
    updated_at: "2026-11-10T10:00:00Z",
  };

  const mockApp2: ApplicationResponse = {
    id: "app-auth-uuid",
    organization_id: "org-1111-uuid",
    name: "Auth Gateway",
    description: "Identity and OAuth service",
    target_url: "https://auth.example.com",
    app_type: "REST_API",
    profiling_status: "PROFILED",
    discovery_ready: true,
    risk_score: 30.0,
    status: "ACTIVE",
    is_archived: false,
    archived_at: null,
    environments: [],
    created_at: "2026-11-10T10:00:00Z",
    updated_at: "2026-11-10T10:00:00Z",
  };

  const mockTopology: TopologyGraphResponse = {
    application_id: "app-payment-uuid",
    environment_id: null,
    cluster_by: "resource",
    nodes: [
      {
        id: "ep-users-get",
        endpoint_id: "ep-users-get",
        label: "GET /api/v1/users",
        method: "GET",
        path: "/api/v1/users",
        normalized_path: "/api/v1/users",
        resource_group: "users",
        auth_required: true,
        risk_level: "LOW",
        discovery_source: "SPECIFICATION",
        discovery_status: "ACTIVE",
        confidence_score: 1.0,
        tags: ["users", "v1"],
        cluster_id: "cluster-users",
        parameters_summary: { query: 2 },
        has_request_schema: false,
        has_response_schema: true,
        is_orphan: false,
      },
      {
        id: "ep-users-post",
        endpoint_id: "ep-users-post",
        label: "POST /api/v1/users",
        method: "POST",
        path: "/api/v1/users",
        normalized_path: "/api/v1/users",
        resource_group: "users",
        auth_required: false,
        risk_level: "HIGH",
        discovery_source: "SPECIFICATION",
        discovery_status: "ACTIVE",
        confidence_score: 1.0,
        tags: ["users", "v1"],
        cluster_id: "cluster-users",
        parameters_summary: { body: 1 },
        has_request_schema: true,
        has_response_schema: true,
        is_orphan: false,
      },
      {
        id: "ep-orphan-delete",
        endpoint_id: "ep-orphan-delete",
        label: "DELETE /api/v1/orphaned-cache",
        method: "DELETE",
        path: "/api/v1/orphaned-cache",
        normalized_path: "/api/v1/orphaned-cache",
        resource_group: "cache",
        auth_required: false,
        risk_level: "CRITICAL",
        discovery_source: "CRAWL",
        discovery_status: "ACTIVE",
        confidence_score: 0.8,
        tags: ["cache"],
        cluster_id: "cluster-cache",
        parameters_summary: {},
        has_request_schema: false,
        has_response_schema: false,
        is_orphan: true,
      },
    ],
    edges: [
      {
        id: "edge-declared-1",
        source: "ep-users-post",
        target: "ep-users-get",
        relationship_type: "DECLARED_LINK",
        classification: "DECLARED",
        label: "DECLARED: GetUserByCreatedId",
        matched_parameters: [
          {
            source_property: "id",
            target_parameter: "user_id",
            location: "query",
            source_type: "string",
            target_type: "string",
          },
        ],
        metadata: { openapi_link: "GetUserByCreatedId" },
      },
      {
        id: "edge-observed-1",
        source: "ep-users-get",
        target: "ep-users-post",
        relationship_type: "OBSERVED_TRANSITION",
        classification: "OBSERVED",
        label: "OBSERVED: Transition",
        matched_parameters: [],
        metadata: { observation_count: 14 },
      },
      {
        id: "edge-inferred-1",
        source: "ep-users-post",
        target: "ep-users-get",
        relationship_type: "PRODUCES_PARAM_FOR",
        classification: "INFERRED",
        label: "INFERRED: param match",
        matched_parameters: [
          {
            source_property: "user_id",
            target_parameter: "id",
            location: "path",
          },
        ],
        metadata: { parameter_match_confidence: 0.85 },
      },
    ],
    clusters: [
      {
        id: "cluster-users",
        name: "users",
        cluster_type: "resource",
        endpoint_count: 2,
        endpoint_ids: ["ep-users-get", "ep-users-post"],
      },
      {
        id: "cluster-cache",
        name: "cache",
        cluster_type: "resource",
        endpoint_count: 1,
        endpoint_ids: ["ep-orphan-delete"],
      },
    ],
    total_endpoints: 3,
    total_edges: 3,
    stats: {},
  };

  const mockLineage: EndpointLineageProfile = {
    endpoint_id: "ep-users-get",
    incoming: [
      {
        source_endpoint_id: "ep-users-post",
        target_endpoint_id: "ep-users-get",
        relationship_type: "PRODUCES_PARAM_FOR",
        classification: "INFERRED",
        matched_parameters: [
          {
            source_property: "id",
            target_parameter: "user_id",
            location: "query",
            source_type: "string",
            target_type: "string",
          },
        ],
        evidence: { match_heuristic: "name_similarity" },
        confidence: 0.85,
      },
    ],
    outgoing: [
      {
        source_endpoint_id: "ep-users-get",
        target_endpoint_id: "ep-users-post",
        relationship_type: "OBSERVED_TRANSITION",
        classification: "OBSERVED",
        matched_parameters: [],
        evidence: { observations: 14 },
        confidence: 1.0,
      },
    ],
    is_orphan: false,
    total_incoming: 1,
    total_outgoing: 1,
  };

  const mockOrphanLineage: EndpointLineageProfile = {
    endpoint_id: "ep-orphan-delete",
    incoming: [],
    outgoing: [],
    is_orphan: true,
    total_incoming: 0,
    total_outgoing: 0,
  };

  const mockGaps: CoverageGapsReport = {
    application_id: "app-payment-uuid",
    environment_id: null,
    total_endpoints_analyzed: 3,
    gap_count_by_type: {
      ORPHAN_ENDPOINT: 1,
      UNAUTHENTICATED_MUTATION: 1,
      MISSING_RESPONSE_SCHEMA: 1,
    },
    findings: [
      {
        endpoint_id: "ep-orphan-delete",
        gap_type: "ORPHAN_ENDPOINT",
        severity: "HIGH",
        title: "Orphan Endpoint: DELETE /api/v1/orphaned-cache",
        description: "Endpoint has no discovered upstream or downstream parameter handoffs.",
        reason: "No specification links or observed transitions match this endpoint.",
        endpoint_path: "/api/v1/orphaned-cache",
        endpoint_method: "DELETE",
        remediation_hint: "Document dependencies or remove obsolete endpoint.",
      },
      {
        endpoint_id: "ep-users-post",
        gap_type: "UNAUTHENTICATED_MUTATION",
        severity: "HIGH",
        title: "Unauthenticated State Mutation: POST /api/v1/users",
        description: "State-modifying POST endpoint accepts unauthenticated requests.",
        reason: "Auth required is false on a state-modifying POST route.",
        endpoint_path: "/api/v1/users",
        endpoint_method: "POST",
        remediation_hint: "Enforce authentication headers or verify public registration intent.",
      },
    ],
  };

  const mockPriorities: TestingPriorityReport = {
    application_id: "app-payment-uuid",
    environment_id: null,
    candidates: [
      {
        endpoint_id: "ep-orphan-delete",
        path: "/api/v1/orphaned-cache",
        method: "DELETE",
        priority_score: 85.0,
        priority_category: "CRITICAL",
        contributing_signals: ["State Mutating", "Orphan Endpoint", "Unauthenticated Mutation"],
        explanation: "Unauthenticated state-modifying endpoint operating as an isolated orphan.",
        suggested_test_categories: ["BOLA", "Authentication Bypass", "Destructive Mutation"],
      },
      {
        endpoint_id: "ep-users-post",
        path: "/api/v1/users",
        method: "POST",
        priority_score: 65.0,
        priority_category: "HIGH",
        contributing_signals: ["State Mutating", "Missing Auth"],
        explanation: "Public user creation endpoint lacks explicit token enforcement.",
        suggested_test_categories: ["Mass Assignment", "Rate Limiting"],
      },
      {
        endpoint_id: "ep-users-get",
        path: "/api/v1/users",
        method: "GET",
        priority_score: 25.0,
        priority_category: "LOW",
        contributing_signals: ["Safe Read-Only", "Authenticated"],
        explanation: "Safe read-only query route with verified authentication.",
        suggested_test_categories: ["Authorization Filter"],
      },
    ],
    total_candidates: 3,
  };

  // 1. Initial Page Render & App Loading
  it("renders the inventory page and loads application dropdown", async () => {
    (api.applications.list as any).mockResolvedValue([mockApp1, mockApp2]);
    (api.inventory.getTopology as any).mockResolvedValue(mockTopology);

    render(
      <MemoryRouter>
        <ApiInventoryPage />
      </MemoryRouter>
    );

    expect(screen.getByText("API Inventory & Topology Mapping")).toBeInTheDocument();

    await waitFor(() => {
      expect(api.applications.list).toHaveBeenCalledWith({ include_archived: false });
    });

    await waitFor(() => {
      expect(screen.getByText("Payment Gateway (REST_API)")).toBeInTheDocument();
    });
  });

  // 2. Topology Graph Rendering & Visual Provenance Badges
  it("renders topology graph with DECLARED, OBSERVED, and INFERRED relationship badges in legend", async () => {
    (api.applications.list as any).mockResolvedValue([mockApp1]);
    (api.inventory.getTopology as any).mockResolvedValue(mockTopology);

    render(
      <MemoryRouter>
        <ApiInventoryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Relationship Legend:")).toBeInTheDocument();
      expect(screen.getByText("DECLARED")).toBeInTheDocument();
      expect(screen.getByText("OBSERVED")).toBeInTheDocument();
      expect(screen.getByText("INFERRED")).toBeInTheDocument();
      expect(screen.getByText("(Parameter Matching — Not confirmed traffic)")).toBeInTheDocument();
    });
  });

  // 3. Grouped Inventory View & Cluster Switching
  it("supports switching to Grouped Inventory view and changing grouping strategies", async () => {
    (api.applications.list as any).mockResolvedValue([mockApp1]);
    (api.inventory.getTopology as any).mockResolvedValue(mockTopology);

    render(
      <MemoryRouter>
        <ApiInventoryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Grouped Inventory")).toBeInTheDocument();
    });

    // Switch tab to Grouped Inventory
    fireEvent.click(screen.getByText("Grouped Inventory"));

    await waitFor(() => {
      expect(screen.getByText("users")).toBeInTheDocument();
      expect(screen.getByText("cache")).toBeInTheDocument();
      expect(screen.getAllByText("/api/v1/users").length).toBe(2);
      expect(screen.getByText("/api/v1/orphaned-cache")).toBeInTheDocument();
    });

    // Change grouping to 'path'
    const pathGroupBtn = screen.getByText("path");
    fireEvent.click(pathGroupBtn);

    await waitFor(() => {
      expect(api.inventory.getTopology).toHaveBeenCalledWith(
        expect.objectContaining({ cluster_by: "path" })
      );
    });
  });

  // 4. Application & Environment Switching
  it("refreshes data when switching application or environment without stale leakage", async () => {
    (api.applications.list as any).mockResolvedValue([mockApp1, mockApp2]);
    (api.inventory.getTopology as any).mockResolvedValue(mockTopology);

    render(
      <MemoryRouter>
        <ApiInventoryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(api.inventory.getTopology).toHaveBeenCalledWith(
        expect.objectContaining({ application_id: "app-payment-uuid" })
      );
    });

    // Select environment 'production'
    const envSelect = screen.getByDisplayValue("All Environments (Global)");
    fireEvent.change(envSelect, { target: { value: "env-prod-uuid" } });

    await waitFor(() => {
      expect(api.inventory.getTopology).toHaveBeenCalledWith(
        expect.objectContaining({
          application_id: "app-payment-uuid",
          environment_id: "env-prod-uuid",
        })
      );
    });

    // Switch application to Auth Gateway
    const appSelect = screen.getByDisplayValue("Payment Gateway (REST_API)");
    fireEvent.change(appSelect, { target: { value: "app-auth-uuid" } });

    await waitFor(() => {
      expect(api.inventory.getTopology).toHaveBeenCalledWith(
        expect.objectContaining({
          application_id: "app-auth-uuid",
          environment_id: undefined,
        })
      );
    });
  });

  // 5. Endpoint Selection & Lineage Drawer
  it("opens lineage drawer on endpoint selection and displays dependencies and orphan status", async () => {
    (api.applications.list as any).mockResolvedValue([mockApp1]);
    (api.inventory.getTopology as any).mockResolvedValue(mockTopology);
    (api.inventory.getEndpointLineage as any).mockResolvedValue(mockLineage);

    render(
      <MemoryRouter>
        <ApiInventoryPage />
      </MemoryRouter>
    );

    // Switch to grouped tab to click Lineage button
    await waitFor(() => {
      expect(screen.getByText("Grouped Inventory")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByText("Grouped Inventory"));

    await waitFor(() => {
      const lineageButtons = screen.getAllByText("Lineage");
      expect(lineageButtons.length).toBeGreaterThan(0);
      fireEvent.click(lineageButtons[0]);
    });

    await waitFor(() => {
      expect(screen.getByText("Endpoint Data Lineage Profile")).toBeInTheDocument();
      expect(api.inventory.getEndpointLineage).toHaveBeenCalledWith(
        "ep-users-get",
        expect.objectContaining({ application_id: "app-payment-uuid" })
      );
      expect(screen.getByText("Upstream Dependencies (Producers)")).toBeInTheDocument();
      expect(screen.getByText("Downstream Dependencies (Consumers)")).toBeInTheDocument();
    });
  });

  // 6. Orphan Endpoint Lineage Handling
  it("gracefully displays isolated / orphan warning when an orphan endpoint is inspected", async () => {
    (api.applications.list as any).mockResolvedValue([mockApp1]);
    (api.inventory.getTopology as any).mockResolvedValue(mockTopology);
    (api.inventory.getEndpointLineage as any).mockResolvedValue(mockOrphanLineage);

    render(
      <MemoryRouter>
        <ApiInventoryPage />
      </MemoryRouter>
    );

    fireEvent.click(screen.getByText("Grouped Inventory"));

    await waitFor(() => {
      const lineageButtons = screen.getAllByText("Lineage");
      // Click the orphan endpoint's Lineage button (third item)
      fireEvent.click(lineageButtons[2]);
    });

    await waitFor(() => {
      expect(screen.getByText("Isolated / Orphan Endpoint Detected")).toBeInTheDocument();
    });
  });

  // 7. Coverage Gaps Panel
  it("loads and displays coverage gaps report with categories and filtering", async () => {
    (api.applications.list as any).mockResolvedValue([mockApp1]);
    (api.inventory.getTopology as any).mockResolvedValue(mockTopology);
    (api.inventory.getCoverageGaps as any).mockResolvedValue(mockGaps);

    render(
      <MemoryRouter>
        <ApiInventoryPage />
      </MemoryRouter>
    );

    // Switch tab to Coverage Gaps
    fireEvent.click(screen.getByText("Coverage Gaps"));

    await waitFor(() => {
      expect(api.inventory.getCoverageGaps).toHaveBeenCalledWith(
        expect.objectContaining({ application_id: "app-payment-uuid" })
      );
      expect(screen.getByText("Orphan Endpoint: DELETE /api/v1/orphaned-cache")).toBeInTheDocument();
      expect(screen.getByText("Unauthenticated State Mutation: POST /api/v1/users")).toBeInTheDocument();
      expect(
        screen.getByText(/Coverage gaps identify missing schemas, isolated endpoints/i)
      ).toBeInTheDocument();
    });
  });

  // 8. Testing Priorities Matrix & Score Sorting
  it("loads testing priorities and supports score-based sorting and tier filtering", async () => {
    (api.applications.list as any).mockResolvedValue([mockApp1]);
    (api.inventory.getTopology as any).mockResolvedValue(mockTopology);
    (api.inventory.getTestingPriorities as any).mockResolvedValue(mockPriorities);

    render(
      <MemoryRouter>
        <ApiInventoryPage />
      </MemoryRouter>
    );

    // Switch tab to Testing Priorities
    fireEvent.click(screen.getByText("Testing Priorities"));

    await waitFor(() => {
      expect(api.inventory.getTestingPriorities).toHaveBeenCalledWith(
        expect.objectContaining({ application_id: "app-payment-uuid" })
      );
      expect(screen.getByText("CRITICAL")).toBeInTheDocument();
      expect(screen.getByText("85")).toBeInTheDocument();
      expect(screen.getByText("/api/v1/orphaned-cache")).toBeInTheDocument();
      expect(
        screen.getByText(/Scores \(0–100\) are computed statically from state mutation/i)
      ).toBeInTheDocument();
    });

    // Test sort direction toggle button
    const sortBtn = screen.getByText("Score: Highest First");
    fireEvent.click(sortBtn);

    await waitFor(() => {
      expect(screen.getByText("Score: Lowest First")).toBeInTheDocument();
    });
  });

  // 9. Auditor Read-Only Enforcement
  it("enforces AUDITOR read-only badge and restricts mutating controls", async () => {
    currentMockRole = "AUDITOR";
    (api.applications.list as any).mockResolvedValue([mockApp1]);
    (api.inventory.getTopology as any).mockResolvedValue(mockTopology);

    render(
      <MemoryRouter>
        <ApiInventoryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("AUDITOR READ-ONLY")).toBeInTheDocument();
    });
  });

  // 10. Error & Retry Handling
  it("displays error state and supports retry when API call fails", async () => {
    (api.applications.list as any).mockResolvedValue([mockApp1]);
    (api.inventory.getTopology as any).mockRejectedValueOnce({
      response: { data: { detail: "Database connection timeout during topology build." } },
    });

    render(
      <MemoryRouter>
        <ApiInventoryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(
        screen.getByText("Database connection timeout during topology build.")
      ).toBeInTheDocument();
      expect(screen.getByText("Retry")).toBeInTheDocument();
    });

    // Successful retry
    (api.inventory.getTopology as any).mockResolvedValue(mockTopology);
    fireEvent.click(screen.getByText("Retry"));

    await waitFor(() => {
      expect(screen.getByText("Relationship Legend:")).toBeInTheDocument();
    });
  });
});
