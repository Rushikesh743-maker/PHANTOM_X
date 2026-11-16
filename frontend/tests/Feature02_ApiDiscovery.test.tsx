import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { ApiDiscoveryPage } from "../src/pages/ApiDiscoveryPage";
import {
  SpecificationUploadModal,
  SpecificationUrlModal,
  RuntimeCrawlModal,
  EndpointDetailDrawer,
  EndpointEditModal,
  EndpointDecommissionModal,
  ResourceRelationshipsPanel,
} from "../src/components/discovery";
import { api } from "../src/services/api";
import {
  ApplicationResponse,
  EndpointResponse,
  SpecificationUploadResponse,
  DiscoveryCrawlResponse,
  EndpointDecommissionResponse,
  ResourceRelationshipResponse,
} from "../src/types";

// Mock the API client methods
vi.mock("../src/services/api", () => ({
  api: {
    applications: {
      list: vi.fn(),
    },
    discovery: {
      uploadSpecification: vi.fn(),
      importSpecificationUrl: vi.fn(),
      listSpecifications: vi.fn(),
      triggerCrawl: vi.fn(),
      getJobStatus: vi.fn(),
      listEndpoints: vi.fn(),
      getEndpointById: vi.fn(),
      updateEndpoint: vi.fn(),
      decommissionEndpoint: vi.fn(),
      listRelationships: vi.fn(),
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

describe("Feature 2: API Endpoint Discovery Frontend Suite (Milestone 6)", () => {
  const mockApplication: ApplicationResponse = {
    id: "app-payment-uuid",
    organization_id: "org-1111-uuid",
    name: "Payment API Service",
    description: "Production payment gateway and checkout system",
    target_url: "https://api.payments.example.com",
    app_type: "REST_API",
    profiling_status: "PROFILED",
    discovery_ready: true,
    risk_score: 45.0,
    status: "ACTIVE",
    is_archived: false,
    archived_at: null,
    environments: [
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

  const mockEndpoints: EndpointResponse[] = [
    {
      id: "ep-1",
      application_id: "app-payment-uuid",
      organization_id: "org-1111-uuid",
      path: "/api/v1/payments/charge",
      normalized_path: "/api/v1/payments/charge",
      method: "POST",
      auth_required: true,
      parameters: [
        {
          name: "amount",
          location: "body",
          param_type: "integer",
          required: true,
          example: 5000,
        },
      ],
      response_codes: [200, 400, 402],
      risk_level: "CRITICAL",
      discovery_source: "OPENAPI_V3",
      discovery_status: "ACTIVE",
      request_schema: {
        type: "object",
        properties: { amount: { type: "integer" } },
      },
      response_schema: {
        type: "object",
        properties: { status: { type: "string" }, transaction_id: { type: "string" } },
      },
      last_seen_at: "2026-11-13T10:00:00Z",
      confidence_score: 1.0,
      raw_metadata: { spec_version: "3.0.3" },
      created_at: "2026-11-13T10:00:00Z",
      updated_at: "2026-11-13T10:00:00Z",
    },
    {
      id: "ep-2",
      application_id: "app-payment-uuid",
      organization_id: "org-1111-uuid",
      path: "/api/v1/users/99/profile",
      normalized_path: "/api/v1/users/{id}/profile",
      method: "GET",
      auth_required: false,
      parameters: [
        {
          name: "id",
          location: "path",
          param_type: "string",
          required: true,
          example: "99",
        },
      ],
      response_codes: [200, 404],
      risk_level: "MEDIUM",
      discovery_source: "RUNTIME_CRAWL",
      discovery_status: "ACTIVE",
      request_schema: {},
      response_schema: {},
      last_seen_at: "2026-11-13T11:00:00Z",
      confidence_score: 0.95,
      raw_metadata: {},
      created_at: "2026-11-13T11:00:00Z",
      updated_at: "2026-11-13T11:00:00Z",
    },
  ];

  beforeEach(() => {
    vi.clearAllMocks();
    currentMockRole = "SECURITY_ENGINEER";

    vi.mocked(api.applications.list).mockResolvedValue([mockApplication]);
    vi.mocked(api.discovery.listEndpoints).mockResolvedValue(mockEndpoints);
    vi.mocked(api.discovery.listSpecifications).mockResolvedValue([
      {
        id: "spec-1",
        organization_id: "org-1111-uuid",
        application_id: "app-payment-uuid",
        spec_type: "OPENAPI_V3",
        title: "Payments API",
        checksum_sha256: "abcd1234",
        endpoints_count: 2,
        created_at: "2026-11-13T10:00:00Z",
        updated_at: "2026-11-13T10:00:00Z",
      },
    ]);
  });

  it("1. Renders inventory page header, application selector, and metrics", async () => {
    render(
      <MemoryRouter>
        <ApiDiscoveryPage />
      </MemoryRouter>
    );

    expect(screen.getByText("API Endpoint Inventory & Discovery")).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText("/api/v1/payments/charge")).toBeInTheDocument();
    });

    // Verify application dropdown contains the application
    expect(screen.getByDisplayValue(/Payment API Service/)).toBeInTheDocument();

    // Verify endpoints render in table
    expect(screen.getByText("/api/v1/users/{id}/profile")).toBeInTheDocument();

    // Verify StatCards
    expect(screen.getByText("Discovered Endpoints")).toBeInTheDocument();
    expect(screen.getByText("High / Critical Risk")).toBeInTheDocument();
  });

  it("2. Filters endpoints by search term and method dropdown", async () => {
    render(
      <MemoryRouter>
        <ApiDiscoveryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(api.discovery.listEndpoints).toHaveBeenCalled();
    });

    const searchInput = screen.getByPlaceholderText(/Search path or normalized path/i);
    fireEvent.change(searchInput, { target: { value: "charge" } });

    await waitFor(() => {
      expect(api.discovery.listEndpoints).toHaveBeenCalledWith(
        expect.objectContaining({ search: "charge" })
      );
    });

    const methodSelect = screen.getByDisplayValue("All Methods");
    fireEvent.change(methodSelect, { target: { value: "POST" } });

    await waitFor(() => {
      expect(api.discovery.listEndpoints).toHaveBeenCalledWith(
        expect.objectContaining({ method: "POST" })
      );
    });
  });

  it("3. Opens Specification Upload Modal, validates file format, and submits successfully", async () => {
    const mockUploadResponse: SpecificationUploadResponse = {
      id: "spec-upload-uuid",
      application_id: "app-payment-uuid",
      spec_type: "OPENAPI_V3",
      title: "Core Service",
      version: "1.0",
      checksum_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      endpoints_discovered: 12,
      endpoints_created: 10,
      endpoints_updated: 2,
      created_at: "2026-11-13T12:00:00Z",
    };
    vi.mocked(api.discovery.uploadSpecification).mockResolvedValue(mockUploadResponse);

    render(
      <MemoryRouter>
        <ApiDiscoveryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Upload Spec")).toBeInTheDocument();
    });

    // Open Upload Modal
    fireEvent.click(screen.getByText("Upload Spec"));
    expect(screen.getByText("Upload API Specification / Traffic File")).toBeInTheDocument();

    // Try invalid file extension (.txt)
    const invalidFile = new File(["dummy text"], "test.txt", { type: "text/plain" });
    const dropZone = screen.getByText(/Click to browse or drag & drop specification/i);

    fireEvent.drop(dropZone, {
      dataTransfer: { files: [invalidFile] },
    });

    expect(screen.getByText(/Unsupported file format/i)).toBeInTheDocument();

    // Upload valid JSON OpenAPI file
    const validFile = new File(['{"openapi": "3.0.0"}'], "openapi.json", {
      type: "application/json",
    });
    fireEvent.drop(dropZone, {
      dataTransfer: { files: [validFile] },
    });

    expect(screen.queryByText(/Unsupported file format/i)).not.toBeInTheDocument();
    expect(screen.getByText("openapi.json")).toBeInTheDocument();

    // Click submit
    const submitBtn = screen.getByRole("button", { name: /Upload & Ingest/i });
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(api.discovery.uploadSpecification).toHaveBeenCalledWith(
        "app-payment-uuid",
        validFile,
        undefined,
        undefined
      );
      expect(screen.getByText(/Specification Ingested Successfully/i)).toBeInTheDocument();
      expect(screen.getByText("12")).toBeInTheDocument(); // endpoints_discovered
    });
  });

  it("4. Opens Specification URL Modal and submits authorized URL ingestion", async () => {
    const mockUrlResponse: SpecificationUploadResponse = {
      id: "spec-url-uuid",
      application_id: "app-payment-uuid",
      spec_type: "OPENAPI_V3",
      title: "Remote Gateway",
      version: "2.0",
      checksum_sha256: "12345678",
      endpoints_discovered: 5,
      endpoints_created: 5,
      endpoints_updated: 0,
      created_at: "2026-11-13T12:00:00Z",
    };
    vi.mocked(api.discovery.importSpecificationUrl).mockResolvedValue(mockUrlResponse);

    render(
      <MemoryRouter>
        <ApiDiscoveryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("From URL")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText("From URL"));
    expect(screen.getByText("Fetch Specification from Remote URL")).toBeInTheDocument();
    expect(screen.getByText("Scope-Controlled Ingestion")).toBeInTheDocument();

    const urlInput = screen.getByPlaceholderText("https://api.example.com/openapi.json");
    fireEvent.change(urlInput, {
      target: { value: "https://api.payments.example.com/openapi.json" },
    });

    const submitBtn = screen.getByRole("button", { name: /Fetch & Ingest/i });
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(api.discovery.importSpecificationUrl).toHaveBeenCalledWith({
        application_id: "app-payment-uuid",
        source_url: "https://api.payments.example.com/openapi.json",
        environment_id: undefined,
        spec_type: undefined,
      });
      expect(screen.getByText(/Specification Fetched Successfully/i)).toBeInTheDocument();
    });
  });

  it("5. Triggers controlled runtime crawl and displays crawl job metrics", async () => {
    const mockCrawlResponse: DiscoveryCrawlResponse = {
      job_id: "crawl-job-999",
      status: "COMPLETED",
      application_id: "app-payment-uuid",
      environment_id: null,
      request_count: 42,
      discovered_endpoint_count: 8,
      blocked_request_count: 2,
      error_count: 0,
      started_at: "2026-11-13T12:00:00Z",
      completed_at: "2026-11-13T12:01:00Z",
      scope_rejections: [
        {
          url: "https://evil.attacker.com/evil",
          method: "GET",
          violation_category: "HOST_NOT_IN_SCOPE",
          reason: "Target domain not authorized in application scope policy",
          timestamp: "2026-11-13T12:00:30Z",
        },
      ],
    };
    vi.mocked(api.discovery.triggerCrawl).mockResolvedValue(mockCrawlResponse);

    render(
      <MemoryRouter>
        <ApiDiscoveryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Run Crawl")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText("Run Crawl"));
    expect(screen.getByText("Controlled Runtime Discovery Crawl")).toBeInTheDocument();

    const submitBtn = screen.getByRole("button", { name: /Start Crawl/i });
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(api.discovery.triggerCrawl).toHaveBeenCalledWith({
        application_id: "app-payment-uuid",
        environment_id: undefined,
        seed_paths: ["/api", "/v1"],
        max_requests: 100,
        max_redirects: 3,
        timeout_seconds: 5.0,
      });
      expect(screen.getByText("Crawl Completed (COMPLETED)")).toBeInTheDocument();
      expect(screen.getByText("42")).toBeInTheDocument(); // requests count
      expect(screen.getByText("Scope Rejections (1)")).toBeInTheDocument();
    });
  });

  it("5b. Validates runtime crawl boundary values (min: 1 req, 0 red, 1.0s timeout)", async () => {
    const mockCrawlResponse: DiscoveryCrawlResponse = {
      job_id: "crawl-job-boundary",
      status: "COMPLETED",
      application_id: "app-payment-uuid",
      environment_id: null,
      request_count: 1,
      discovered_endpoint_count: 1,
      blocked_request_count: 0,
      error_count: 0,
      started_at: "2026-11-13T12:00:00Z",
      completed_at: "2026-11-13T12:00:05Z",
      scope_rejections: [],
    };
    vi.mocked(api.discovery.triggerCrawl).mockResolvedValue(mockCrawlResponse);

    render(
      <MemoryRouter>
        <ApiDiscoveryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Run Crawl")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText("Run Crawl"));

    // Set minimum boundary values: 1 request, 0 redirects, 1.0s timeout
    const reqInput = screen.getByLabelText("Max Requests");
    const redInput = screen.getByLabelText("Max Redirects");
    const timeInput = screen.getByLabelText("Timeout (seconds)");

    fireEvent.change(reqInput, { target: { value: "1" } });
    fireEvent.change(redInput, { target: { value: "0" } });
    fireEvent.change(timeInput, { target: { value: "1.0" } });

    const submitBtn = screen.getByRole("button", { name: /Start Crawl/i });
    expect(submitBtn).not.toBeDisabled();
    fireEvent.click(submitBtn);

    await waitFor(() => {
      expect(api.discovery.triggerCrawl).toHaveBeenCalledWith({
        application_id: "app-payment-uuid",
        environment_id: undefined,
        seed_paths: ["/api", "/v1"],
        max_requests: 1,
        max_redirects: 0,
        timeout_seconds: 1.0,
      });
    });
  });

  it("5c. Client-side validation blocks out-of-range runtime crawl values before submission", async () => {
    render(
      <MemoryRouter>
        <ApiDiscoveryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Run Crawl")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText("Run Crawl"));

    const reqInput = screen.getByLabelText("Max Requests");
    const redInput = screen.getByLabelText("Max Redirects");
    const timeInput = screen.getByLabelText("Timeout (seconds)");
    const submitBtn = screen.getByRole("button", { name: /Start Crawl/i });

    // Test max_requests > 100
    fireEvent.change(reqInput, { target: { value: "101" } });
    expect(submitBtn).toBeDisabled();

    // Test max_requests < 1
    fireEvent.change(reqInput, { target: { value: "0" } });
    expect(submitBtn).toBeDisabled();

    // Reset valid requests, test max_redirects > 3
    fireEvent.change(reqInput, { target: { value: "50" } });
    fireEvent.change(redInput, { target: { value: "4" } });
    expect(submitBtn).toBeDisabled();

    // Reset valid redirects, test timeout_seconds > 5.0
    fireEvent.change(redInput, { target: { value: "2" } });
    fireEvent.change(timeInput, { target: { value: "6.0" } });
    expect(submitBtn).toBeDisabled();

    // Test timeout_seconds < 1.0
    fireEvent.change(timeInput, { target: { value: "0.5" } });
    expect(submitBtn).toBeDisabled();

    // Verify API is not called with invalid inputs
    expect(api.discovery.triggerCrawl).not.toHaveBeenCalled();
  });

  it("6. Opens endpoint detail drawer and inspects parameters, schemas, and codes", async () => {
    render(
      <MemoryRouter>
        <ApiDiscoveryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("/api/v1/payments/charge")).toBeInTheDocument();
    });

    // Click inspect action button
    const inspectButtons = screen.getAllByTitle("Inspect details");
    fireEvent.click(inspectButtons[0]);

    // Drawer should appear
    expect(screen.getByText("CRITICAL RISK")).toBeInTheDocument();
    expect(screen.getByText("Parameters (1)")).toBeInTheDocument();

    // Switch to parameters tab
    fireEvent.click(screen.getByText("Parameters (1)"));
    expect(screen.getByText("amount")).toBeInTheDocument();
    expect(screen.getByText("5000")).toBeInTheDocument();

    // Switch to schemas tab
    fireEvent.click(screen.getByText("Schemas & Codes"));
    expect(screen.getByText("Request Schema")).toBeInTheDocument();
    expect(screen.getByText("Response Schema")).toBeInTheDocument();
  });

  it("7. Updates editable endpoint metadata (risk level, auth required, response codes)", async () => {
    const updatedEndpoint: EndpointResponse = {
      ...mockEndpoints[0],
      risk_level: "HIGH",
      auth_required: false,
    };
    vi.mocked(api.discovery.updateEndpoint).mockResolvedValue(updatedEndpoint);

    render(
      <MemoryRouter>
        <ApiDiscoveryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getAllByTitle("Edit metadata")[0]).toBeInTheDocument();
    });

    fireEvent.click(screen.getAllByTitle("Edit metadata")[0]);
    expect(screen.getByText("Edit Endpoint Metadata")).toBeInTheDocument();

    // Change risk level
    const riskSelect = screen.getByDisplayValue("CRITICAL");
    fireEvent.change(riskSelect, { target: { value: "HIGH" } });

    // Toggle auth required
    const authCheckbox = screen.getByRole("checkbox");
    fireEvent.click(authCheckbox);

    // Save
    fireEvent.click(screen.getByRole("button", { name: /Save Changes/i }));

    await waitFor(() => {
      expect(api.discovery.updateEndpoint).toHaveBeenCalledWith("ep-1", {
        auth_required: false,
        risk_level: "HIGH",
        response_codes: [200, 400, 402],
        raw_metadata: { spec_version: "3.0.3" },
      });
    });
  });

  it("8. Soft decommissions endpoint without physical database row deletion", async () => {
    const decommissionRes: EndpointDecommissionResponse = {
      status: "DECOMMISSIONED",
      id: "ep-1",
      discovery_status: "DEPRECATED",
      message: "Endpoint successfully decommissioned without physical record deletion.",
    };
    vi.mocked(api.discovery.decommissionEndpoint).mockResolvedValue(decommissionRes);

    render(
      <MemoryRouter>
        <ApiDiscoveryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getAllByTitle("Decommission")[0]).toBeInTheDocument();
    });

    fireEvent.click(screen.getAllByTitle("Decommission")[0]);
    expect(screen.getByText("Decommission Endpoint")).toBeInTheDocument();
    expect(screen.getByText("Soft Decommission Notice")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Confirm Decommission/i }));

    await waitFor(() => {
      expect(api.discovery.decommissionEndpoint).toHaveBeenCalledWith("ep-1");
    });
  });

  it("9. Renders resource relationships panel and hierarchy cards", async () => {
    const mockRelationships: ResourceRelationshipResponse[] = [
      {
        id: "rel-1",
        application_id: "app-payment-uuid",
        source_resource: "users",
        target_resource: "orders",
        relationship_type: "CONTAINS",
        is_bidirectional: false,
        created_at: "2026-11-13T10:00:00Z",
        updated_at: "2026-11-13T10:00:00Z",
      },
    ];
    vi.mocked(api.discovery.listRelationships).mockResolvedValue(mockRelationships);

    render(
      <MemoryRouter>
        <ApiDiscoveryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Hierarchy")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByText("Hierarchy"));

    await waitFor(() => {
      expect(screen.getByText("Discovered Resource Hierarchy")).toBeInTheDocument();
      expect(screen.getByText("users")).toBeInTheDocument();
      expect(screen.getByText("CONTAINS")).toBeInTheDocument();
      expect(screen.getByText("orders")).toBeInTheDocument();
    });
  });

  it("10. Enforces RBAC hiding management actions for read-only auditor roles", async () => {
    currentMockRole = "AUDITOR";

    render(
      <MemoryRouter>
        <ApiDiscoveryPage />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(api.discovery.listEndpoints).toHaveBeenCalled();
    });

    // Ingestion and crawl action buttons should be absent for AUDITOR
    expect(screen.queryByText("Upload Spec")).not.toBeInTheDocument();
    expect(screen.queryByText("From URL")).not.toBeInTheDocument();
    expect(screen.queryByText("Run Crawl")).not.toBeInTheDocument();
    expect(screen.queryByTitle("Edit metadata")).not.toBeInTheDocument();
    expect(screen.queryByTitle("Decommission")).not.toBeInTheDocument();

    // Inspect should still be accessible
    expect(screen.getAllByTitle("Inspect details").length).toBeGreaterThan(0);
  });
});
