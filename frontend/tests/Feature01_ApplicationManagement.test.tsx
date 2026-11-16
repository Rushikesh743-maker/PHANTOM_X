import React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter, Routes, Route } from "react-router-dom";
import {
  RegisterApplicationModal,
  UpdateApplicationModal,
  DiscoveryReadinessGauge,
  ArchiveRestoreModal,
  PurgeConfirmModal,
} from "../src/components/applications";
import { ApplicationsPage } from "../src/pages/ApplicationsPage";
import { ApplicationDetailsPage } from "../src/pages/ApplicationDetailsPage";
import { api } from "../src/services/api";
import { ApplicationResponse, DiscoveryReadinessResponse } from "../src/types";

// Mock the Features 4, 5, 6 Panels to verify tab integration cleanly
vi.mock("../src/components/behavioral_digital_twin", () => ({
  BehavioralDigitalTwinPanel: ({ applicationId }: { applicationId: string }) => (
    <div data-testid="behavioral-digital-twin-panel">Digital Twin Panel for {applicationId}</div>
  ),
}));

vi.mock("../src/components/workflow_discovery", () => ({
  WorkflowDiscoveryPanel: ({ applicationId }: { applicationId: string }) => (
    <div data-testid="workflow-discovery-panel">Workflow Discovery Panel for {applicationId}</div>
  ),
}));

vi.mock("../src/components/role_resource_mapping", () => ({
  RoleResourceMappingPanel: ({ applicationId }: { applicationId: string }) => (
    <div data-testid="role-resource-mapping-panel">Role Resource Panel for {applicationId}</div>
  ),
}));

// Mock the API client methods
vi.mock("../src/services/api", () => ({
  api: {
    applications: {
      list: vi.fn(),
      getById: vi.fn(),
      create: vi.fn(),
      update: vi.fn(),
      getReadiness: vi.fn(),
      archive: vi.fn(),
      restore: vi.fn(),
      purge: vi.fn(),
      delete: vi.fn(),
    },
  },
}));

// Mock the auth store
const mockAuthStore = {
  userRole: "ADMIN" as const,
  isAuthenticated: true,
  userEmail: "admin@phantom-x.local",
};

vi.mock("../src/stores/authStore", () => ({
  useAuthStore: () => mockAuthStore,
}));

describe("Feature 1: Application Registration & Profiling Frontend Suite", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  const mockApp: ApplicationResponse = {
    id: "app-1234-uuid",
    organization_id: "org-5678-uuid",
    name: "Core Payment Gateway",
    description: "PCI-DSS compliant payment processing engine",
    target_url: "https://payments.example.com",
    app_type: "REST_API",
    profiling_status: "UNPROFILED",
    discovery_ready: false,
    risk_score: 25.0,
    status: "ACTIVE",
    is_archived: false,
    archived_at: null,
    app_metadata: {
      framework: "FastAPI",
      tech_stack: "Python 3.11 / PostgreSQL",
      business_criticality: "HIGH",
      custom_tags: ["pci-dss", "payments"],
    },
    environments: [
      {
        id: "env-1",
        name: "staging",
        base_url: "https://payments.example.com",
        env_type: "staging",
      },
    ],
    scope_policy: {
      scope_status: "DRAFT",
      authorization_status: "PENDING",
      target_domain: "payments.example.com",
      permitted_paths: [],
    },
    created_at: "2026-11-13T10:00:00Z",
    updated_at: "2026-11-13T10:00:00Z",
  };

  const mockReadinessNotReady: DiscoveryReadinessResponse = {
    application_id: "app-1234-uuid",
    discovery_ready: false,
    profiling_status: "UNPROFILED",
    missing_prerequisites: [
      "Scope policy status is 'DRAFT', must be 'ACTIVE'.",
      "Testing authorization status is 'PENDING', must be 'AUTHORIZED'.",
      "At least one permitted path must be explicitly configured.",
    ],
  };

  const mockReadinessReady: DiscoveryReadinessResponse = {
    application_id: "app-1234-uuid",
    discovery_ready: true,
    profiling_status: "DISCOVERY_READY",
    missing_prerequisites: [],
  };

  // =========================================================================
  // 1. RegisterApplicationModal
  // =========================================================================
  describe("RegisterApplicationModal Component", () => {
    it("renders registration form and passive target boundary notice", () => {
      render(
        <RegisterApplicationModal isOpen={true} onClose={vi.fn()} onSuccess={vi.fn()} />
      );

      expect(screen.getByText("Register Application Target")).toBeInTheDocument();
      expect(screen.getByText("Passive Target Registration")).toBeInTheDocument();
      expect(screen.getByPlaceholderText("e.g. Core Banking API")).toBeInTheDocument();
      expect(screen.getByPlaceholderText("https://staging.example.com")).toBeInTheDocument();
    });

    it("validates client-side URL protocol before submitting", async () => {
      render(
        <RegisterApplicationModal isOpen={true} onClose={vi.fn()} onSuccess={vi.fn()} />
      );

      const nameInput = screen.getByPlaceholderText("e.g. Core Banking API");
      const urlInput = screen.getByPlaceholderText("https://staging.example.com");
      const submitBtn = screen.getByRole("button", { name: "Register Target" });

      fireEvent.change(nameInput, { target: { value: "Test Application" } });
      fireEvent.change(urlInput, { target: { value: "ftp://invalid-scheme.com" } });
      fireEvent.click(submitBtn);

      await waitFor(() => {
        expect(
          screen.getByText(/Target URL must use HTTP or HTTPS protocol/i)
        ).toBeInTheDocument();
      });

      expect(api.applications.create).not.toHaveBeenCalled();
    });

    it("submits valid registration with standardized metadata", async () => {
      const onSuccessMock = vi.fn();
      const onCloseMock = vi.fn();
      vi.mocked(api.applications.create).mockResolvedValueOnce(mockApp);

      render(
        <RegisterApplicationModal
          isOpen={true}
          onClose={onCloseMock}
          onSuccess={onSuccessMock}
        />
      );

      fireEvent.change(screen.getByPlaceholderText("e.g. Core Banking API"), {
        target: { value: "Core Payment Gateway" },
      });
      fireEvent.change(screen.getByPlaceholderText("https://staging.example.com"), {
        target: { value: "https://payments.example.com" },
      });

      // Expand metadata accordion
      const metadataToggle = screen.getByText("STANDARDIZED METADATA (OPTIONAL)");
      fireEvent.click(metadataToggle);

      const frameworkInput = screen.getByPlaceholderText("e.g. FastAPI, Next.js");
      fireEvent.change(frameworkInput, { target: { value: "FastAPI" } });

      const submitBtn = screen.getByRole("button", { name: "Register Target" });
      fireEvent.click(submitBtn);

      await waitFor(() => {
        expect(api.applications.create).toHaveBeenCalledWith(
          expect.objectContaining({
            name: "Core Payment Gateway",
            target_url: "https://payments.example.com",
            app_metadata: expect.objectContaining({
              framework: "FastAPI",
            }),
          })
        );
      });

      expect(onSuccessMock).toHaveBeenCalledWith(mockApp);
      expect(onCloseMock).toHaveBeenCalled();
    });

    it("displays backend error message if registration fails", async () => {
      vi.mocked(api.applications.create).mockRejectedValueOnce({
        response: {
          data: {
            detail: "Target resolves to a prohibited internal IP address.",
          },
        },
      });

      render(
        <RegisterApplicationModal isOpen={true} onClose={vi.fn()} onSuccess={vi.fn()} />
      );

      fireEvent.change(screen.getByPlaceholderText("e.g. Core Banking API"), {
        target: { value: "Internal Target" },
      });
      fireEvent.change(screen.getByPlaceholderText("https://staging.example.com"), {
        target: { value: "http://127.0.0.1:8080" },
      });

      fireEvent.click(screen.getByRole("button", { name: "Register Target" }));

      await waitFor(() => {
        expect(
          screen.getByText("Target resolves to a prohibited internal IP address.")
        ).toBeInTheDocument();
      });
    });
  });

  // =========================================================================
  // 2. DiscoveryReadinessGauge
  // =========================================================================
  describe("DiscoveryReadinessGauge Component", () => {
    it("renders all 6 prerequisite checks and shows pending status", async () => {
      vi.mocked(api.applications.getReadiness).mockResolvedValueOnce(mockReadinessNotReady);

      render(<DiscoveryReadinessGauge applicationId="app-1234-uuid" />);

      await waitFor(() => {
        expect(screen.getByText("PREREQUISITES PENDING")).toBeInTheDocument();
      });

      expect(screen.getByText("Application Lifecycle Active")).toBeInTheDocument();
      expect(screen.getByText("Target Base URL Validated")).toBeInTheDocument();
      expect(screen.getByText("Active Environment Configured")).toBeInTheDocument();
      expect(screen.getByText("Scope Policy Active")).toBeInTheDocument();
      expect(screen.getByText("Scope Authorized & Unexpired")).toBeInTheDocument();
      expect(screen.getByText("Permitted Paths Configured")).toBeInTheDocument();

      // Check security boundary notice
      expect(screen.getByText("Security Boundary Notice")).toBeInTheDocument();
    });

    it("renders DISCOVERY READY badge when all prerequisites are satisfied", async () => {
      vi.mocked(api.applications.getReadiness).mockResolvedValueOnce(mockReadinessReady);

      render(<DiscoveryReadinessGauge applicationId="app-1234-uuid" />);

      await waitFor(() => {
        expect(screen.getByText("DISCOVERY READY")).toBeInTheDocument();
        expect(screen.getByText("6 of 6 prerequisites satisfied")).toBeInTheDocument();
      });
    });
  });

  // =========================================================================
  // 3. ApplicationsPage
  // =========================================================================
  describe("ApplicationsPage Component", () => {
    it("renders applications list with profiling status, readiness and metadata", async () => {
      vi.mocked(api.applications.list).mockResolvedValueOnce([mockApp]);

      render(
        <MemoryRouter>
          <ApplicationsPage />
        </MemoryRouter>
      );

      await waitFor(() => {
        expect(screen.getByText("Core Payment Gateway")).toBeInTheDocument();
        expect(screen.getByText("https://payments.example.com")).toBeInTheDocument();
        expect(screen.getByText("REST_API")).toBeInTheDocument();
        expect(screen.getByText("UNPROFILED")).toBeInTheDocument();
        expect(screen.getByText("Prerequisites Pending")).toBeInTheDocument();
      });
    });

    it("toggles include_archived parameter when archived checkbox is clicked", async () => {
      vi.mocked(api.applications.list).mockResolvedValue([mockApp]);

      render(
        <MemoryRouter>
          <ApplicationsPage />
        </MemoryRouter>
      );

      await waitFor(() => {
        expect(api.applications.list).toHaveBeenCalledWith(
          expect.objectContaining({ include_archived: false })
        );
      });

      const checkbox = screen.getByRole("checkbox");
      fireEvent.click(checkbox);

      await waitFor(() => {
        expect(api.applications.list).toHaveBeenCalledWith(
          expect.objectContaining({ include_archived: true })
        );
      });
    });
  });

  // =========================================================================
  // 4. UpdateApplicationModal
  // =========================================================================
  describe("UpdateApplicationModal Component", () => {
    it("loads current values and submits update payload", async () => {
      const onSuccessMock = vi.fn();
      const onCloseMock = vi.fn();
      vi.mocked(api.applications.update).mockResolvedValueOnce({
        ...mockApp,
        name: "Updated Gateway Name",
      });

      render(
        <UpdateApplicationModal
          isOpen={true}
          onClose={onCloseMock}
          onSuccess={onSuccessMock}
          application={mockApp}
        />
      );

      expect(screen.getByDisplayValue("Core Payment Gateway")).toBeInTheDocument();

      const nameInput = screen.getByDisplayValue("Core Payment Gateway");
      fireEvent.change(nameInput, { target: { value: "Updated Gateway Name" } });

      const saveBtn = screen.getByRole("button", { name: "Save Changes" });
      fireEvent.click(saveBtn);

      await waitFor(() => {
        expect(api.applications.update).toHaveBeenCalledWith(
          "app-1234-uuid",
          expect.objectContaining({
            name: "Updated Gateway Name",
          })
        );
      });

      expect(onSuccessMock).toHaveBeenCalled();
      expect(onCloseMock).toHaveBeenCalled();
    });
  });

  // =========================================================================
  // 5. ArchiveRestoreModal & PurgeConfirmModal
  // =========================================================================
  describe("ArchiveRestoreModal and PurgeConfirmModal", () => {
    it("calls archive endpoint upon confirmation", async () => {
      const onSuccessMock = vi.fn();
      const onCloseMock = vi.fn();
      vi.mocked(api.applications.archive).mockResolvedValueOnce({
        application_id: "app-1234-uuid",
        is_archived: true,
        archived_at: "2026-11-13T10:30:00Z",
        message: "Application archived successfully",
      });

      render(
        <ArchiveRestoreModal
          isOpen={true}
          onClose={onCloseMock}
          onSuccess={onSuccessMock}
          application={mockApp}
          action="archive"
        />
      );

      expect(screen.getByText(/Are you sure you want to archive/i)).toBeInTheDocument();
      const confirmBtn = screen.getByRole("button", { name: "Confirm Archive" });
      fireEvent.click(confirmBtn);

      await waitFor(() => {
        expect(api.applications.archive).toHaveBeenCalledWith("app-1234-uuid");
      });

      expect(onSuccessMock).toHaveBeenCalled();
      expect(onCloseMock).toHaveBeenCalled();
    });

    it("requires typing PURGE before enabling destructive purge button", async () => {
      const onSuccessMock = vi.fn();
      const onCloseMock = vi.fn();
      vi.mocked(api.applications.purge).mockResolvedValueOnce({
        application_id: "app-1234-uuid",
        purged: true,
        message: "Application purged successfully",
      });

      render(
        <PurgeConfirmModal
          isOpen={true}
          onClose={onCloseMock}
          onSuccess={onSuccessMock}
          application={mockApp}
        />
      );

      const purgeBtn = screen.getByRole("button", { name: "Permanently Purge Target" });
      expect(purgeBtn).toBeDisabled();

      const input = screen.getByPlaceholderText("Type PURGE here");
      fireEvent.change(input, { target: { value: "PURGE" } });

      expect(purgeBtn).not.toBeDisabled();
      fireEvent.click(purgeBtn);

      await waitFor(() => {
        expect(api.applications.purge).toHaveBeenCalledWith("app-1234-uuid");
      });

      expect(onSuccessMock).toHaveBeenCalled();
      expect(onCloseMock).toHaveBeenCalled();
    });
  });

  // =========================================================================
  // 6. ApplicationDetailsPage
  // =========================================================================
  describe("ApplicationDetailsPage Component", () => {
    it("renders application profile details, environments, and scope policy summary", async () => {
      vi.mocked(api.applications.getById).mockResolvedValueOnce(mockApp);
      vi.mocked(api.applications.getReadiness).mockResolvedValueOnce(mockReadinessNotReady);

      render(
        <MemoryRouter initialEntries={["/applications/app-1234-uuid"]}>
          <Routes>
            <Route path="/applications/:id" element={<ApplicationDetailsPage />} />
          </Routes>
        </MemoryRouter>
      );

      await waitFor(() => {
        expect(screen.getByText("Core Payment Gateway")).toBeInTheDocument();
        expect(screen.getByText("PCI-DSS compliant payment processing engine")).toBeInTheDocument();
        expect(screen.getByText("https://payments.example.com")).toBeInTheDocument();
      });

      // Environments
      expect(screen.getByText("ENVIRONMENTS (1)")).toBeInTheDocument();
      expect(screen.getAllByText("staging")[0]).toBeInTheDocument();

      // Scope Policy Summary
      expect(screen.getByText("Associated Scope Policy Summary")).toBeInTheDocument();
      expect(screen.getByText("Domain: payments.example.com")).toBeInTheDocument();

      // Metadata attributes
      expect(screen.getByText("Framework: FastAPI")).toBeInTheDocument();
      expect(screen.getByText("Stack: Python 3.11 / PostgreSQL")).toBeInTheDocument();
      expect(screen.getByText("Criticality: HIGH")).toBeInTheDocument();
      expect(screen.getByText("#pci-dss")).toBeInTheDocument();

      // Admin actions present
      expect(screen.getByText("Purge")).toBeInTheDocument();
      expect(screen.getByText("Edit Profile")).toBeInTheDocument();
      expect(screen.getByText("Archive")).toBeInTheDocument();
    });

    it("strictly preserves and switches between Features 4, 5, 6 Panels", async () => {
      vi.mocked(api.applications.getById).mockResolvedValue(mockApp);
      vi.mocked(api.applications.getReadiness).mockResolvedValue(mockReadinessNotReady);

      render(
        <MemoryRouter initialEntries={["/applications/app-1234-uuid"]}>
          <Routes>
            <Route path="/applications/:id" element={<ApplicationDetailsPage />} />
          </Routes>
        </MemoryRouter>
      );

      // Default active tab is Behavioral Digital Twin
      await waitFor(() => {
        expect(screen.getByTestId("behavioral-digital-twin-panel")).toBeInTheDocument();
      });

      // Switch to Workflow Discovery tab
      const workflowTab = screen.getByRole("button", { name: /Workflow Discovery/i });
      fireEvent.click(workflowTab);

      await waitFor(() => {
        expect(screen.getByTestId("workflow-discovery-panel")).toBeInTheDocument();
      });

      // Switch to Role & Resource Mapping tab
      const roleTab = screen.getByRole("button", { name: /Role & Resource Mapping/i });
      fireEvent.click(roleTab);

      await waitFor(() => {
        expect(screen.getByTestId("role-resource-mapping-panel")).toBeInTheDocument();
      });
    });
  });
});
