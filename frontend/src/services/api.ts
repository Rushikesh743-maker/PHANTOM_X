import axios, { AxiosError, AxiosInstance } from "axios";
import {
  ApplicationResponse,
  ApplicationCreate,
  ApplicationUpdate,
  DiscoveryReadinessResponse,
  ApplicationArchiveResponse,
  ApplicationPurgeResponse,
  ScanResponse,
  ScanCreate,
  ScanProgress,
  EndpointResponse,
  SpecificationUploadResponse,
  SpecificationUrlRequest,
  SpecificationSummaryResponse,
  DiscoveryCrawlRequest,
  DiscoveryCrawlResponse,
  EndpointUpdateRequest,
  EndpointDecommissionResponse,
  ResourceRelationshipResponse,
  AttackPlanDetail,
  VulnerabilityResponse,
  AttackChainResponse,
  ChokePointReport,
  EvidenceResponse,
  RegressionResult,
  AuditLogResponse,
  AuditOverviewResponse,
  AuditIntegrityVerificationResponse,
  ScanExecutionRecordResponse,
  ScopePermissionResponse,
  ScopePolicyCreate,
  ScopePolicyUpdate,
  ScopePolicyResponse,
  ScopeAuthorizeRequest,
  ScopeSuspendRequest,
  ScopeRevokeRequest,
  TestValidationRequest,
  TestValidationResult,
  BlockedExecutionResponse,
  TokenResponse,
  UserLogin,
  ReportDashboardMetrics,
  ReportListPagination,
  VulnerabilityReportDetail,
  VulnerabilityReportListItem,
  ReportStatusUpdateRequest,
  StatusHistoryItem,
  TopologyGraphResponse,
  EndpointLineageProfile,
  CoverageGapsReport,
  TestingPriorityReport,
  BusinessLogicScenario,
  BusinessLogicScenarioSummaryResponse,
  GenerateBusinessLogicScenariosRequest,
  UpdateScenarioReviewRequest,
  BusinessLogicCategory,
  EvidenceProvenanceType,
  ScenarioReviewStatus,
  VulnerabilityRiskAssessment,
  RiskDistributionSummary,
  AssessRiskRequest,
  PrioritizedVulnerabilitiesQuery,
  PrioritizedVulnerabilitiesResponse,
} from "../types";
import { useAuthStore } from "../stores/authStore";

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000/api/v1";

export const apiClient: AxiosInstance = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    "Content-Type": "application/json",
  },
  timeout: 10000,
});

// Request interceptor to attach JWT token
apiClient.interceptors.request.use((config) => {
  const token = localStorage.getItem("phantom_token");
  if (token && config.headers) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

// Response interceptor
apiClient.interceptors.response.use(
  (response) => response,
  (error: AxiosError) => {
    if (error.response?.status === 401) {
      const requestUrl = error.config?.url || "";
      // Only trigger session expiration handling if this was not an explicit login attempt
      if (!requestUrl.includes("/auth/login") && !requestUrl.includes("/auth/token")) {
        useAuthStore.getState().logout();
        if (typeof window !== "undefined" && !window.location.pathname.startsWith("/login")) {
          const currentPath = window.location.pathname + window.location.search;
          window.location.href = `/login?session_expired=true&from=${encodeURIComponent(currentPath)}`;
        }
      }
    }
    return Promise.reject(error);
  }
);

// ============================================================================
// API Service Methods
// ============================================================================

export const api = {
  // Authentication
  auth: {
    login: async (credentials: UserLogin): Promise<TokenResponse> => {
      const { data } = await apiClient.post<TokenResponse>("/auth/login", credentials);
      return data;
    },
    getMe: async () => {
      const { data } = await apiClient.get("/auth/me");
      return data;
    },
  },

  // Applications
  applications: {
    list: async (params?: {
      include_archived?: boolean;
      app_type?: string;
      search?: string;
      skip?: number;
      limit?: number;
    }): Promise<ApplicationResponse[]> => {
      const { data } = await apiClient.get<ApplicationResponse[]>("/applications/", { params });
      return data;
    },
    getById: async (id: string): Promise<ApplicationResponse> => {
      const { data } = await apiClient.get<ApplicationResponse>(`/applications/${id}`);
      return data;
    },
    create: async (app: ApplicationCreate): Promise<ApplicationResponse> => {
      const { data } = await apiClient.post<ApplicationResponse>("/applications/", app);
      return data;
    },
    update: async (id: string, app: ApplicationUpdate): Promise<ApplicationResponse> => {
      const { data } = await apiClient.put<ApplicationResponse>(`/applications/${id}`, app);
      return data;
    },
    getReadiness: async (id: string): Promise<DiscoveryReadinessResponse> => {
      const { data } = await apiClient.get<DiscoveryReadinessResponse>(`/applications/${id}/readiness`);
      return data;
    },
    archive: async (id: string): Promise<ApplicationArchiveResponse> => {
      const { data } = await apiClient.post<ApplicationArchiveResponse>(`/applications/${id}/archive`);
      return data;
    },
    restore: async (id: string): Promise<ApplicationArchiveResponse> => {
      const { data } = await apiClient.post<ApplicationArchiveResponse>(`/applications/${id}/restore`);
      return data;
    },
    purge: async (id: string): Promise<ApplicationPurgeResponse> => {
      const { data } = await apiClient.delete<ApplicationPurgeResponse>(`/admin/applications/${id}/purge`);
      return data;
    },
    delete: async (id: string): Promise<void> => {
      await apiClient.delete(`/applications/${id}`);
    },
  },

  // Scans
  scans: {
    list: async (appId?: string): Promise<ScanResponse[]> => {
      const params = appId ? { app_id: appId } : {};
      const { data } = await apiClient.get<ScanResponse[]>("/scans/", { params });
      return data;
    },
    getById: async (id: string): Promise<ScanResponse> => {
      const { data } = await apiClient.get<ScanResponse>(`/scans/${id}`);
      return data;
    },
    getProgress: async (id: string): Promise<ScanProgress> => {
      const { data } = await apiClient.get<ScanProgress>(`/scans/${id}/progress`);
      return data;
    },
    launch: async (scan: ScanCreate): Promise<ScanResponse> => {
      const { data } = await apiClient.post<ScanResponse>("/scans/", scan);
      return data;
    },
    abort: async (id: string): Promise<ScanResponse> => {
      const { data } = await apiClient.post<ScanResponse>(`/scans/${id}/abort`);
      return data;
    },
  },

  // Discovery
  discovery: {
    uploadSpecification: async (
      applicationId: string,
      file: File,
      environmentId?: string,
      specType?: string
    ): Promise<SpecificationUploadResponse> => {
      const formData = new FormData();
      formData.append("application_id", applicationId);
      formData.append("file", file);
      if (environmentId) formData.append("environment_id", environmentId);
      if (specType) formData.append("spec_type", specType);

      const { data } = await apiClient.post<SpecificationUploadResponse>(
        "/discovery/specifications/upload",
        formData,
        {
          headers: {
            "Content-Type": "multipart/form-data",
          },
        }
      );
      return data;
    },

    importSpecificationUrl: async (
      payload: SpecificationUrlRequest
    ): Promise<SpecificationUploadResponse> => {
      const { data } = await apiClient.post<SpecificationUploadResponse>(
        "/discovery/specifications/url",
        payload
      );
      return data;
    },

    listSpecifications: async (params?: {
      application_id?: string;
      app_id?: string;
      skip?: number;
      limit?: number;
    }): Promise<SpecificationSummaryResponse[]> => {
      const { data } = await apiClient.get<SpecificationSummaryResponse[]>(
        "/discovery/specifications",
        { params }
      );
      return data;
    },

    triggerCrawl: async (
      payload: DiscoveryCrawlRequest
    ): Promise<DiscoveryCrawlResponse> => {
      const { data } = await apiClient.post<DiscoveryCrawlResponse>(
        "/discovery/crawl",
        payload
      );
      return data;
    },

    getJobStatus: async (jobId: string): Promise<DiscoveryCrawlResponse> => {
      const { data } = await apiClient.get<DiscoveryCrawlResponse>(
        `/discovery/jobs/${jobId}`
      );
      return data;
    },

    listEndpoints: async (
      filters?:
        | {
            application_id?: string;
            app_id?: string;
            environment_id?: string;
            method?: string;
            risk_level?: string;
            auth_required?: boolean;
            discovery_source?: string;
            discovery_status?: string;
            search?: string;
            skip?: number;
            limit?: number;
          }
        | string
    ): Promise<EndpointResponse[]> => {
      const params =
        typeof filters === "string"
          ? { application_id: filters }
          : filters || {};
      const { data } = await apiClient.get<EndpointResponse[]>(
        "/discovery/endpoints",
        { params }
      );
      return data;
    },

    getEndpointById: async (id: string): Promise<EndpointResponse> => {
      const { data } = await apiClient.get<EndpointResponse>(
        `/discovery/endpoints/${id}`
      );
      return data;
    },

    updateEndpoint: async (
      id: string,
      update: EndpointUpdateRequest
    ): Promise<EndpointResponse> => {
      const { data } = await apiClient.patch<EndpointResponse>(
        `/discovery/endpoints/${id}`,
        update
      );
      return data;
    },

    decommissionEndpoint: async (
      id: string
    ): Promise<EndpointDecommissionResponse> => {
      const { data } = await apiClient.delete<EndpointDecommissionResponse>(
        `/discovery/endpoints/${id}`
      );
      return data;
    },

    listRelationships: async (params?: {
      application_id?: string;
      app_id?: string;
      skip?: number;
      limit?: number;
    }): Promise<ResourceRelationshipResponse[]> => {
      const { data } = await apiClient.get<ResourceRelationshipResponse[]>(
        "/discovery/relationships",
        { params }
      );
      return data;
    },

    trigger: async (appId: string) => {
      const { data } = await apiClient.post("/discovery/trigger", null, {
        params: { app_id: appId },
      });
      return data;
    },
  },

  // Vulnerabilities
  vulnerabilities: {
    list: async (filters?: { app_id?: string; scan_id?: string; severity?: string; status_filter?: string }): Promise<VulnerabilityResponse[]> => {
      const { data } = await apiClient.get<VulnerabilityResponse[]>("/vulnerabilities/", { params: filters });
      return data;
    },
    getById: async (id: string): Promise<VulnerabilityResponse> => {
      const { data } = await apiClient.get<VulnerabilityResponse>(`/vulnerabilities/${id}`);
      return data;
    },
    updateStatus: async (id: string, status: string): Promise<VulnerabilityResponse> => {
      const { data } = await apiClient.patch<VulnerabilityResponse>(`/vulnerabilities/${id}/status`, null, {
        params: { new_status: status },
      });
      return data;
    },
  },

  // Attack Chains
  attackChains: {
    list: async (
      params?:
        | {
            application_id?: string;
            app_id?: string;
            scan_id?: string;
            limit?: number;
            offset?: number;
          }
        | string
    ): Promise<AttackChainResponse[]> => {
      const p = typeof params === "string" ? { application_id: params } : params || {};
      const { data } = await apiClient.get<AttackChainResponse[]>("/attack-chains", { params: p });
      return data;
    },
    getById: async (id: string): Promise<AttackChainResponse> => {
      const { data } = await apiClient.get<AttackChainResponse>(`/attack-chains/${id}`);
      return data;
    },
    synthesize: async (payload: {
      application_id: string;
      scan_id?: string;
      max_chains?: number;
    }): Promise<AttackChainResponse[]> => {
      const { data } = await apiClient.post<AttackChainResponse[]>("/attack-chains/synthesize", payload);
      return data;
    },
    getChokePoints: async (chainId: string): Promise<ChokePointReport> => {
      const { data } = await apiClient.get<ChokePointReport>(`/attack-chains/${chainId}/choke-points`);
      return data;
    },
  },

  // Evidence
  evidence: {
    list: async (vulnId?: string): Promise<EvidenceResponse[]> => {
      const params = vulnId ? { vuln_id: vulnId } : {};
      const { data } = await apiClient.get<EvidenceResponse[]>("/evidence/", { params });
      return data;
    },
    getById: async (id: string): Promise<EvidenceResponse> => {
      const { data } = await apiClient.get<EvidenceResponse>(`/evidence/${id}`);
      return data;
    },
  },

  // Regression
  regression: {
    list: async (appId?: string): Promise<RegressionResult[]> => {
      const params = appId ? { app_id: appId } : {};
      const { data } = await apiClient.get<RegressionResult[]>("/regression/", { params });
      return data;
    },
    trigger: async (vulnId: string, appId: string): Promise<RegressionResult> => {
      const { data } = await apiClient.post<RegressionResult>("/regression/run", {
        vulnerability_id: vulnId,
        application_id: appId,
      });
      return data;
    },
  },

  // Reports (Feature 21: Vulnerability Reports)
  reports: {
    getMetrics: async (appId?: string): Promise<ReportDashboardMetrics> => {
      const params = appId ? { application_id: appId } : {};
      const { data } = await apiClient.get<ReportDashboardMetrics>("/reports/metrics", { params });
      return data;
    },
    getSummary: async (appId?: string) => {
      const params = appId ? { app_id: appId } : {};
      const { data } = await apiClient.get("/reports/summary", { params });
      return data;
    },
    listReports: async (params?: {
      search?: string;
      severity?: string;
      status?: string;
      application_id?: string;
      scan_id?: string;
      start_date?: string;
      end_date?: string;
      page?: number;
      limit?: number;
    }): Promise<ReportListPagination> => {
      const { data } = await apiClient.get<ReportListPagination>("/reports", { params });
      return data;
    },
    getReport: async (reportId: string): Promise<VulnerabilityReportDetail> => {
      const { data } = await apiClient.get<VulnerabilityReportDetail>(`/reports/${encodeURIComponent(reportId)}`);
      return data;
    },
    generateReport: async (vulnId: string): Promise<VulnerabilityReportDetail> => {
      const { data } = await apiClient.post<VulnerabilityReportDetail>(`/reports/generate/${vulnId}`);
      return data;
    },
    generateAllForScan: async (scanId: string): Promise<VulnerabilityReportDetail[]> => {
      const { data } = await apiClient.post<VulnerabilityReportDetail[]>(`/reports/scan/${scanId}/generate-all`);
      return data;
    },
    updateStatus: async (
      reportId: string,
      payload: ReportStatusUpdateRequest
    ): Promise<VulnerabilityReportDetail> => {
      const { data } = await apiClient.patch<VulnerabilityReportDetail>(
        `/reports/${encodeURIComponent(reportId)}/status`,
        payload
      );
      return data;
    },
    getStatusHistory: async (reportId: string): Promise<StatusHistoryItem[]> => {
      const { data } = await apiClient.get<StatusHistoryItem[]>(
        `/reports/${encodeURIComponent(reportId)}/history`
      );
      return data;
    },
    exportReport: async (reportId: string, format: "pdf" | "json"): Promise<Blob | any> => {
      const response = await apiClient.get(`/reports/${encodeURIComponent(reportId)}/export`, {
        params: { format },
        responseType: format === "pdf" ? "blob" : "json",
      });
      return response.data;
    },
  },

  // Settings & Safety
  settings: {
    getSafetyPolicy: async () => {
      const { data } = await apiClient.get("/settings/safety-policy");
      return data;
    },
    listScopePermissions: async (appId?: string): Promise<ScopePermissionResponse[]> => {
      const params = appId ? { app_id: appId } : {};
      const { data } = await apiClient.get<ScopePermissionResponse[]>("/settings/scope", { params });
      return data;
    },
    listAuditLogs: async (params?: Record<string, any>): Promise<AuditLogResponse[]> => {
      const { data } = await apiClient.get<AuditLogResponse[]>("/settings/audit-logs", { params });
      return data;
    },
    getAuditOverview: async (): Promise<AuditOverviewResponse> => {
      const { data } = await apiClient.get<AuditOverviewResponse>("/settings/audit-logs/overview");
      return data;
    },
    verifyAuditIntegrity: async (): Promise<AuditIntegrityVerificationResponse> => {
      const { data } = await apiClient.get<AuditIntegrityVerificationResponse>("/settings/audit-logs/verify-integrity");
      return data;
    },
    getAuditEvent: async (id: string): Promise<AuditLogResponse> => {
      const { data } = await apiClient.get<AuditLogResponse>(`/settings/audit-logs/${id}`);
      return data;
    },
    exportAuditLogs: async (): Promise<any[]> => {
      const { data } = await apiClient.get<any[]>("/settings/audit-logs/export");
      return data;
    },
    listExecutionHistory: async (params?: Record<string, any>): Promise<ScanExecutionRecordResponse[]> => {
      const { data } = await apiClient.get<ScanExecutionRecordResponse[]>("/settings/execution-history", { params });
      return data;
    },
    getScanExecutionHistory: async (scanId: string): Promise<ScanExecutionRecordResponse> => {
      const { data } = await apiClient.get<ScanExecutionRecordResponse>(`/settings/execution-history/${scanId}`);
      return data;
    },
    // Feature 26: Scope, Permission & Safety Management
    listScopes: async (orgId?: string): Promise<ScopePolicyResponse[]> => {
      const params = orgId ? { org_id: orgId } : {};
      const { data } = await apiClient.get<ScopePolicyResponse[]>("/settings/scopes", { params });
      return data;
    },
    getScope: async (appId: string): Promise<ScopePolicyResponse> => {
      const { data } = await apiClient.get<ScopePolicyResponse>(`/settings/scopes/${appId}`);
      return data;
    },
    createOrUpdateScope: async (appId: string, payload: ScopePolicyCreate): Promise<ScopePolicyResponse> => {
      const { data } = await apiClient.post<ScopePolicyResponse>(`/settings/scopes/${appId}`, payload);
      return data;
    },
    updateScope: async (appId: string, payload: ScopePolicyUpdate): Promise<ScopePolicyResponse> => {
      const { data } = await apiClient.put<ScopePolicyResponse>(`/settings/scopes/${appId}`, payload);
      return data;
    },
    authorizeScope: async (appId: string, payload: ScopeAuthorizeRequest): Promise<ScopePolicyResponse> => {
      const { data } = await apiClient.post<ScopePolicyResponse>(`/settings/scopes/${appId}/authorize`, payload);
      return data;
    },
    suspendScope: async (appId: string, payload: ScopeSuspendRequest): Promise<ScopePolicyResponse> => {
      const { data } = await apiClient.post<ScopePolicyResponse>(`/settings/scopes/${appId}/suspend`, payload);
      return data;
    },
    revokeScope: async (appId: string, payload: ScopeRevokeRequest): Promise<ScopePolicyResponse> => {
      const { data } = await apiClient.post<ScopePolicyResponse>(`/settings/scopes/${appId}/revoke`, payload);
      return data;
    },
    validateTest: async (payload: TestValidationRequest): Promise<TestValidationResult> => {
      const { data } = await apiClient.post<TestValidationResult>("/settings/validate-test", payload);
      return data;
    },
    listBlockedExecutions: async (appId?: string): Promise<BlockedExecutionResponse[]> => {
      const params = appId ? { app_id: appId } : {};
      const { data } = await apiClient.get<BlockedExecutionResponse[]>("/settings/blocked-executions", { params });
      return data;
    },
  },

  // Feature 3: API Inventory & Mapping
  inventory: {
    getTopology: async (params: {
      application_id: string;
      environment_id?: string;
      cluster_by?: string;
    }): Promise<TopologyGraphResponse> => {
      const { data } = await apiClient.get<TopologyGraphResponse>("/inventory/topology", { params });
      return data;
    },
    getGrouped: async (params: {
      application_id: string;
      environment_id?: string;
      group_by?: string;
    }): Promise<TopologyGraphResponse> => {
      const { data } = await apiClient.get<TopologyGraphResponse>("/inventory/grouped", { params });
      return data;
    },
    getEndpointLineage: async (
      endpointId: string,
      params: { application_id: string; environment_id?: string }
    ): Promise<EndpointLineageProfile> => {
      const { data } = await apiClient.get<EndpointLineageProfile>(
        `/inventory/endpoints/${endpointId}/lineage`,
        { params }
      );
      return data;
    },
    getCoverageGaps: async (params: {
      application_id: string;
      environment_id?: string;
    }): Promise<CoverageGapsReport> => {
      const { data } = await apiClient.get<CoverageGapsReport>("/inventory/gaps", { params });
      return data;
    },
    getTestingPriorities: async (params: {
      application_id: string;
      environment_id?: string;
    }): Promise<TestingPriorityReport> => {
      const { data } = await apiClient.get<TestingPriorityReport>("/inventory/testing-priorities", {
        params,
      });
      return data;
    },
  },

  // Business Logic Scenarios (Feature 11)
  businessLogic: {
    generate: async (
      payload: GenerateBusinessLogicScenariosRequest
    ): Promise<BusinessLogicScenario[]> => {
      const { data } = await apiClient.post<BusinessLogicScenario[]>(
        "/business-logic/generate",
        payload
      );
      return data;
    },

    list: async (params: {
      application_id: string;
      workflow_id?: string;
      category?: BusinessLogicCategory;
      provenance?: EvidenceProvenanceType;
      review_status?: ScenarioReviewStatus;
      min_confidence?: number;
      limit?: number;
      offset?: number;
    }): Promise<BusinessLogicScenario[]> => {
      const { data } = await apiClient.get<BusinessLogicScenario[]>(
        "/business-logic/scenarios",
        { params }
      );
      return data;
    },

    getById: async (
      scenarioId: string,
      applicationId?: string
    ): Promise<BusinessLogicScenario> => {
      const { data } = await apiClient.get<BusinessLogicScenario>(
        `/business-logic/scenarios/${encodeURIComponent(scenarioId)}`,
        { params: applicationId ? { application_id: applicationId } : {} }
      );
      return data;
    },

    updateReview: async (
      scenarioId: string,
      payload: UpdateScenarioReviewRequest,
      applicationId?: string
    ): Promise<BusinessLogicScenario> => {
      const { data } = await apiClient.patch<BusinessLogicScenario>(
        `/business-logic/scenarios/${encodeURIComponent(scenarioId)}/review`,
        payload,
        { params: applicationId ? { application_id: applicationId } : {} }
      );
      return data;
    },

    getSummary: async (
      applicationId: string
    ): Promise<BusinessLogicScenarioSummaryResponse> => {
      const { data } = await apiClient.get<BusinessLogicScenarioSummaryResponse>(
        "/business-logic/summary",
        { params: { application_id: applicationId } }
      );
      return data;
    },
  },

  // Feature 12: Risk Scoring & Prioritization
  riskScoring: {
    assess: async (payload: AssessRiskRequest): Promise<VulnerabilityRiskAssessment[]> => {
      const { data } = await apiClient.post<VulnerabilityRiskAssessment[]>(
        "/risk-scoring/assess",
        payload
      );
      return data;
    },

    listPrioritized: async (
      params: PrioritizedVulnerabilitiesQuery
    ): Promise<PrioritizedVulnerabilitiesResponse> => {
      const { data } = await apiClient.get<PrioritizedVulnerabilitiesResponse>(
        "/risk-scoring/prioritized",
        { params }
      );
      return data;
    },

    getById: async (
      vulnId: string,
      applicationId: string
    ): Promise<VulnerabilityRiskAssessment> => {
      const { data } = await apiClient.get<VulnerabilityRiskAssessment>(
        `/risk-scoring/vulnerabilities/${encodeURIComponent(vulnId)}`,
        { params: { application_id: applicationId } }
      );
      return data;
    },

    getSummary: async (
      applicationId: string,
      scanId?: string
    ): Promise<RiskDistributionSummary> => {
      const { data } = await apiClient.get<RiskDistributionSummary>(
        "/risk-scoring/summary",
        { params: { application_id: applicationId, ...(scanId ? { scan_id: scanId } : {}) } }
      );
      return data;
    },
  },

  // Feature 7: Autonomous Test Planning
  planning: {
    getPlan: async (planId: string): Promise<AttackPlanDetail> => {
      const { data } = await apiClient.get<AttackPlanDetail>(`/planning/plans/${planId}`);
      return data;
    },
    listPlans: async (params?: {
      application_id?: string;
      scan_id?: string;
      limit?: number;
      offset?: number;
    }): Promise<AttackPlanDetail[]> => {
      const { data } = await apiClient.get<AttackPlanDetail[]>("/planning/plans", { params });
      return data;
    },
    generatePlan: async (payload: {
      application_id: string;
      scan_id?: string;
      environment_id?: string;
      max_scenarios?: number;
      focus_categories?: string[];
    }): Promise<AttackPlanDetail> => {
      const { data } = await apiClient.post<AttackPlanDetail>("/planning/generate", payload);
      return data;
    },
    approvePlan: async (planId: string, notes?: string): Promise<AttackPlanDetail> => {
      const { data } = await apiClient.post<AttackPlanDetail>(`/planning/plans/${planId}/approve`, {
        notes,
      });
      return data;
    },
    rejectPlan: async (planId: string, notes?: string): Promise<AttackPlanDetail> => {
      const { data } = await apiClient.post<AttackPlanDetail>(`/planning/plans/${planId}/reject`, {
        notes,
      });
      return data;
    },
    redispatchPlan: async (planId: string): Promise<AttackPlanDetail> => {
      const { data } = await apiClient.post<AttackPlanDetail>(`/planning/plans/${planId}/redispatch`);
      return data;
    },
  },

  // Health
  health: async () => {
    const { data } = await apiClient.get("/health");
    return data;
  },
};

