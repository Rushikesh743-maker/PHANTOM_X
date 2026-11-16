// PHANTOM-X Shared TypeScript Contracts
// Matching Pydantic Schemas in shared/contracts/models.py

export type UserRole = "ADMIN" | "SECURITY_ENGINEER" | "DEVELOPER" | "AUDITOR";

export type ExecutionMode = "OBSERVE" | "ACTIVE_VERIFY" | "ATTACK_SIMULATION";

export type SafetyClassification =
  | "SAFE_READ_ONLY"
  | "LOW_RISK_PROBE"
  | "STATE_MODIFYING"
  | "HIGH_RISK_DESTRUCTIVE";

export type ScanStatus =
  | "QUEUED"
  | "RUNNING"
  | "COMPLETED"
  | "FAILED"
  | "PAUSED"
  | "CANCELLED";

export type SecurityTestStatus =
  | "PENDING"
  | "APPROVED"
  | "RUNNING"
  | "PASSED"
  | "FAILED"
  | "BLOCKED"
  | "SKIPPED";

export type VulnerabilitySeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type VulnerabilityStatus =
  | "DISCOVERED"
  | "VERIFYING"
  | "VERIFIED"
  | "FALSE_POSITIVE"
  | "MITIGATED"
  | "RESOLVED";

export type HttpMethod = "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS" | "HEAD";

export type EndpointRiskLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNASSESSED";

export type AttackChainSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type RegressionTestStatus = "PASSED" | "REGRESSED" | "ERROR" | "SKIPPED";

// ==============================================================================
// 1. APPLICATION
// ==============================================================================

export type ProfilingStatus = "UNPROFILED" | "PROFILING_IN_PROGRESS" | "PROFILED" | "ERROR";

export interface ApplicationEnvironmentResponse {
  id: string;
  name: string;
  base_url: string;
  env_type: string;
}

export interface ScopePolicySummaryResponse {
  scope_status: string;
  authorization_status: string;
  target_domain: string;
  permitted_paths: string[];
}

export interface ApplicationCreate {
  name: string;
  description?: string;
  target_url: string;
  environment_name?: string;
  app_type?: string;
  app_metadata?: Record<string, any>;
  organization_id?: string;
  permitted_paths?: string[];
  excluded_paths?: string[];
  rate_limit_per_second?: number;
}

export type ApplicationRegisterRequest = ApplicationCreate;

export interface ApplicationUpdate {
  name?: string;
  description?: string;
  target_url?: string;
  app_type?: string;
  app_metadata?: Record<string, any>;
  risk_score?: number;
  status?: string;
}

export type ApplicationUpdateRequest = ApplicationUpdate;

export interface ApplicationResponse {
  id: string;
  organization_id: string;
  name: string;
  description?: string;
  target_url: string;
  app_type: string;
  profiling_status: ProfilingStatus | string;
  discovery_ready: boolean;
  risk_score: number;
  status: string;
  is_archived: boolean;
  archived_at?: string | null;
  app_metadata?: Record<string, any>;
  environments?: ApplicationEnvironmentResponse[];
  scope_policy?: ScopePolicySummaryResponse | null;
  created_at: string;
  updated_at: string;
}

export interface DiscoveryReadinessResponse {
  application_id: string;
  discovery_ready: boolean;
  profiling_status: string;
  missing_prerequisites: string[];
}

export interface ApplicationArchiveResponse {
  application_id: string;
  is_archived: boolean;
  archived_at?: string | null;
  message: string;
}

export interface ApplicationPurgeResponse {
  application_id: string;
  purged: boolean;
  message: string;
}

// ==============================================================================
// 2. SCAN
// ==============================================================================

export interface ScanCreate {
  application_id: string;
  configuration_id?: string;
  mode?: ExecutionMode;
  notes?: string;
}

export interface ScanProgress {
  scan_id: string;
  status: ScanStatus;
  percent_complete: number;
  current_phase: string;
  discovered_endpoints_count: number;
  executed_tests_count: number;
  findings_count: number;
  plan_id?: string;
  plan_status?: string;
  active_worker_id?: string;
  dispatch_status?: string;
  timestamp: string;
}

export interface ScanResponse {
  id: string;
  organization_id: string;
  application_id: string;
  configuration_id?: string;
  status: ScanStatus;
  progress: number;
  findings_count: number;
  started_at?: string;
  completed_at?: string;
  created_at: string;
  updated_at: string;
}

// ==============================================================================
// 3. DISCOVERED ENDPOINT
// ==============================================================================

export interface EndpointParameter {
  name: string;
  location: "query" | "path" | "header" | "body" | string;
  param_type: string;
  required: boolean;
  example?: unknown;
}

export interface EndpointAuthentication {
  auth_type: "NONE" | "BEARER" | "BASIC" | "COOKIE" | "API_KEY" | string;
  header_name?: string;
  roles_permitted: string[];
}

export interface EndpointCreate {
  application_id: string;
  path: string;
  method: HttpMethod;
  auth_required?: boolean;
  parameters?: EndpointParameter[];
  authentication?: EndpointAuthentication;
  response_codes?: number[];
  risk_level?: EndpointRiskLevel;
}

export interface EndpointResponse {
  id: string;
  application_id: string;
  organization_id?: string;
  environment_id?: string | null;
  path: string;
  normalized_path?: string;
  method: HttpMethod;
  auth_required: boolean;
  parameters: Record<string, unknown>[];
  response_codes: number[];
  risk_level: EndpointRiskLevel;
  discovery_source?: string;
  discovery_status?: string;
  request_schema?: Record<string, any>;
  response_schema?: Record<string, any>;
  last_seen_at?: string | null;
  confidence_score?: number;
  raw_metadata?: Record<string, any>;
  created_at: string;
  updated_at: string;
}

export interface SpecificationUploadResponse {
  id: string;
  application_id: string;
  spec_type: string;
  title?: string | null;
  version?: string | null;
  checksum_sha256: string;
  endpoints_discovered: number;
  endpoints_created: number;
  endpoints_updated: number;
  created_at: string;
}

export interface SpecificationUrlRequest {
  application_id: string;
  source_url: string;
  environment_id?: string | null;
  spec_type?: string | null;
}

export interface SpecificationSummaryResponse {
  id: string;
  organization_id: string;
  application_id: string;
  spec_type: string;
  version?: string | null;
  title?: string | null;
  source_url?: string | null;
  checksum_sha256: string;
  endpoints_count: number;
  created_at: string;
  updated_at: string;
}

export interface DiscoveryCrawlRequest {
  application_id: string;
  environment_id?: string | null;
  seed_paths?: string[];
  max_requests?: number;
  max_redirects?: number;
  timeout_seconds?: number;
}

export interface ScopeRejectionRecord {
  url: string;
  method: string;
  violation_category: string;
  reason: string;
  timestamp: string;
}

export interface DiscoveryCrawlResponse {
  job_id: string;
  status: string;
  application_id: string;
  environment_id?: string | null;
  request_count: number;
  discovered_endpoint_count: number;
  blocked_request_count: number;
  error_count: number;
  started_at: string;
  completed_at?: string | null;
  scope_rejections: ScopeRejectionRecord[];
}

export interface EndpointUpdateRequest {
  auth_required?: boolean;
  risk_level?: EndpointRiskLevel;
  parameters?: Record<string, any>[];
  response_codes?: number[];
  raw_metadata?: Record<string, any>;
}

export interface EndpointDecommissionResponse {
  status: string;
  id: string;
  discovery_status: string;
  message: string;
}

export interface ResourceRelationshipResponse {
  id: string;
  application_id: string;
  source_resource: string;
  target_resource: string;
  relationship_type: string;
  is_bidirectional: boolean;
  created_at: string;
  updated_at: string;
}

// ==============================================================================
// 4. ATTACK PLAN
// ==============================================================================

export interface AttackScenario {
  scenario_id: string;
  name: string;
  category: string;
  target_endpoint: string;
  method: HttpMethod;
  hypothesis: string;
  safety_classification: SafetyClassification;
  preconditions: string[];
}

export interface AttackPlanRequest {
  scan_id: string;
  application_id: string;
  risk_appetite?: "LOW" | "MEDIUM" | "HIGH";
}

export interface AttackPlanResponse {
  id: string;
  scan_id: string;
  application_id: string;
  status: "DRAFT" | "APPROVED" | "REJECTED" | "EXECUTED";
  scenarios: AttackScenario[];
  approved_by?: string;
  approved_at?: string;
  created_at: string;
}

export interface PlannedScenarioDetail {
  scenario_id: string;
  endpoint_id: string;
  endpoint_path: string;
  http_method: string;
  test_category: string;
  title: string;
  hypothesis: string;
  supporting_evidence?: string[];
  preconditions?: string[];
  expected_behavior?: string;
  safety_classification: string;
  priority_score: number;
  priority_band?: string;
  explanation?: string;
  scope_validation?: {
    is_allowed: boolean;
    violation_category?: string;
    blocked_reason?: string;
  };
}

export interface AttackPlanDetail {
  id: string;
  application_id: string;
  scan_id: string;
  status: "DRAFT" | "APPROVED" | "REJECTED" | "EXECUTED";
  total_scenarios: number;
  scenarios_by_category?: Record<string, number>;
  scenarios_by_safety?: Record<string, number>;
  highest_priority_score?: number;
  created_at: string;
  approved_at?: string;
  approved_by?: string;
  notes?: string;
  scenarios: PlannedScenarioDetail[];
}

// ==============================================================================
// 5. SECURITY TEST
// ==============================================================================

export interface SecurityTestRequest {
  plan_id: string;
  endpoint_id: string;
  test_category: string;
  test_parameters?: Record<string, unknown>;
  safety_classification?: SafetyClassification;
}

export interface SecurityTestResponse {
  id: string;
  plan_id: string;
  endpoint_id: string;
  test_category: string;
  test_parameters: Record<string, unknown>;
  safety_classification: SafetyClassification;
  status: SecurityTestStatus;
  result_summary?: string;
  created_at: string;
  updated_at: string;
}

// ==============================================================================
// 6. EVIDENCE
// ==============================================================================

export interface EvidenceCreate {
  vulnerability_id?: string;
  test_id?: string;
  request_dump: string;
  response_dump: string;
  proof_data?: Record<string, unknown>;
  screenshot_url?: string;
  har_entry?: Record<string, unknown>;
}

export interface EvidenceResponse {
  id: string;
  vulnerability_id?: string;
  test_id?: string;
  request_dump: string;
  response_dump: string;
  proof_data: Record<string, unknown>;
  screenshot_url?: string;
  created_at: string;
}

// ==============================================================================
// 7. VULNERABILITY
// ==============================================================================

export interface VulnerabilityCreate {
  application_id: string;
  scan_id?: string;
  test_id?: string;
  title: string;
  severity: VulnerabilitySeverity;
  status?: VulnerabilityStatus;
  endpoint: string;
  confidence?: number;
  recommendation: string;
  cwe_id?: string;
  cvss_score?: number;
}

export interface VulnerabilityResponse {
  id: string;
  organization_id: string;
  application_id: string;
  scan_id?: string;
  test_id?: string;
  title: string;
  severity: VulnerabilitySeverity;
  status: VulnerabilityStatus;
  endpoint: string;
  confidence: number;
  recommendation: string;
  cwe_id?: string;
  cvss_score?: number;
  evidence?: EvidenceResponse[];
  created_at: string;
  updated_at: string;
}

// ==============================================================================
// 8. ATTACK CHAIN & PROVENANCE INTELLIGENCE
// ==============================================================================

export type ProvenanceType = "OBSERVED" | "VERIFIED" | "INFERRED" | "HYPOTHETICAL" | "DISPUTED";

export interface AttackChainNode {
  id: string;
  label: string;
  step_type: string;
  endpoint?: string;
  endpoint_id?: string;
  vulnerability_id?: string;
  severity: VulnerabilitySeverity;
  provenance: ProvenanceType;
  evidence_id?: string;
  evidence_summary?: string;
  metadata?: Record<string, any>;
}

export interface AttackChainEdge {
  id: string;
  source: string;
  target: string;
  description: string;
  provenance: ProvenanceType;
  transition_type?: string;
  evidence_id?: string;
  metadata?: Record<string, any>;
}

export interface ChokePointItem {
  node_id: string;
  label: string;
  step_type: string;
  endpoint?: string;
  vulnerability_id?: string;
  severity: VulnerabilitySeverity;
  provenance: ProvenanceType;
  severed_paths_count: number;
  impact_score: number;
  recommendation: string;
}

export interface ChokePointReport {
  chain_id: string;
  application_id: string;
  total_choke_points: number;
  choke_points: ChokePointItem[];
}

export interface AttackChainResponse {
  id: string;
  application_id: string;
  scan_id?: string;
  title: string;
  description: string;
  severity: AttackChainSeverity;
  nodes: AttackChainNode[];
  edges: AttackChainEdge[];
  is_verified: boolean;
  provenance_summary?: Record<string, number>;
  choke_points?: string[];
  created_at: string;
  updated_at: string;
}

// ==============================================================================
// 8B. BUSINESS LOGIC SCENARIO GENERATION (FEATURE 11)
// ==============================================================================

export type BusinessLogicCategory =
  | "BOOKING_RESERVATION"
  | "CANCELLATION_REFUND"
  | "PAYMENT_TRANSACTION"
  | "ORDER_LIFECYCLE"
  | "DUPLICATE_REPLAY"
  | "INVALID_STATE_TRANSITION"
  | "QUANTITY_PRICE_LIMIT"
  | "WORKFLOW_SEQUENCE"
  | "TIME_DEPENDENT_RULE"
  | "OWNERSHIP_ENTITLEMENT";

export type EvidenceProvenanceType = "OBSERVED" | "INFERRED" | "HYPOTHETICAL" | "UNKNOWN";

export type ScenarioReviewStatus = "PENDING_REVIEW" | "ACCEPTED" | "REJECTED";

export interface BusinessRuleDefinition {
  rule_id: string;
  rule_name: string;
  rule_statement: string;
  invariant_type: string;
  context_source: string;
}

export interface ScenarioStep {
  step_index: number;
  action: string;
  endpoint_path: string;
  http_method: string;
  endpoint_id?: string;
  payload_modifications?: Record<string, any>;
  headers_modifications?: Record<string, any>;
  expected_behavior: string;
}

export interface BusinessLogicScenario {
  scenario_id: string;
  application_id: string;
  workflow_id?: string;
  workflow_name?: string;
  name: string;
  description: string;
  category: BusinessLogicCategory;
  business_rule: BusinessRuleDefinition;
  target_endpoint_id?: string;
  target_endpoint_path: string;
  target_http_method: string;
  positive_baseline_step: ScenarioStep;
  negative_test_step: ScenarioStep;
  rationale: string;
  supporting_evidence: Record<string, any>[];
  confidence_score: number;
  provenance: EvidenceProvenanceType;
  requires_human_review: boolean;
  review_status: ScenarioReviewStatus;
  review_notes?: string;
  reviewed_by?: string;
  safety_classification: SafetyClassification;
  generated_at: string;
}

export interface GenerateBusinessLogicScenariosRequest {
  application_id: string;
  workflow_id?: string;
  categories?: BusinessLogicCategory[];
  min_confidence?: number;
  max_scenarios?: number;
}

export interface UpdateScenarioReviewRequest {
  review_status: ScenarioReviewStatus;
  review_notes?: string;
}

export interface BusinessLogicScenarioSummaryResponse {
  application_id: string;
  total_scenarios: number;
  by_category: Record<string, number>;
  by_provenance: Record<string, number>;
  by_review_status: Record<string, number>;
  average_confidence: number;
  requires_review_count: number;
}

// ==============================================================================
// 8.2 RISK SCORING & PRIORITIZATION (FEATURE 12)
// ==============================================================================

export type RiskLevel =
  | "CRITICAL"
  | "HIGH"
  | "MEDIUM"
  | "LOW"
  | "INFORMATIONAL"
  | "UNKNOWN";

export type RemediationPriority =
  | "P0_IMMEDIATE"
  | "P1_HIGH"
  | "P2_MEDIUM"
  | "P3_LOW";

export type RiskFactorType =
  | "POSITIVE_RISK"
  | "MITIGATING"
  | "UNCERTAINTY";

export interface ContributingFactor {
  dimension: string;
  factor_type: RiskFactorType;
  name: string;
  description: string;
  score_delta: number;
  evidence_reference?: string;
}

export interface DimensionBreakdown {
  severity_score: number;
  exploitability_score: number;
  business_impact_score: number;
  exposure_score: number;
  confidence_score: number;
  attack_chain_score: number;
}

export interface AttackChainContext {
  in_attack_chain: boolean;
  chain_id?: string;
  chain_title?: string;
  is_choke_point: boolean;
  severed_paths_count: number;
  chain_provenance?: string;
}

export interface VulnerabilityRiskAssessment {
  vulnerability_id: string;
  application_id: string;
  scan_id?: string;
  vulnerability_title: string;
  vulnerability_severity: VulnerabilitySeverity;
  vulnerability_status: VulnerabilityStatus;
  cvss_score?: number;
  cwe_id?: string;
  endpoint_path: string;
  http_method: string;
  risk_score: number;
  risk_level: RiskLevel;
  remediation_priority: RemediationPriority;
  dimension_breakdown: DimensionBreakdown;
  contributing_factors: ContributingFactor[];
  missing_information_factors: string[];
  attack_chain_context: AttackChainContext;
  remediation_recommendation: string;
  scoring_model_version: string;
  assessed_at: string;
}

export interface RiskDistributionSummary {
  application_id: string;
  total_assessed: number;
  by_risk_level: Record<string, number>;
  by_remediation_priority: Record<string, number>;
  by_severity: Record<string, number>;
  average_risk_score: number;
  critical_choke_points_count: number;
  uncertain_findings_count: number;
  model_version: string;
  last_assessed_at?: string;
}

export interface AssessRiskRequest {
  application_id: string;
  scan_id?: string;
  force_refresh?: boolean;
}

export interface PrioritizedVulnerabilitiesQuery {
  application_id: string;
  scan_id?: string;
  risk_level?: RiskLevel;
  severity?: VulnerabilitySeverity;
  status?: VulnerabilityStatus;
  min_score?: number;
  max_score?: number;
  choke_point_only?: boolean;
  sort_by?: string;
  sort_order?: string;
  limit?: number;
  offset?: number;
}

export interface PrioritizedVulnerabilitiesResponse {
  items: VulnerabilityRiskAssessment[];
  total: number;
  offset: number;
  limit: number;
}


// ==============================================================================
// 9. REGRESSION
// ==============================================================================

export interface RegressionTestRequest {
  vulnerability_id: string;
  application_id: string;
  trigger_reason?: string;
}

export interface RegressionResult {
  id: string;
  vulnerability_id: string;
  application_id: string;
  status: RegressionTestStatus;
  last_run_at: string;
  result_summary: string;
  is_reintroduced: boolean;
  created_at: string;
}

// ==============================================================================
// 10. AUDIT & SAFETY
// ==============================================================================

export interface AuditLogResponse {
  id: string;
  organization_id: string;
  sequence_number?: number;
  user_id?: string;
  actor_email?: string;
  actor_role?: string;
  application_id?: string;
  scan_id?: string;
  category?: string;
  event_type?: string;
  action: string;
  status?: string;
  severity?: string;
  source_module?: string;
  target_type: string;
  target_id?: string;
  details: Record<string, unknown>;
  ip_address?: string;
  correlation_id?: string;
  event_hash?: string;
  prev_event_hash?: string;
  created_at: string;
  updated_at?: string;
}

// Feature 25: Audit Logs & Execution History Types
export type AuditCategory =
  | "AUTHENTICATION"
  | "APPLICATION_MANAGEMENT"
  | "AUTHORIZATION"
  | "SECURITY_TESTING"
  | "VULNERABILITY"
  | "PLATFORM";

export interface AuditOverviewResponse {
  total_events: number;
  successful_events: number;
  failed_events: number;
  blocked_events: number;
  critical_events: number;
  categories_breakdown: Record<string, number>;
  generated_at: string;
}

export interface AuditIntegrityVerificationResponse {
  is_intact: boolean;
  records_checked: number;
  anomalies: string[];
  broken_event_ids: string[];
  verified_at: string;
  genesis_event_id?: string;
  latest_event_id?: string;
  chain_head_hash?: string;
}

export interface ScanLifecycleEvent {
  status: string;
  timestamp: string;
  note?: string;
  details?: Record<string, unknown>;
}

export interface ScanExecutionRecordResponse {
  id: string;
  organization_id: string;
  scan_id: string;
  application_id: string;
  initiating_user_id?: string;
  initiating_user?: string;
  start_time?: string;
  end_time?: string;
  duration_seconds?: number;
  final_status: string;
  tests_executed: number;
  tests_blocked: number;
  verified_findings: number;
  failure_reason?: string;
  lifecycle_events: ScanLifecycleEvent[];
  created_at: string;
  updated_at: string;
}

export interface ScopePermissionResponse {
  id: string;
  organization_id: string;
  application_id: string;
  host_pattern: string;
  allowed_methods: string[];
  rate_limit_rps: number;
  is_destructive_allowed: boolean;
  created_at: string;
  updated_at: string;
}

// Feature 26: Scope, Permission & Safety Management Types
export type ScopeStatus = "DRAFT" | "ACTIVE" | "SUSPENDED" | "EXPIRED";
export type AuthorizationStatus = "PENDING" | "AUTHORIZED" | "REVOKED" | "EXPIRED";

export interface ScopePolicyBase {
  target_domain: string;
  base_url: string;
  permitted_paths: string[];
  excluded_paths: string[];
  rate_limit_rps: number;
  max_concurrency: number;
  max_scan_duration_minutes: number;
  allowed_methods: string[];
  restricted_endpoint_patterns: string[];
  require_synthetic_auth: boolean;
  allow_destructive: boolean;
}

export interface ScopePolicyCreate extends ScopePolicyBase {
  application_id?: string;
}

export interface ScopePolicyUpdate {
  target_domain?: string;
  base_url?: string;
  permitted_paths?: string[];
  excluded_paths?: string[];
  rate_limit_rps?: number;
  max_concurrency?: number;
  max_scan_duration_minutes?: number;
  allowed_methods?: string[];
  restricted_endpoint_patterns?: string[];
  require_synthetic_auth?: boolean;
  allow_destructive?: boolean;
  scope_status?: ScopeStatus;
}

export interface ScopePolicyResponse extends ScopePolicyBase {
  id: string;
  organization_id: string;
  application_id: string;
  application_name?: string;
  scope_status: ScopeStatus;
  authorization_status: AuthorizationStatus;
  authorized_by?: string;
  authorizer_role?: string;
  authorization_notes?: string;
  valid_from?: string;
  valid_until?: string;
  created_at: string;
  updated_at: string;
}

export interface ScopeAuthorizeRequest {
  authorized_by: string;
  authorizer_role: string;
  valid_days: number;
  authorization_notes?: string;
}

export interface ScopeSuspendRequest {
  reason: string;
}

export interface ScopeRevokeRequest {
  reason: string;
}

export interface TestValidationRequest {
  application_id?: string;
  target_url: string;
  http_method?: string;
  payload_sample?: string;
  source_agent?: string;
  dry_run?: boolean;
}

export interface TestValidationResult {
  is_allowed: boolean;
  violation_category?: string;
  reason: string;
  application_id?: string;
  target_url: string;
  http_method: string;
  checked_at: string;
}

export interface BlockedExecutionResponse {
  id: string;
  organization_id: string;
  application_id?: string;
  application_name?: string;
  target_url: string;
  http_method: string;
  violation_category: string;
  blocked_reason: string;
  payload_sample?: string;
  source_agent?: string;
  client_ip?: string;
  created_at: string;
}

// ==============================================================================
// 11. AUTHENTICATION & USER
// ==============================================================================

export interface UserLogin {
  email: string;
  password: string;
}

export interface UserResponse {
  id: string;
  organization_id: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user_id: string;
  email: string;
  role: UserRole;
}

// ==============================================================================
// 12. FEATURE 21: VULNERABILITY REPORTS
// ==============================================================================

export type ReportLifecycleStatus =
  | "OPEN"
  | "IN_PROGRESS"
  | "FIXED"
  | "ACCEPTED_RISK"
  | "FALSE_POSITIVE"
  | "REOPENED";

export interface StatusHistoryItem {
  id: string;
  report_id: string;
  organization_id: string;
  from_status: string;
  to_status: string;
  changed_by_user_id?: string;
  changed_by_email?: string;
  reason?: string;
  created_at: string;
}

export interface SanitizedEvidenceItem {
  id: string;
  request_dump: string;
  response_dump: string;
  proof_data: Record<string, any>;
  screenshot_url?: string;
  har_entry?: Record<string, any>;
  created_at?: string;
}

export interface VulnerabilityReportListItem {
  id: string;
  report_id: string;
  vulnerability_id: string;
  application_id: string;
  application_name?: string;
  scan_id?: string;
  title: string;
  severity: VulnerabilitySeverity;
  status: ReportLifecycleStatus;
  cvss_score?: number;
  cwe_id?: string;
  endpoint: string;
  http_method: string;
  business_impact: string;
  created_at: string;
  updated_at: string;
}

export interface VulnerabilityReportDetail {
  id: string;
  report_id: string;
  organization_id: string;
  vulnerability_id: string;
  application_id: string;
  application_name?: string;
  scan_id?: string;
  title: string;
  severity: VulnerabilitySeverity;
  status: ReportLifecycleStatus;
  cvss_score?: number;
  cwe_id?: string;
  endpoint: string;
  http_method: string;
  technical_details: Record<string, any>;
  expected_behavior: string;
  actual_behavior: string;
  business_impact: string;
  reproduction_steps: string[];
  remediation_advice: string;
  evidence_summary: Record<string, any>;
  evidences: SanitizedEvidenceItem[];
  status_history: StatusHistoryItem[];
  created_at: string;
  updated_at: string;
}

export interface ReportStatusUpdateRequest {
  new_status: ReportLifecycleStatus;
  reason?: string;
}

export interface ReportDashboardMetrics {
  total_reports: number;
  severity_distribution: Record<string, number>;
  status_distribution: Record<string, number>;
  critical_and_high_open: number;
  remediation_rate: number;
  total_applications: number;
  total_scans: number;
}

export interface ReportListPagination {
  items: VulnerabilityReportListItem[];
  total: number;
  page: number;
  limit: number;
  total_pages: number;
}

// Feature 3: API Inventory & Mapping Types
export * from "./inventory";


