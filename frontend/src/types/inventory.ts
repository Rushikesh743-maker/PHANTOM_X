// PHANTOM-X Feature 3: API Inventory & Mapping Types
// Derived from backend/app/features/application_intelligence/api_inventory_mapping/schemas.py

export type RelationshipClassification = "DECLARED" | "OBSERVED" | "INFERRED" | "UNKNOWN";

export type RelationshipType =
  | "CONTAINS"
  | "PRODUCES_PARAM_FOR"
  | "OBSERVED_TRANSITION"
  | "WORKFLOW_SEQUENCE"
  | "DECLARED_LINK";

export interface LineageMatchedParameter {
  source_property: string;
  target_parameter: string;
  location: string; // "path" | "query" | "header" | "body"
  source_type?: string | null;
  target_type?: string | null;
}

export interface LineageEdge {
  source_endpoint_id: string;
  target_endpoint_id: string;
  relationship_type: string;
  classification: RelationshipClassification;
  matched_parameters: LineageMatchedParameter[];
  evidence: Record<string, any>;
  confidence: number;
}

export interface EndpointLineageProfile {
  endpoint_id: string;
  incoming: LineageEdge[];
  outgoing: LineageEdge[];
  is_orphan: boolean;
  total_incoming: number;
  total_outgoing: number;
}

export interface TopologyNode {
  id: string;
  endpoint_id: string;
  label: string;
  method: string;
  path: string;
  normalized_path: string;
  resource_group: string;
  auth_required: boolean;
  risk_level: string;
  discovery_source: string;
  discovery_status: string;
  confidence_score: number;
  tags: string[];
  cluster_id?: string | null;
  parameters_summary: Record<string, number>;
  has_request_schema: boolean;
  has_response_schema: boolean;
  is_orphan: boolean;
}

export interface ResourceClusterNode {
  id: string;
  name: string;
  cluster_type: string; // "resource" | "path" | "tag" | "none"
  endpoint_count: number;
  endpoint_ids: string[];
}

export interface TopologyEdge {
  id: string;
  source: string;
  target: string;
  relationship_type: string;
  classification: RelationshipClassification;
  label?: string | null;
  matched_parameters: LineageMatchedParameter[];
  metadata: Record<string, any>;
}

export interface TopologyGraphResponse {
  application_id: string;
  environment_id?: string | null;
  cluster_by: string;
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  clusters: ResourceClusterNode[];
  total_endpoints: number;
  total_edges: number;
  stats: Record<string, any>;
}

export type GapType =
  | "ORPHAN_ENDPOINT"
  | "MISSING_REQUEST_SCHEMA"
  | "MISSING_RESPONSE_SCHEMA"
  | "UNASSESSED_RISK"
  | "LOW_CONFIDENCE"
  | "UNKNOWN_AUTH_STATE"
  | "UNAUTHENTICATED_MUTATION";

export interface CoverageGapFinding {
  endpoint_id: string;
  gap_type: GapType;
  severity: "HIGH" | "MEDIUM" | "LOW" | "INFO";
  title: string;
  description: string;
  reason: string;
  endpoint_path: string;
  endpoint_method: string;
  remediation_hint?: string | null;
}

export interface CoverageGapsReport {
  application_id: string;
  environment_id?: string | null;
  total_endpoints_analyzed: number;
  gap_count_by_type: Record<string, number>;
  findings: CoverageGapFinding[];
}

export type TestingPriorityCategory = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface TestingPriorityCandidate {
  endpoint_id: string;
  path: string;
  method: string;
  priority_score: number;
  priority_category: TestingPriorityCategory;
  contributing_signals: string[];
  explanation: string;
  suggested_test_categories: string[];
}

export interface TestingPriorityReport {
  application_id: string;
  environment_id?: string | null;
  candidates: TestingPriorityCandidate[];
  total_candidates: number;
}
