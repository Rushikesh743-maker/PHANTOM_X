import React, { useState, useEffect, useCallback } from "react";
import {
  Layers,
  Network,
  FolderTree,
  AlertCircle,
  ShieldAlert,
  RefreshCw,
  Server,
  Globe,
  Sliders,
  CheckCircle2,
  ExternalLink,
  GitFork,
  HelpCircle,
  Eye,
} from "lucide-react";
import { PageHeader } from "../components/common/PageHeader";
import { LoadingSpinner } from "../components/common/LoadingSpinner";
import {
  TopologyGraphView,
  GroupedInventoryView,
  EndpointLineageDrawer,
  CoverageGapsPanel,
  TestingPriorityMatrix,
} from "../components/inventory";
import { api } from "../services/api";
import { useAuthStore } from "../stores/authStore";
import {
  ApplicationResponse,
  TopologyGraphResponse,
  TopologyNode,
} from "../types";

export type InventoryTab = "topology" | "grouped" | "gaps" | "priorities";

export const ApiInventoryPage: React.FC = () => {
  const { userRole } = useAuthStore();
  const isAuditor = userRole === "AUDITOR";

  // Application & Environment selection
  const [applications, setApplications] = useState<ApplicationResponse[]>([]);
  const [selectedAppId, setSelectedAppId] = useState<string>("");
  const [selectedEnvId, setSelectedEnvId] = useState<string>("");
  const [isLoadingApps, setIsLoadingApps] = useState<boolean>(true);

  // Active view tab
  const [activeTab, setActiveTab] = useState<InventoryTab>("topology");

  // Topology & Grouped Data
  const [clusterBy, setClusterBy] = useState<string>("resource");
  const [topologyData, setTopologyData] = useState<TopologyGraphResponse | null>(null);
  const [isLoadingTopology, setIsLoadingTopology] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Selected endpoint for lineage drawer
  const [selectedEndpoint, setSelectedEndpoint] = useState<TopologyNode | null>(null);

  // Load applications on initial mount
  useEffect(() => {
    let isMounted = true;
    const fetchApplications = async () => {
      setIsLoadingApps(true);
      try {
        const apps = await api.applications.list({ include_archived: false });
        if (isMounted) {
          setApplications(apps);
          if (apps.length > 0) {
            setSelectedAppId(apps[0].id);
          }
        }
      } catch (err: any) {
        console.error("Failed to load applications for inventory:", err);
        if (isMounted) {
          setErrorMessage("Failed to load applications. Please check your network or credentials.");
        }
      } finally {
        if (isMounted) {
          setIsLoadingApps(false);
        }
      }
    };

    fetchApplications();
    return () => {
      isMounted = false;
    };
  }, []);

  // Selected application entity
  const selectedApp = applications.find((a) => a.id === selectedAppId);
  const environments = selectedApp?.environments || [];

  // Fetch topology & grouped data whenever application, environment, or clusterBy changes
  const fetchTopologyData = useCallback(async () => {
    if (!selectedAppId) {
      setTopologyData(null);
      return;
    }

    setIsLoadingTopology(true);
    setErrorMessage(null);
    // Explicitly reset prior data to prevent stale results from displaying
    setTopologyData(null);

    try {
      const data = await api.inventory.getTopology({
        application_id: selectedAppId,
        environment_id: selectedEnvId || undefined,
        cluster_by: clusterBy,
      });
      setTopologyData(data);
    } catch (err: any) {
      console.error("Failed to fetch topology data:", err);
      setErrorMessage(
        err.response?.data?.detail || "Failed to load API topology graph and catalog."
      );
    } finally {
      setIsLoadingTopology(false);
    }
  }, [selectedAppId, selectedEnvId, clusterBy]);

  useEffect(() => {
    fetchTopologyData();
  }, [fetchTopologyData]);

  // Handle switching to a specific endpoint from external panel (e.g. gaps or priorities)
  const handleSelectEndpointById = useCallback(
    (endpointId: string) => {
      if (!topologyData) return;
      const found = topologyData.nodes.find((n) => n.id === endpointId || String(n.endpoint_id) === endpointId);
      if (found) {
        setSelectedEndpoint(found);
      } else {
        // Construct minimal node so drawer can still request lineage
        setSelectedEndpoint({
          id: endpointId,
          endpoint_id: endpointId,
          label: `Endpoint ${endpointId.substring(0, 8)}...`,
          method: "GET",
          path: `/endpoints/${endpointId}`,
          normalized_path: `/endpoints/${endpointId}`,
          resource_group: "Catalog",
          auth_required: false,
          risk_level: "UNASSESSED",
          discovery_source: "SPECIFICATION",
          discovery_status: "ACTIVE",
          confidence_score: 1.0,
          tags: [],
          parameters_summary: {},
          has_request_schema: false,
          has_response_schema: false,
          is_orphan: false,
        });
      }
    },
    [topologyData]
  );

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <PageHeader
        title="API Inventory & Topology Mapping"
        description="Autonomous endpoint cataloging, resource containment graph, and deterministic security prioritization."
        badge={
          isAuditor ? (
            <span className="px-2.5 py-1 rounded text-xs font-mono bg-purple-500/10 text-purple-400 border border-purple-500/30">
              AUDITOR READ-ONLY
            </span>
          ) : (
            <span className="px-2.5 py-1 rounded text-xs font-mono bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
              ACTIVE SCOPE ENFORCED
            </span>
          )
        }
      />

      {/* Control Toolbar: Application & Environment Selection, Refresh */}
      <div className="bg-phantom-900 border border-slate-800 rounded-lg p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-4">
          {/* Application Selector */}
          <div className="flex items-center gap-2">
            <Server className="w-4 h-4 text-cyan-400" />
            <span className="text-xs font-mono text-slate-400">Application:</span>
            <select
              value={selectedAppId}
              onChange={(e) => {
                setSelectedAppId(e.target.value);
                setSelectedEnvId(""); // Reset environment when app changes
                setSelectedEndpoint(null);
              }}
              disabled={isLoadingApps || applications.length === 0}
              className="bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              {applications.length === 0 ? (
                <option value="">No applications found</option>
              ) : (
                applications.map((app) => (
                  <option key={app.id} value={app.id}>
                    {app.name} ({app.app_type})
                  </option>
                ))
              )}
            </select>
          </div>

          {/* Environment Selector */}
          <div className="flex items-center gap-2">
            <Globe className="w-4 h-4 text-emerald-400" />
            <span className="text-xs font-mono text-slate-400">Environment:</span>
            <select
              value={selectedEnvId}
              onChange={(e) => {
                setSelectedEnvId(e.target.value);
                setSelectedEndpoint(null);
              }}
              disabled={environments.length === 0}
              className="bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="">All Environments (Global)</option>
              {environments.map((env) => (
                <option key={env.id} value={env.id}>
                  {env.name} ({env.env_type})
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Refresh Button */}
        <div className="flex items-center gap-2">
          <button
            onClick={() => fetchTopologyData()}
            disabled={isLoadingTopology || !selectedAppId}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-mono bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors disabled:opacity-50"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 text-cyan-400 ${isLoadingTopology ? "animate-spin" : ""}`}
            />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="flex items-center gap-2 border-b border-slate-800 pb-2 text-xs font-mono">
        <button
          onClick={() => setActiveTab("topology")}
          className={`flex items-center gap-2 px-3 py-1.5 rounded-t transition-colors ${
            activeTab === "topology"
              ? "bg-slate-800 text-cyan-400 border-b-2 border-cyan-400 font-bold"
              : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
          }`}
        >
          <Network className="w-4 h-4" />
          <span>Topology Graph</span>
        </button>

        <button
          onClick={() => setActiveTab("grouped")}
          className={`flex items-center gap-2 px-3 py-1.5 rounded-t transition-colors ${
            activeTab === "grouped"
              ? "bg-slate-800 text-cyan-400 border-b-2 border-cyan-400 font-bold"
              : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
          }`}
        >
          <FolderTree className="w-4 h-4" />
          <span>Grouped Inventory</span>
        </button>

        <button
          onClick={() => setActiveTab("gaps")}
          className={`flex items-center gap-2 px-3 py-1.5 rounded-t transition-colors ${
            activeTab === "gaps"
              ? "bg-slate-800 text-cyan-400 border-b-2 border-cyan-400 font-bold"
              : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
          }`}
        >
          <AlertCircle className="w-4 h-4" />
          <span>Coverage Gaps</span>
        </button>

        <button
          onClick={() => setActiveTab("priorities")}
          className={`flex items-center gap-2 px-3 py-1.5 rounded-t transition-colors ${
            activeTab === "priorities"
              ? "bg-slate-800 text-cyan-400 border-b-2 border-cyan-400 font-bold"
              : "text-slate-400 hover:text-slate-200 hover:bg-slate-900"
          }`}
        >
          <ShieldAlert className="w-4 h-4" />
          <span>Testing Priorities</span>
        </button>
      </div>

      {/* Error Message Display */}
      {errorMessage && (
        <div className="p-4 bg-rose-500/10 border border-rose-500/30 rounded-lg text-rose-400 text-xs font-mono flex items-center justify-between">
          <span>{errorMessage}</span>
          <button
            onClick={() => fetchTopologyData()}
            className="px-2 py-1 rounded bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 underline text-[11px]"
          >
            Retry
          </button>
        </div>
      )}

      {/* Main View Area */}
      {!selectedAppId ? (
        <div className="bg-phantom-950 border border-slate-800 rounded-lg p-12 text-center font-mono">
          <Server className="w-12 h-12 text-slate-600 mx-auto mb-3" />
          <h3 className="text-base font-semibold text-slate-300">No Application Selected</h3>
          <p className="text-xs text-slate-500 mt-1">
            Please register or select an application to view API inventory and topology.
          </p>
        </div>
      ) : (
        <>
          {activeTab === "topology" && (
            <TopologyGraphView
              graphData={
                topologyData || {
                  application_id: selectedAppId,
                  environment_id: selectedEnvId || null,
                  cluster_by: clusterBy,
                  nodes: [],
                  edges: [],
                  clusters: [],
                  total_endpoints: 0,
                  total_edges: 0,
                  stats: {},
                }
              }
              onSelectEndpoint={(ep) => setSelectedEndpoint(ep)}
              isLoading={isLoadingTopology}
            />
          )}

          {activeTab === "grouped" && (
            <GroupedInventoryView
              graphData={
                topologyData || {
                  application_id: selectedAppId,
                  environment_id: selectedEnvId || null,
                  cluster_by: clusterBy,
                  nodes: [],
                  edges: [],
                  clusters: [],
                  total_endpoints: 0,
                  total_edges: 0,
                  stats: {},
                }
              }
              groupBy={clusterBy}
              onGroupByChange={(newStrategy) => setClusterBy(newStrategy)}
              onSelectEndpoint={(ep) => setSelectedEndpoint(ep)}
              onViewOnTopology={(ep) => {
                setActiveTab("topology");
                setSelectedEndpoint(ep);
              }}
            />
          )}

          {activeTab === "gaps" && (
            <CoverageGapsPanel
              applicationId={selectedAppId}
              environmentId={selectedEnvId || undefined}
              onSelectEndpointById={handleSelectEndpointById}
            />
          )}

          {activeTab === "priorities" && (
            <TestingPriorityMatrix
              applicationId={selectedAppId}
              environmentId={selectedEnvId || undefined}
              onSelectEndpointById={handleSelectEndpointById}
            />
          )}
        </>
      )}

      {/* Endpoint Lineage Profile Drawer */}
      {selectedEndpoint && (
        <EndpointLineageDrawer
          endpoint={selectedEndpoint}
          applicationId={selectedAppId}
          environmentId={selectedEnvId || undefined}
          onClose={() => setSelectedEndpoint(null)}
          onSelectConnectedEndpoint={handleSelectEndpointById}
        />
      )}
    </div>
  );
};

export default ApiInventoryPage;
