import React, { useState, useEffect, useCallback } from "react";
import {
  Compass,
  UploadCloud,
  Globe,
  Radar,
  GitFork,
  Search,
  Filter,
  RefreshCw,
  Key,
  Eye,
  Edit2,
  Trash2,
  AlertCircle,
  ShieldAlert,
  Layers,
  ChevronLeft,
  ChevronRight,
  Plus,
} from "lucide-react";
import { PageHeader } from "../components/common/PageHeader";
import { StatCard } from "../components/common/StatCard";
import { EmptyState } from "../components/common/EmptyState";
import { LoadingSpinner } from "../components/common/LoadingSpinner";
import {
  SpecificationUploadModal,
  SpecificationUrlModal,
  RuntimeCrawlModal,
  EndpointDetailDrawer,
  EndpointEditModal,
  EndpointDecommissionModal,
  ResourceRelationshipsPanel,
} from "../components/discovery";
import { api } from "../services/api";
import { useAuthStore } from "../stores/authStore";
import {
  ApplicationResponse,
  EndpointResponse,
  SpecificationSummaryResponse,
} from "../types";

export const ApiDiscoveryPage: React.FC = () => {
  const { userRole } = useAuthStore();
  const canManage =
    userRole === "ADMIN" ||
    userRole === "SECURITY_ENGINEER" ||
    userRole === "DEVELOPER";

  // Application selection
  const [applications, setApplications] = useState<ApplicationResponse[]>([]);
  const [selectedAppId, setSelectedAppId] = useState<string>("");
  const [selectedEnvId, setSelectedEnvId] = useState<string>("");

  // Endpoints inventory
  const [endpoints, setEndpoints] = useState<EndpointResponse[]>([]);
  const [specifications, setSpecifications] = useState<SpecificationSummaryResponse[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Filters
  const [search, setSearch] = useState<string>("");
  const [methodFilter, setMethodFilter] = useState<string>("ALL");
  const [riskFilter, setRiskFilter] = useState<string>("ALL");
  const [sourceFilter, setSourceFilter] = useState<string>("ALL");
  const [statusFilter, setStatusFilter] = useState<string>("ACTIVE");
  const [authFilter, setAuthFilter] = useState<string>("ALL");

  // Pagination
  const [page, setPage] = useState<number>(0);
  const pageSize = 25;

  // Modals & Drawer state
  const [isUploadModalOpen, setIsUploadModalOpen] = useState<boolean>(false);
  const [isUrlModalOpen, setIsUrlModalOpen] = useState<boolean>(false);
  const [isCrawlModalOpen, setIsCrawlModalOpen] = useState<boolean>(false);
  const [isHierarchyOpen, setIsHierarchyOpen] = useState<boolean>(false);

  const [inspectEndpoint, setInspectEndpoint] = useState<EndpointResponse | null>(null);
  const [editEndpoint, setEditEndpoint] = useState<EndpointResponse | null>(null);
  const [decommissionEndpoint, setDecommissionEndpoint] = useState<EndpointResponse | null>(null);

  // Load applications on mount
  useEffect(() => {
    const fetchApplications = async () => {
      try {
        const apps = await api.applications.list({ include_archived: false });
        setApplications(apps);
        if (apps.length > 0) {
          setSelectedAppId(apps[0].id);
        }
      } catch (err: any) {
        console.error("Failed to load applications:", err);
      }
    };
    fetchApplications();
  }, []);

  // Fetch endpoints & specs for currently selected application and filters
  const fetchEndpoints = useCallback(async () => {
    if (!selectedAppId) {
      setEndpoints([]);
      setIsLoading(false);
      return;
    }

    try {
      setIsLoading(true);
      setErrorMessage(null);

      const params: any = {
        application_id: selectedAppId,
        skip: page * pageSize,
        limit: pageSize,
      };

      if (selectedEnvId) params.environment_id = selectedEnvId;
      if (methodFilter !== "ALL") params.method = methodFilter;
      if (riskFilter !== "ALL") params.risk_level = riskFilter;
      if (sourceFilter !== "ALL") params.discovery_source = sourceFilter;
      if (statusFilter !== "ALL") params.discovery_status = statusFilter;
      if (authFilter === "AUTH_REQUIRED") params.auth_required = true;
      if (authFilter === "PUBLIC") params.auth_required = false;
      if (search.trim()) params.search = search.trim();

      const [endpointsData, specsData] = await Promise.all([
        api.discovery.listEndpoints(params),
        api.discovery.listSpecifications({ application_id: selectedAppId }).catch(() => []),
      ]);

      setEndpoints(endpointsData);
      setSpecifications(specsData);
    } catch (err: any) {
      console.error("Failed to fetch discovered endpoints:", err);
      const detail = err.response?.data?.detail;
      setErrorMessage(typeof detail === "string" ? detail : err.message || "Failed to load discovered endpoints.");
      setEndpoints([]);
    } finally {
      setIsLoading(false);
    }
  }, [
    selectedAppId,
    selectedEnvId,
    methodFilter,
    riskFilter,
    sourceFilter,
    statusFilter,
    authFilter,
    search,
    page,
    pageSize,
  ]);

  useEffect(() => {
    fetchEndpoints();
  }, [fetchEndpoints]);

  // Derived stats
  const totalCount = endpoints.length;
  const authRequiredCount = endpoints.filter((e) => e.auth_required).length;
  const highOrCriticalCount = endpoints.filter(
    (e) => e.risk_level === "CRITICAL" || e.risk_level === "HIGH"
  ).length;

  const selectedApp = applications.find((a) => a.id === selectedAppId);
  const environments = selectedApp?.environments || [];

  const getMethodBadge = (method: string) => {
    switch (method.toUpperCase()) {
      case "GET":
        return "bg-emerald-500/10 text-emerald-400 border-emerald-500/30";
      case "POST":
        return "bg-blue-500/10 text-blue-400 border-blue-500/30";
      case "PUT":
        return "bg-amber-500/10 text-amber-400 border-amber-500/30";
      case "PATCH":
        return "bg-purple-500/10 text-purple-400 border-purple-500/30";
      case "DELETE":
        return "bg-rose-500/10 text-rose-400 border-rose-500/30";
      default:
        return "bg-slate-500/10 text-slate-400 border-slate-500/30";
    }
  };

  const getRiskBadge = (risk: string) => {
    switch (risk.toUpperCase()) {
      case "CRITICAL":
        return "bg-rose-500/10 text-rose-400 border-rose-500/30";
      case "HIGH":
        return "bg-orange-500/10 text-orange-400 border-orange-500/30";
      case "MEDIUM":
        return "bg-amber-500/10 text-amber-400 border-amber-500/30";
      case "LOW":
        return "bg-emerald-500/10 text-emerald-400 border-emerald-500/30";
      default:
        return "bg-slate-500/10 text-slate-400 border-slate-500/30";
    }
  };

  return (
    <div className="space-y-6">
      {/* Page Header with Action Buttons */}
      <PageHeader
        title="API Endpoint Inventory & Discovery"
        description="Comprehensive attack surface catalog discovered through specification ingestion and controlled runtime reconnaissance."
        actions={
          <div className="flex items-center gap-2 flex-wrap">
            {canManage && (
              <>
                <button
                  onClick={() => setIsUploadModalOpen(true)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs transition-colors"
                >
                  <UploadCloud className="w-3.5 h-3.5" />
                  <span>Upload Spec</span>
                </button>

                <button
                  onClick={() => setIsUrlModalOpen(true)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium transition-colors"
                >
                  <Globe className="w-3.5 h-3.5 text-cyan-400" />
                  <span>From URL</span>
                </button>

                <button
                  onClick={() => setIsCrawlModalOpen(true)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium transition-colors"
                >
                  <Radar className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Run Crawl</span>
                </button>
              </>
            )}

            <button
              onClick={() => setIsHierarchyOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium transition-colors"
            >
              <GitFork className="w-3.5 h-3.5 text-purple-400" />
              <span>Hierarchy</span>
            </button>

            <button
              onClick={fetchEndpoints}
              disabled={isLoading}
              className="p-1.5 rounded border border-slate-700 hover:bg-slate-800 text-slate-300 transition-colors"
              title="Refresh inventory"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? "animate-spin" : ""}`} />
            </button>
          </div>
        }
      />

      {/* Target Application & Environment Selector Bar */}
      <div className="p-4 bg-phantom-900 border border-slate-800 rounded-lg flex items-center justify-between flex-wrap gap-4">
        <div className="flex items-center gap-4 flex-wrap">
          <div>
            <label className="block text-[11px] font-medium text-slate-400 mb-1">
              Target Application
            </label>
            <select
              value={selectedAppId}
              onChange={(e) => {
                setSelectedAppId(e.target.value);
                setSelectedEnvId("");
                setPage(0);
              }}
              className="px-3 py-1.5 bg-slate-950 border border-slate-800 rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500 font-medium"
            >
              {applications.length === 0 && <option value="">No applications found</option>}
              {applications.map((app) => (
                <option key={app.id} value={app.id}>
                  {app.name} ({app.target_url})
                </option>
              ))}
            </select>
          </div>

          {environments.length > 0 && (
            <div>
              <label className="block text-[11px] font-medium text-slate-400 mb-1">
                Environment
              </label>
              <select
                value={selectedEnvId}
                onChange={(e) => {
                  setSelectedEnvId(e.target.value);
                  setPage(0);
                }}
                className="px-3 py-1.5 bg-slate-950 border border-slate-800 rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
              >
                <option value="">All Environments</option>
                {environments.map((env) => (
                  <option key={env.id} value={env.id}>
                    {env.name} ({env.base_url})
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>

        {selectedApp && (
          <div className="text-xs text-slate-400 flex items-center gap-3">
            <div>
              Status: <span className="text-cyan-400 font-semibold">{selectedApp.status}</span>
            </div>
            <div>
              Readiness:{" "}
              <span
                className={`font-semibold ${
                  selectedApp.discovery_ready ? "text-emerald-400" : "text-amber-400"
                }`}
              >
                {selectedApp.discovery_ready ? "READY" : "NOT READY"}
              </span>
            </div>
          </div>
        )}
      </div>

      {/* Surface Reconnaissance Metrics */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <StatCard
          title="Discovered Endpoints"
          value={totalCount}
          subtitle="Routes in active view"
          icon={Compass}
        />
        <StatCard
          title="Authentication Required"
          value={authRequiredCount}
          subtitle={`${totalCount > 0 ? ((authRequiredCount / totalCount) * 100).toFixed(0) : 0}% of inventory`}
          icon={Key}
        />
        <StatCard
          title="High / Critical Risk"
          value={highOrCriticalCount}
          subtitle="High impact attack surface"
          icon={ShieldAlert}
        />
        <StatCard
          title="Active Specifications"
          value={specifications.length}
          subtitle="Ingested schema contracts"
          icon={Layers}
        />
      </div>

      {/* Filter & Search Bar */}
      <div className="p-3 bg-phantom-900 border border-slate-800 rounded-lg flex items-center justify-between gap-3 flex-wrap">
        <div className="relative flex-1 min-w-[200px]">
          <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-500">
            <Search className="w-3.5 h-3.5" />
          </div>
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(0);
            }}
            placeholder="Search path or normalized path..."
            className="w-full pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {/* Method Filter */}
          <select
            value={methodFilter}
            onChange={(e) => {
              setMethodFilter(e.target.value);
              setPage(0);
            }}
            className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded text-xs text-slate-300 focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Methods</option>
            <option value="GET">GET</option>
            <option value="POST">POST</option>
            <option value="PUT">PUT</option>
            <option value="PATCH">PATCH</option>
            <option value="DELETE">DELETE</option>
            <option value="OPTIONS">OPTIONS</option>
            <option value="HEAD">HEAD</option>
          </select>

          {/* Risk Filter */}
          <select
            value={riskFilter}
            onChange={(e) => {
              setRiskFilter(e.target.value);
              setPage(0);
            }}
            className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded text-xs text-slate-300 focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Risk Levels</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="UNASSESSED">Unassessed</option>
          </select>

          {/* Source Filter */}
          <select
            value={sourceFilter}
            onChange={(e) => {
              setSourceFilter(e.target.value);
              setPage(0);
            }}
            className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded text-xs text-slate-300 focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Sources</option>
            <option value="OPENAPI_V3">OpenAPI v3</option>
            <option value="OPENAPI_V2">Swagger v2</option>
            <option value="POSTMAN">Postman Collection</option>
            <option value="RUNTIME_CRAWL">Runtime Crawl</option>
            <option value="HAR">HAR Capture</option>
            <option value="MANUAL">Manual</option>
          </select>

          {/* Auth Filter */}
          <select
            value={authFilter}
            onChange={(e) => {
              setAuthFilter(e.target.value);
              setPage(0);
            }}
            className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded text-xs text-slate-300 focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Auth States</option>
            <option value="AUTH_REQUIRED">Auth Required</option>
            <option value="PUBLIC">Public</option>
          </select>

          {/* Status Filter */}
          <select
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setPage(0);
            }}
            className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded text-xs text-slate-300 focus:outline-none focus:border-cyan-500"
          >
            <option value="ACTIVE">Active Only</option>
            <option value="DEPRECATED">Deprecated Only</option>
            <option value="ALL">All Statuses</option>
          </select>
        </div>
      </div>

      {/* Error Message */}
      {errorMessage && (
        <div className="p-3 rounded bg-rose-500/10 border border-rose-500/30 flex items-start justify-between text-xs text-rose-300">
          <div className="flex items-center gap-2">
            <AlertCircle className="w-4 h-4 text-rose-400 shrink-0" />
            <span>{errorMessage}</span>
          </div>
          <button
            onClick={fetchEndpoints}
            className="text-xs text-rose-200 underline hover:no-underline ml-4"
          >
            Retry
          </button>
        </div>
      )}

      {/* Endpoint Table or Empty/Loading State */}
      {isLoading ? (
        <div className="py-16">
          <LoadingSpinner />
        </div>
      ) : endpoints.length === 0 ? (
        <EmptyState
          icon={Compass}
          title="No Discovered Endpoints Found"
          description={
            search || methodFilter !== "ALL" || riskFilter !== "ALL"
              ? "No endpoints match the active filter criteria. Try adjusting or clearing your filters."
              : "No endpoints discovered yet for this application. Ingest an OpenAPI/Postman specification or trigger a runtime crawl."
          }
          action={
            canManage ? (
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setIsUploadModalOpen(true)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs transition-colors"
                >
                  <UploadCloud className="w-3.5 h-3.5" />
                  <span>Upload Specification</span>
                </button>
                <button
                  onClick={() => setIsCrawlModalOpen(true)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium transition-colors"
                >
                  <Radar className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Run Crawl</span>
                </button>
              </div>
            ) : undefined
          }
        />
      ) : (
        <div className="bg-phantom-900 border border-slate-800 rounded-lg overflow-hidden shadow-lg">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/80 border-b border-slate-800 text-slate-400 uppercase text-[10px] tracking-wider">
                <tr>
                  <th className="p-3">Method</th>
                  <th className="p-3">Normalized Path</th>
                  <th className="p-3">Auth</th>
                  <th className="p-3">Risk</th>
                  <th className="p-3">Source</th>
                  <th className="p-3">Confidence</th>
                  <th className="p-3">Status</th>
                  <th className="p-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {endpoints.map((ep) => {
                  const isDecommissioned = ep.discovery_status === "DEPRECATED";
                  return (
                    <tr
                      key={ep.id}
                      className={`hover:bg-slate-800/30 transition-colors ${
                        isDecommissioned ? "opacity-60" : ""
                      }`}
                    >
                      <td className="p-3">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold border uppercase ${getMethodBadge(
                            ep.method
                          )}`}
                        >
                          {ep.method}
                        </span>
                      </td>

                      <td className="p-3 text-slate-200">
                        <div className="font-semibold truncate max-w-md">
                          {ep.normalized_path || ep.path}
                        </div>
                        {ep.normalized_path && ep.normalized_path !== ep.path && (
                          <div className="text-[10px] text-slate-500 truncate max-w-md">
                            {ep.path}
                          </div>
                        )}
                      </td>

                      <td className="p-3">
                        {ep.auth_required ? (
                          <span className="text-cyan-400 font-sans flex items-center gap-1 text-[11px]">
                            <Key className="w-3 h-3 shrink-0" /> Required
                          </span>
                        ) : (
                          <span className="text-slate-500 font-sans text-[11px]">Public</span>
                        )}
                      </td>

                      <td className="p-3">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-bold border uppercase font-sans ${getRiskBadge(
                            ep.risk_level
                          )}`}
                        >
                          {ep.risk_level}
                        </span>
                      </td>

                      <td className="p-3 text-slate-400 text-[11px]">
                        {ep.discovery_source || "MANUAL"}
                      </td>

                      <td className="p-3 text-cyan-400 text-[11px]">
                        {((ep.confidence_score ?? 1.0) * 100).toFixed(0)}%
                      </td>

                      <td className="p-3 font-sans">
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-semibold border ${
                            isDecommissioned
                              ? "bg-rose-950/40 text-rose-400 border-rose-800/40"
                              : "bg-emerald-950/40 text-emerald-400 border-emerald-800/40"
                          }`}
                        >
                          {ep.discovery_status || "ACTIVE"}
                        </span>
                      </td>

                      <td className="p-3 text-right font-sans">
                        <div className="inline-flex items-center gap-1">
                          <button
                            onClick={() => setInspectEndpoint(ep)}
                            className="p-1 rounded text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
                            title="Inspect details"
                          >
                            <Eye className="w-3.5 h-3.5" />
                          </button>

                          {canManage && !isDecommissioned && (
                            <>
                              <button
                                onClick={() => setEditEndpoint(ep)}
                                className="p-1 rounded text-slate-400 hover:text-cyan-400 hover:bg-slate-800 transition-colors"
                                title="Edit metadata"
                              >
                                <Edit2 className="w-3.5 h-3.5" />
                              </button>
                              <button
                                onClick={() => setDecommissionEndpoint(ep)}
                                className="p-1 rounded text-slate-400 hover:text-rose-400 hover:bg-slate-800 transition-colors"
                                title="Decommission"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Pagination Controls */}
          <div className="px-4 py-3 border-t border-slate-800 bg-phantom-950/40 flex items-center justify-between text-xs text-slate-400">
            <div>
              Showing page <span className="font-semibold text-slate-200">{page + 1}</span> ({endpoints.length} records)
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                disabled={page === 0}
                className="px-2.5 py-1 rounded border border-slate-800 hover:bg-slate-800 disabled:opacity-40 disabled:cursor-not-allowed flex items-center gap-1 text-slate-300"
              >
                <ChevronLeft className="w-3.5 h-3.5" /> Prev
              </button>
              <button
                onClick={() => setPage((p) => p + 1)}
                disabled={endpoints.length < pageSize}
                className="px-2.5 py-1 rounded border border-slate-800 hover:bg-slate-800 disabled:opacity-40 disabled:cursor-not-allowed flex items-center gap-1 text-slate-300"
              >
                Next <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modals & Slide-Overs */}
      <SpecificationUploadModal
        isOpen={isUploadModalOpen}
        onClose={() => setIsUploadModalOpen(false)}
        onSuccess={() => {
          fetchEndpoints();
        }}
        applications={applications}
        selectedAppId={selectedAppId}
      />

      <SpecificationUrlModal
        isOpen={isUrlModalOpen}
        onClose={() => setIsUrlModalOpen(false)}
        onSuccess={() => {
          fetchEndpoints();
        }}
        applications={applications}
        selectedAppId={selectedAppId}
      />

      <RuntimeCrawlModal
        isOpen={isCrawlModalOpen}
        onClose={() => setIsCrawlModalOpen(false)}
        onSuccess={() => {
          fetchEndpoints();
        }}
        applications={applications}
        selectedAppId={selectedAppId}
      />

      <EndpointDetailDrawer
        endpoint={inspectEndpoint}
        isOpen={inspectEndpoint !== null}
        onClose={() => setInspectEndpoint(null)}
        onEdit={(ep) => {
          setInspectEndpoint(null);
          setEditEndpoint(ep);
        }}
        onDecommission={(ep) => {
          setInspectEndpoint(null);
          setDecommissionEndpoint(ep);
        }}
        canManage={canManage}
      />

      <EndpointEditModal
        endpoint={editEndpoint}
        isOpen={editEndpoint !== null}
        onClose={() => setEditEndpoint(null)}
        onSuccess={(updated) => {
          setEndpoints((prev) => prev.map((e) => (e.id === updated.id ? updated : e)));
        }}
      />

      <EndpointDecommissionModal
        endpoint={decommissionEndpoint}
        isOpen={decommissionEndpoint !== null}
        onClose={() => setDecommissionEndpoint(null)}
        onSuccess={() => {
          fetchEndpoints();
        }}
      />

      <ResourceRelationshipsPanel
        applicationId={selectedAppId}
        applicationName={selectedApp?.name || ""}
        isOpen={isHierarchyOpen}
        onClose={() => setIsHierarchyOpen(false)}
      />
    </div>
  );
};
