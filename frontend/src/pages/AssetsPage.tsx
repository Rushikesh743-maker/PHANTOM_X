import React, { useState, useEffect } from "react";
import { Link } from "react-router-dom";
import {
  Layers,
  Search,
  Filter,
  RefreshCw,
  ExternalLink,
  ChevronRight,
  ShieldAlert,
  ShieldCheck,
  Code2,
  GitBranch,
  Network,
  Users,
  Activity,
  AlertTriangle,
  CheckCircle2,
  X,
  Plus,
  Loader2,
  FileText,
  Lock,
} from "lucide-react";
import { api } from "../services/api";
import { EndpointResponse, ApplicationResponse, TopologyGraphResponse } from "../types";

export const AssetsPage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<"ENDPOINTS" | "TOPOLOGY" | "RELATIONSHIPS">("ENDPOINTS");
  const [applications, setApplications] = useState<ApplicationResponse[]>([]);
  const [selectedAppId, setSelectedAppId] = useState<string>("");
  const [endpoints, setEndpoints] = useState<EndpointResponse[]>([]);
  const [topology, setTopology] = useState<TopologyGraphResponse | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  // Filters
  const [search, setSearch] = useState("");
  const [methodFilter, setMethodFilter] = useState("ALL");
  const [authFilter, setAuthFilter] = useState("ALL");

  // Selected Endpoint Drawer
  const [selectedEndpoint, setSelectedEndpoint] = useState<EndpointResponse | null>(null);

  // Fetch applications
  useEffect(() => {
    api.applications.list()
      .then((apps) => {
        setApplications(apps);
        if (apps.length > 0) {
          setSelectedAppId(apps[0].id);
        }
      })
      .catch(() => {});
  }, []);

  // Fetch endpoints & topology when application changes
  useEffect(() => {
    if (!selectedAppId) return;

    const fetchAppAssets = async () => {
      setIsLoading(true);
      try {
        const [epList, topoData] = await Promise.all([
          api.discovery.listEndpoints({ application_id: selectedAppId }).catch(() => []),
          api.inventory.getTopology({ application_id: selectedAppId }).catch(() => null),
        ]);
        setEndpoints(epList);
        setTopology(topoData);
      } finally {
        setIsLoading(false);
      }
    };

    fetchAppAssets();
  }, [selectedAppId]);

  const filteredEndpoints = endpoints.filter((ep) => {
    const matchesSearch = !search || ep.path.toLowerCase().includes(search.toLowerCase());
    const matchesMethod = methodFilter === "ALL" || ep.method === methodFilter;
    const matchesAuth =
      authFilter === "ALL" ||
      (authFilter === "AUTH" && ep.auth_required) ||
      (authFilter === "PUBLIC" && !ep.auth_required);
    return matchesSearch && matchesMethod && matchesAuth;
  });

  const getMethodBadgeClass = (method: string) => {
    switch (method?.toUpperCase()) {
      case "GET":
        return "text-[#28C7F0] bg-[#28C7F0]/10 border-[#28C7F0]/30";
      case "POST":
        return "text-[#00E6A0] bg-[#00E6A0]/10 border-[#00E6A0]/30";
      case "PUT":
      case "PATCH":
        return "text-[#E9BA55] bg-[#E9BA55]/10 border-[#E9BA55]/30";
      case "DELETE":
        return "text-[#FF4558] bg-[#FF4558]/10 border-[#FF4558]/30";
      default:
        return "text-[#91A1B4] bg-[#111D2B] border-[#1D2B3A]";
    }
  };

  return (
    <div className="bg-[#060910] text-[#F0F5F9] min-h-screen cyber-grid py-8 px-4 sm:px-6">
      <div className="max-w-7xl mx-auto space-y-6">
        {/* Header */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#1D2B3A]">
          <div>
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-[#28C7F0] animate-pulse" />
              <span className="font-mono text-xs text-[#28C7F0] font-semibold tracking-wider uppercase">
                ATTACK SURFACE RECONNAISSANCE
              </span>
            </div>
            <h1 className="text-2xl font-bold font-mono text-[#F0F5F9] mt-1">ASSETS & APIS</h1>
            <p className="text-xs text-[#91A1B4] mt-0.5 font-sans">
              Discovered endpoints, microservice topology, and identity trust relationships
            </p>
          </div>

          {applications.length > 0 && (
            <div className="flex items-center gap-2">
              <span className="text-xs font-mono text-[#607186]">TARGET:</span>
              <select
                value={selectedAppId}
                onChange={(e) => setSelectedAppId(e.target.value)}
                className="px-3 py-1.5 rounded-lg bg-[#0E1723] border border-[#1D2B3A] text-xs font-mono text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
              >
                {applications.map((app) => (
                  <option key={app.id} value={app.id}>
                    {app.name}
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>

        {/* Tab Navigation */}
        <div className="flex items-center gap-2 border-b border-[#1D2B3A] pb-px font-mono text-xs">
          <button
            onClick={() => setActiveTab("ENDPOINTS")}
            className={`flex items-center gap-2 px-4 py-2 border-b-2 transition-colors ${
              activeTab === "ENDPOINTS"
                ? "border-[#00E6A0] text-[#00E6A0] font-bold"
                : "border-transparent text-[#91A1B4] hover:text-[#F0F5F9]"
            }`}
          >
            <Code2 className="w-4 h-4" />
            <span>API Endpoints ({endpoints.length})</span>
          </button>

          <button
            onClick={() => setActiveTab("TOPOLOGY")}
            className={`flex items-center gap-2 px-4 py-2 border-b-2 transition-colors ${
              activeTab === "TOPOLOGY"
                ? "border-[#00E6A0] text-[#00E6A0] font-bold"
                : "border-transparent text-[#91A1B4] hover:text-[#F0F5F9]"
            }`}
          >
            <Network className="w-4 h-4" />
            <span>Topology Map</span>
          </button>

          <button
            onClick={() => setActiveTab("RELATIONSHIPS")}
            className={`flex items-center gap-2 px-4 py-2 border-b-2 transition-colors ${
              activeTab === "RELATIONSHIPS"
                ? "border-[#00E6A0] text-[#00E6A0] font-bold"
                : "border-transparent text-[#91A1B4] hover:text-[#F0F5F9]"
            }`}
          >
            <GitBranch className="w-4 h-4" />
            <span>Workflows & Roles</span>
          </button>
        </div>

        {/* TAB 1: API Endpoints Table */}
        {activeTab === "ENDPOINTS" && (
          <div className="space-y-4">
            {/* Filter Bar */}
            <div className="flex flex-wrap items-center gap-3 font-mono text-xs">
              <div className="relative flex-1 min-w-[200px]">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-[#607186]" />
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search endpoints by path..."
                  className="w-full pl-9 pr-4 py-2 bg-[#0E1723] border border-[#1D2B3A] rounded-lg text-xs text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
                />
              </div>

              <select
                value={methodFilter}
                onChange={(e) => setMethodFilter(e.target.value)}
                className="px-3 py-2 bg-[#0E1723] border border-[#1D2B3A] rounded-lg text-xs text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
              >
                <option value="ALL">All Methods</option>
                <option value="GET">GET</option>
                <option value="POST">POST</option>
                <option value="PUT">PUT</option>
                <option value="DELETE">DELETE</option>
                <option value="PATCH">PATCH</option>
              </select>

              <select
                value={authFilter}
                onChange={(e) => setAuthFilter(e.target.value)}
                className="px-3 py-2 bg-[#0E1723] border border-[#1D2B3A] rounded-lg text-xs text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
              >
                <option value="ALL">All Auth Modes</option>
                <option value="AUTH">Authenticated</option>
                <option value="PUBLIC">Public</option>
              </select>
            </div>

            {/* Endpoints Table */}
            {isLoading ? (
              <div className="flex items-center justify-center py-20 bg-[#0E1723] rounded-xl border border-[#1D2B3A]">
                <Loader2 className="w-5 h-5 animate-spin text-[#00E6A0]" />
              </div>
            ) : filteredEndpoints.length === 0 ? (
              <div className="bg-[#0E1723]/60 rounded-xl border border-dashed border-[#1D2B3A] p-16 text-center space-y-3 font-mono">
                <Code2 className="w-10 h-10 text-[#607186] mx-auto mb-2" />
                <h3 className="text-sm font-bold text-[#F0F5F9]">NO ENDPOINTS RECORDED</h3>
                <p className="text-xs text-[#91A1B4] max-w-sm mx-auto font-sans">
                  No routes discovered yet for this target. Run an assessment or upload an OpenAPI spec to populate.
                </p>
              </div>
            ) : (
              <div className="bg-[#0E1723] rounded-xl border border-[#1D2B3A] overflow-hidden">
                <table className="w-full text-left font-mono text-xs">
                  <thead>
                    <tr className="border-b border-[#1D2B3A] bg-[#090F18] text-[10px] text-[#607186]">
                      <th className="px-4 py-3">METHOD</th>
                      <th className="px-4 py-3">PATH</th>
                      <th className="px-4 py-3">AUTH REQUIRED</th>
                      <th className="px-4 py-3">PARAMETERS</th>
                      <th className="px-4 py-3 text-right">ACTION</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1D2B3A]">
                    {filteredEndpoints.map((ep) => (
                      <tr
                        key={ep.id}
                        onClick={() => setSelectedEndpoint(ep)}
                        className="hover:bg-[#111D2B]/60 transition-colors cursor-pointer group"
                      >
                        <td className="px-4 py-3">
                          <span
                            className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold border ${getMethodBadgeClass(
                              ep.method
                            )}`}
                          >
                            {ep.method}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-medium text-[#F0F5F9] group-hover:text-[#00E6A0] transition-colors">
                          {ep.path}
                        </td>
                        <td className="px-4 py-3">
                          {ep.auth_required ? (
                            <span className="inline-flex items-center gap-1 text-[#00E6A0] text-[11px]">
                              <Lock className="w-3 h-3" /> Required
                            </span>
                          ) : (
                            <span className="text-[#607186] text-[11px]">Public</span>
                          )}
                        </td>
                        <td className="px-4 py-3 text-[#91A1B4] text-[11px]">
                          {ep.parameters?.length || 0} params
                        </td>
                        <td className="px-4 py-3 text-right">
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedEndpoint(ep);
                            }}
                            className="inline-flex items-center gap-1 px-3 py-1 rounded bg-[#111D2B] hover:bg-[#00E6A0] text-[#91A1B4] hover:text-[#060910] border border-[#1D2B3A] text-xs transition-colors"
                          >
                            <span>INSPECT</span>
                            <ChevronRight className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {/* TAB 2 & 3 Placeholder Cards */}
        {activeTab !== "ENDPOINTS" && (
          <div className="bg-[#0E1723] rounded-xl border border-[#1D2B3A] p-12 text-center font-mono space-y-4">
            <Network className="w-12 h-12 text-[#00E6A0] mx-auto animate-pulse" />
            <div className="space-y-1">
              <h3 className="text-base font-bold text-[#F0F5F9]">
                {activeTab === "TOPOLOGY" ? "SERVICE TOPOLOGY CANVAS" : "WORKFLOW & RBAC MATRIX"}
              </h3>
              <p className="text-xs text-[#91A1B4] font-sans max-w-md mx-auto">
                Real-time active graph synchronization is accessible in the Live Investigation Center.
              </p>
            </div>
            <Link
              to="/app/investigations"
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#00E6A0] text-[#060910] text-xs font-bold hover:bg-[#00C78A] transition-colors"
            >
              LAUNCH TOPOLOGY CANVAS
            </Link>
          </div>
        )}

        {/* Slide-over Inspection Drawer */}
        {selectedEndpoint && (
          <div className="fixed inset-0 z-50 overflow-hidden flex justify-end">
            <div
              className="absolute inset-0 bg-black/70 backdrop-blur-sm transition-opacity"
              onClick={() => setSelectedEndpoint(null)}
            />
            <div className="relative w-full max-w-lg bg-[#0E1723] border-l border-[#1D2B3A] p-6 shadow-2xl flex flex-col h-full overflow-y-auto space-y-6 font-mono text-xs">
              <div className="flex items-center justify-between border-b border-[#1D2B3A] pb-4">
                <span
                  className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold border ${getMethodBadgeClass(
                    selectedEndpoint.method
                  )}`}
                >
                  {selectedEndpoint.method}
                </span>
                <button
                  onClick={() => setSelectedEndpoint(null)}
                  className="p-1 rounded text-[#91A1B4] hover:text-[#F0F5F9] hover:bg-[#111D2B]"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div>
                <h2 className="text-sm font-bold text-[#F0F5F9]">{selectedEndpoint.path}</h2>
                <div className="mt-2 text-xs text-[#00E6A0] bg-[#111D2B] p-2 rounded border border-[#1D2B3A]">
                  Auth Mode: {selectedEndpoint.auth_required ? "Bearer / Token Required" : "Publicly Accessible"}
                </div>
              </div>

              <div className="space-y-2">
                <span className="text-[10px] text-[#607186] uppercase tracking-wider block">INFERRED PARAMETERS</span>
                <div className="p-3 rounded bg-[#111D2B] border border-[#1D2B3A] space-y-1">
                  {selectedEndpoint.parameters && selectedEndpoint.parameters.length > 0 ? (
                    selectedEndpoint.parameters.map((paramItem, idx) => {
                      const p = paramItem as Record<string, any>;
                      return (
                        <div key={idx} className="flex justify-between text-xs py-1 border-b border-[#1D2B3A] last:border-0">
                          <span className="text-[#F0F5F9]">{String(p?.name || p?.param_name || `param_${idx + 1}`)}</span>
                          <span className="text-[#607186]">{String(p?.location || "query")} · {String(p?.param_type || "string")}</span>
                        </div>
                      );
                    })
                  ) : (
                    <span className="text-[#607186] text-xs">No explicit parameters extracted.</span>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default AssetsPage;
