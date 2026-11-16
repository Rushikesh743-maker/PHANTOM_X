import React, { useState, useEffect } from "react";
import { Link } from "react-router-dom";
import { Plus, RefreshCw, Search, Filter, Loader2, ShieldCheck, ExternalLink, ChevronRight, Terminal } from "lucide-react";
import { api } from "../services/api";
import { ScanResponse, ApplicationResponse } from "../types";

const STATUS_CONFIG: Record<string, { label: string; color: string; dot: string }> = {
  RUNNING: { label: "EXECUTING", color: "text-[#00E6A0] bg-[#00E6A0]/10 border-[#00E6A0]/30", dot: "bg-[#00E6A0] animate-pulse" },
  QUEUED: { label: "DISPATCHED", color: "text-[#28C7F0] bg-[#28C7F0]/10 border-[#28C7F0]/30", dot: "bg-[#28C7F0]" },
  COMPLETED: { label: "CONCLUDED", color: "text-[#91A1B4] bg-[#111D2B] border-[#1D2B3A]", dot: "bg-[#91A1B4]" },
  FAILED: { label: "ABORTED", color: "text-[#FF4558] bg-[#FF4558]/10 border-[#FF4558]/30", dot: "bg-[#FF4558]" },
  PENDING_APPROVAL: { label: "STANDBY", color: "text-[#E9BA55] bg-[#E9BA55]/10 border-[#E9BA55]/30", dot: "bg-[#E9BA55]" },
};

export const InvestigationsPage: React.FC = () => {
  const [scans, setScans] = useState<ScanResponse[]>([]);
  const [applications, setApplications] = useState<ApplicationResponse[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL");

  const fetchData = async () => {
    try {
      setIsLoading(true);
      const [scansData, appsData] = await Promise.all([
        api.scans.list().catch(() => []),
        api.applications.list().catch(() => []),
      ]);
      setScans(scansData);
      setApplications(appsData);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => { fetchData(); }, []);

  const appMap = Object.fromEntries(applications.map(a => [a.id, a]));

  const filtered = scans.filter(s => {
    const app = appMap[s.application_id];
    const matchesSearch = !search ||
      app?.name?.toLowerCase().includes(search.toLowerCase()) ||
      app?.target_url?.toLowerCase().includes(search.toLowerCase()) ||
      s.id.includes(search);
    const matchesStatus = statusFilter === "ALL" || s.status === statusFilter;
    return matchesSearch && matchesStatus;
  });

  return (
    <div className="bg-[#060910] text-[#F0F5F9] min-h-screen cyber-grid py-8 px-4 sm:px-6">
      <div className="max-w-7xl mx-auto space-y-6">
        {/* Header */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#1D2B3A]">
          <div>
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-[#00E6A0] animate-pulse" />
              <span className="font-mono text-xs text-[#00E6A0] font-semibold tracking-wider uppercase">
                SECURITY MISSIONS REGISTRY
              </span>
            </div>
            <h1 className="text-2xl font-bold font-mono text-[#F0F5F9] mt-1">INVESTIGATIONS</h1>
            <p className="text-xs text-[#91A1B4] mt-0.5 font-sans">
              Autonomous security assessment runs, test execution logs, and telemetry
            </p>
          </div>
          <Link
            to="/app/new-assessment"
            className="flex items-center gap-2 px-4 py-2.5 bg-[#00E6A0] hover:bg-[#00C78A] text-[#060910] text-xs font-mono font-bold tracking-wider rounded-lg transition-all shadow-[0_0_15px_rgba(0,230,160,0.3)] w-fit"
          >
            <Plus className="w-4 h-4" />
            <span>NEW ASSESSMENT</span>
          </Link>
        </div>

        {/* Filters */}
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-[#607186]" />
            <input
              type="text"
              placeholder="Search by application, target URL, or scan ID..."
              value={search}
              onChange={e => setSearch(e.target.value)}
              className="w-full pl-9 pr-3 py-2 bg-[#0E1723] border border-[#1D2B3A] rounded-lg text-xs font-mono text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
            />
          </div>
          <div className="flex items-center bg-[#0E1723] border border-[#1D2B3A] rounded-lg p-0.5 text-xs font-mono">
            {["ALL", "RUNNING", "QUEUED", "COMPLETED", "FAILED"].map(status => (
              <button
                key={status}
                onClick={() => setStatusFilter(status)}
                className={`px-3 py-1 rounded text-xs transition-colors ${
                  statusFilter === status
                    ? "bg-[#111D2B] text-[#F0F5F9] font-bold"
                    : "text-[#91A1B4] hover:text-[#F0F5F9]"
                }`}
              >
                {status}
              </button>
            ))}
          </div>
          <button
            onClick={fetchData}
            className="p-2 bg-[#0E1723] border border-[#1D2B3A] rounded-lg text-[#91A1B4] hover:text-[#F0F5F9] transition-colors"
            title="Refresh list"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? "animate-spin" : ""}`} />
          </button>
        </div>

        {/* Content */}
        {isLoading && scans.length === 0 ? (
          <div className="p-12 text-center border border-[#1D2B3A] rounded-xl bg-[#0E1723]">
            <RefreshCw className="w-6 h-6 text-[#00E6A0] animate-spin mx-auto mb-2" />
            <span className="text-xs font-mono text-[#91A1B4]">FETCHING INVESTIGATION RECORDS...</span>
          </div>
        ) : filtered.length === 0 ? (
          <div className="p-12 text-center border border-dashed border-[#1D2B3A] rounded-xl bg-[#0E1723]/60 space-y-3">
            <Terminal className="w-8 h-8 text-[#607186] mx-auto" />
            <p className="text-xs font-mono text-[#91A1B4]">No investigations match your query</p>
          </div>
        ) : (
          <div className="border border-[#1D2B3A] rounded-xl overflow-hidden bg-[#0E1723]">
            <table className="w-full text-left font-mono text-xs">
              <thead>
                <tr className="bg-[#090F18] border-b border-[#1D2B3A] text-[10px] text-[#607186]">
                  <th className="py-3 px-4">INVESTIGATION ID</th>
                  <th className="py-3 px-4">TARGET APPLICATION</th>
                  <th className="py-3 px-4">EXECUTION STATUS</th>
                  <th className="py-3 px-4">FINDINGS</th>
                  <th className="py-3 px-4">TIMESTAMP</th>
                  <th className="py-3 px-4 text-right">ACTION</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1D2B3A]">
                {filtered.map(scan => {
                  const app = appMap[scan.application_id];
                  const cfg = STATUS_CONFIG[scan.status] || STATUS_CONFIG.COMPLETED;
                  return (
                    <tr key={scan.id} className="hover:bg-[#111D2B]/60 transition-colors">
                      <td className="py-3 px-4 font-bold text-[#F0F5F9]">
                        <Link to={`/app/investigations/${scan.id}`} className="hover:text-[#00E6A0] flex items-center gap-1.5">
                          <span>{scan.id.slice(0, 14)}...</span>
                        </Link>
                      </td>
                      <td className="py-3 px-4">
                        <div className="font-bold text-[#F0F5F9]">{app?.name || "Target System"}</div>
                        <div className="text-[10px] text-[#607186] truncate max-w-xs">{app?.target_url || "—"}</div>
                      </td>
                      <td className="py-3 px-4">
                        <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-semibold border ${cfg.color}`}>
                          <span className={`w-1.5 h-1.5 rounded-full ${cfg.dot}`} />
                          {cfg.label}
                        </span>
                      </td>
                      <td className="py-3 px-4">
                        <span className="text-[#F0F5F9] font-bold">{scan.findings_count ?? 0}</span>
                        <span className="text-[10px] text-[#607186] ml-1">vulnerabilities</span>
                      </td>
                      <td className="py-3 px-4 text-[#91A1B4] text-[11px]">
                        {new Date(scan.created_at).toLocaleDateString()}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <Link
                          to={`/app/investigations/${scan.id}`}
                          className="inline-flex items-center gap-1 px-3 py-1 rounded bg-[#111D2B] hover:bg-[#00E6A0] text-[#91A1B4] hover:text-[#060910] border border-[#1D2B3A] hover:border-transparent text-xs transition-colors"
                        >
                          <span>INSPECT</span>
                          <ChevronRight className="w-3.5 h-3.5" />
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default InvestigationsPage;
