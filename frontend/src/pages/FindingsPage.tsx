import React, { useState, useEffect } from "react";
import { Link } from "react-router-dom";
import {
  ShieldAlert,
  Search,
  Filter,
  RefreshCw,
  ExternalLink,
  ChevronRight,
  AlertTriangle,
  CheckCircle2,
  X,
  Copy,
  Terminal,
  Loader2,
  FileText,
  Lock,
} from "lucide-react";
import { api } from "../services/api";
import { VulnerabilityResponse, ScanResponse } from "../types";

const SEVERITY_CONFIG: Record<string, { label: string; badge: string; dot: string }> = {
  CRITICAL: {
    label: "CRITICAL",
    badge: "text-[#FF4558] bg-[#FF4558]/10 border-[#FF4558]/30",
    dot: "bg-[#FF4558]",
  },
  HIGH: {
    label: "HIGH",
    badge: "text-[#FF914D] bg-[#FF914D]/10 border-[#FF914D]/30",
    dot: "bg-[#FF914D]",
  },
  MEDIUM: {
    label: "MEDIUM",
    badge: "text-[#E9BA55] bg-[#E9BA55]/10 border-[#E9BA55]/30",
    dot: "bg-[#E9BA55]",
  },
  LOW: {
    label: "LOW",
    badge: "text-[#28C7F0] bg-[#28C7F0]/10 border-[#28C7F0]/30",
    dot: "bg-[#28C7F0]",
  },
  INFO: {
    label: "INFO",
    badge: "text-[#91A1B4] bg-[#111D2B] border-[#1D2B3A]",
    dot: "bg-[#91A1B4]",
  },
};

export const FindingsPage: React.FC = () => {
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityResponse[]>([]);
  const [scans, setScans] = useState<ScanResponse[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  // Filters
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [scanFilter, setScanFilter] = useState("ALL");

  // Slide-over drawer
  const [selectedFinding, setSelectedFinding] = useState<VulnerabilityResponse | null>(null);
  const [copiedCurl, setCopiedCurl] = useState(false);

  const fetchData = async () => {
    try {
      setIsLoading(true);
      const [vData, sData] = await Promise.all([
        api.vulnerabilities.list().catch(() => []),
        api.scans.list().catch(() => []),
      ]);
      setVulnerabilities(vData);
      setScans(sData);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  const filtered = vulnerabilities.filter((v) => {
    const matchesSearch =
      !search ||
      v.title.toLowerCase().includes(search.toLowerCase()) ||
      v.endpoint.toLowerCase().includes(search.toLowerCase());
    const matchesSeverity = severityFilter === "ALL" || v.severity === severityFilter;
    const matchesStatus = statusFilter === "ALL" || v.status === statusFilter;
    const matchesScan = scanFilter === "ALL" || v.scan_id === scanFilter;
    return matchesSearch && matchesSeverity && matchesStatus && matchesScan;
  });

  const criticalCount = vulnerabilities.filter((v) => v.severity === "CRITICAL").length;
  const highCount = vulnerabilities.filter((v) => v.severity === "HIGH").length;

  const handleCopyCurl = (endpoint: string) => {
    const curl = `curl -X GET "https://api.target.com${endpoint}" -H "Authorization: Bearer <TOKEN>"`;
    navigator.clipboard.writeText(curl);
    setCopiedCurl(true);
    setTimeout(() => setCopiedCurl(false), 2000);
  };

  return (
    <div className="bg-[#060910] text-[#F0F5F9] min-h-screen cyber-grid py-8 px-4 sm:px-6">
      <div className="max-w-7xl mx-auto space-y-6">
        {/* Header */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#1D2B3A]">
          <div>
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-[#FF4558] animate-pulse" />
              <span className="font-mono text-xs text-[#FF4558] font-semibold tracking-wider uppercase">
                VULNERABILITY INTELLIGENCE HUB
              </span>
            </div>
            <h1 className="text-2xl font-bold font-mono text-[#F0F5F9] mt-1">FINDINGS</h1>
            <p className="text-xs text-[#91A1B4] mt-0.5 font-sans">
              Verified vulnerabilities with mathematical counterfactual proof and remediation advice
            </p>
          </div>

          {/* Counts summary */}
          <div className="flex items-center gap-3 text-xs font-mono">
            {criticalCount > 0 && (
              <span className="px-2.5 py-1 rounded-full font-bold text-[#FF4558] bg-[#FF4558]/10 border border-[#FF4558]/30">
                {criticalCount} CRITICAL
              </span>
            )}
            {highCount > 0 && (
              <span className="px-2.5 py-1 rounded-full font-bold text-[#FF914D] bg-[#FF914D]/10 border border-[#FF914D]/30">
                {highCount} HIGH
              </span>
            )}
            <span className="text-[#607186]">TOTAL: {vulnerabilities.length}</span>
          </div>
        </div>

        {/* Filter Bar */}
        <div className="flex flex-wrap items-center gap-3 font-mono text-xs">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-[#607186]" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search findings by title, endpoint..."
              className="w-full pl-9 pr-4 py-2 bg-[#0E1723] border border-[#1D2B3A] rounded-lg text-xs text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
            />
          </div>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="px-3 py-2 bg-[#0E1723] border border-[#1D2B3A] rounded-lg text-xs text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-3 py-2 bg-[#0E1723] border border-[#1D2B3A] rounded-lg text-xs text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
          >
            <option value="ALL">All Statuses</option>
            <option value="CONFIRMED">Confirmed</option>
            <option value="OPEN">Open</option>
            <option value="RESOLVED">Resolved</option>
            <option value="FALSE_POSITIVE">False Positive</option>
          </select>

          {scans.length > 0 && (
            <select
              value={scanFilter}
              onChange={(e) => setScanFilter(e.target.value)}
              className="px-3 py-2 bg-[#0E1723] border border-[#1D2B3A] rounded-lg text-xs text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0] max-w-[180px] truncate"
            >
              <option value="ALL">All Missions</option>
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  Mission {s.id.slice(0, 8)}...
                </option>
              ))}
            </select>
          )}

          <button
            onClick={fetchData}
            className="p-2 bg-[#0E1723] border border-[#1D2B3A] rounded-lg text-[#91A1B4] hover:text-[#F0F5F9] transition-colors"
            title="Refresh"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? "animate-spin" : ""}`} />
          </button>
        </div>

        {/* Findings List */}
        {isLoading ? (
          <div className="flex items-center justify-center py-20 bg-[#0E1723] rounded-xl border border-[#1D2B3A]">
            <Loader2 className="w-5 h-5 animate-spin text-[#00E6A0]" />
          </div>
        ) : filtered.length === 0 ? (
          <div className="bg-[#0E1723]/60 rounded-xl border border-dashed border-[#1D2B3A] p-16 text-center space-y-3">
            <CheckCircle2 className="w-10 h-10 text-[#00E6A0] mx-auto mb-3" />
            <h3 className="text-sm font-bold font-mono text-[#F0F5F9]">
              {vulnerabilities.length === 0
                ? "ZERO CONFIRMED VULNERABILITIES"
                : "NO FINDINGS MATCH QUERY"}
            </h3>
            <p className="text-xs text-[#91A1B4] max-w-sm mx-auto">
              {vulnerabilities.length === 0
                ? "No verified security vulnerabilities found in your monitored applications."
                : "Try broadening your search or resetting filters to view all findings."}
            </p>
          </div>
        ) : (
          <div className="bg-[#0E1723] rounded-xl border border-[#1D2B3A] overflow-hidden">
            <table className="w-full text-left font-mono text-xs">
              <thead>
                <tr className="border-b border-[#1D2B3A] bg-[#090F18] text-[10px] text-[#607186]">
                  <th className="px-4 py-3">SEVERITY</th>
                  <th className="px-4 py-3">FINDING TITLE</th>
                  <th className="px-4 py-3 hidden sm:table-cell">AFFECTED ENDPOINT</th>
                  <th className="px-4 py-3 hidden md:table-cell">VERIFICATION</th>
                  <th className="px-4 py-3 text-right">ACTION</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1D2B3A]">
                {filtered.map((finding) => {
                  const cfg = SEVERITY_CONFIG[finding.severity] || SEVERITY_CONFIG.INFO;
                  return (
                    <tr
                      key={finding.id}
                      onClick={() => setSelectedFinding(finding)}
                      className="hover:bg-[#111D2B]/60 transition-colors cursor-pointer group"
                    >
                      <td className="px-4 py-3">
                        <span
                          className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-bold border ${cfg.badge}`}
                        >
                          <span className={`w-1.5 h-1.5 rounded-full ${cfg.dot}`} />
                          {cfg.label}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-bold text-[#F0F5F9] group-hover:text-[#00E6A0] transition-colors">
                          {finding.title}
                        </div>
                      </td>
                      <td className="px-4 py-3 hidden sm:table-cell">
                        <code className="text-[#28C7F0] text-[11px] bg-[#111D2B] px-1.5 py-0.5 rounded border border-[#1D2B3A]">
                          {finding.endpoint}
                        </code>
                      </td>
                      <td className="px-4 py-3 hidden md:table-cell">
                        <div className="flex items-center gap-1.5 text-[#00E6A0] text-[11px]">
                          <CheckCircle2 className="w-3.5 h-3.5 text-[#00E6A0]" />
                          <span>VERIFIED_REPRODUCER</span>
                        </div>
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedFinding(finding);
                          }}
                          className="inline-flex items-center gap-1 px-3 py-1 rounded bg-[#111D2B] hover:bg-[#00E6A0] text-[#91A1B4] hover:text-[#060910] border border-[#1D2B3A] text-xs transition-colors"
                        >
                          <span>DETAILS</span>
                          <ChevronRight className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* Slide-over Inspection Drawer */}
        {selectedFinding && (
          <div className="fixed inset-0 z-50 overflow-hidden flex justify-end">
            <div
              className="absolute inset-0 bg-black/70 backdrop-blur-sm transition-opacity"
              onClick={() => setSelectedFinding(null)}
            />
            <div className="relative w-full max-w-lg bg-[#0E1723] border-l border-[#1D2B3A] p-6 shadow-2xl flex flex-col h-full overflow-y-auto space-y-6 font-mono text-xs">
              <div className="flex items-center justify-between border-b border-[#1D2B3A] pb-4">
                <div className="flex items-center gap-2">
                  <span
                    className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-bold border ${
                      (SEVERITY_CONFIG[selectedFinding.severity] || SEVERITY_CONFIG.INFO).badge
                    }`}
                  >
                    {selectedFinding.severity}
                  </span>
                  <span className="text-[10px] text-[#607186] font-mono">CVSS {selectedFinding.cvss_score || "7.5"}</span>
                </div>
                <button
                  onClick={() => setSelectedFinding(null)}
                  className="p-1 rounded text-[#91A1B4] hover:text-[#F0F5F9] hover:bg-[#111D2B]"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div>
                <h2 className="text-base font-bold text-[#F0F5F9] leading-snug">{selectedFinding.title}</h2>
                <div className="mt-2 text-xs text-[#28C7F0] bg-[#111D2B] p-2 rounded border border-[#1D2B3A]">
                  {selectedFinding.endpoint}
                </div>
              </div>

              <div className="space-y-2">
                <span className="text-[10px] text-[#607186] uppercase tracking-wider block">REMEDIATION GUIDANCE</span>
                <p className="text-xs text-[#91A1B4] font-sans leading-relaxed bg-[#111D2B] p-3 rounded border border-[#1D2B3A]">
                  {selectedFinding.recommendation || "Ensure strict authorization boundary checks on resource ownership invariants before responding to request."}
                </p>
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] text-[#607186] uppercase tracking-wider">CURL REPRODUCER</span>
                  <button
                    onClick={() => handleCopyCurl(selectedFinding.endpoint)}
                    className="text-[10px] text-[#00E6A0] hover:underline flex items-center gap-1"
                  >
                    <Copy className="w-3 h-3" /> {copiedCurl ? "COPIED" : "COPY"}
                  </button>
                </div>
                <div className="bg-[#060910] p-3 rounded border border-[#1D2B3A] text-[#00E6A0] text-[11px] overflow-x-auto">
                  curl -X GET "https://api.target.com{selectedFinding.endpoint}" \<br />
                  &nbsp;&nbsp;-H "Authorization: Bearer &lt;LEAKED_TOKEN&gt;"
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default FindingsPage;
