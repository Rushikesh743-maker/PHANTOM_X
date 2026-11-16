import React, { useState, useEffect, useMemo } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Info,
  CheckCircle2,
  Filter,
  Search,
  ExternalLink,
  ShieldAlert,
  HelpCircle,
  FileQuestion,
  KeyRound,
  ZapOff,
} from "lucide-react";
import {
  CoverageGapsReport,
  CoverageGapFinding,
  GapType,
  TopologyNode,
} from "../../types/inventory";
import { api } from "../../services/api";
import { METHOD_COLORS } from "./graphTransform";

interface CoverageGapsPanelProps {
  applicationId: string;
  environmentId?: string;
  onSelectEndpointById?: (endpointId: string) => void;
}

const SEVERITY_BADGES: Record<string, { bg: string; text: string; border: string }> = {
  HIGH: { bg: "bg-rose-500/10", text: "text-rose-400", border: "border-rose-500/30" },
  MEDIUM: { bg: "bg-amber-500/10", text: "text-amber-400", border: "border-amber-500/30" },
  LOW: { bg: "bg-blue-500/10", text: "text-blue-400", border: "border-blue-500/30" },
  INFO: { bg: "bg-slate-500/10", text: "text-slate-400", border: "border-slate-500/30" },
};

const GAP_TYPE_LABELS: Record<string, { label: string; icon: React.ComponentType<{ className?: string }> }> = {
  ORPHAN_ENDPOINT: { label: "Orphan Endpoint", icon: FileQuestion },
  MISSING_REQUEST_SCHEMA: { label: "Missing Request Schema", icon: AlertCircle },
  MISSING_RESPONSE_SCHEMA: { label: "Missing Response Schema", icon: AlertCircle },
  UNASSESSED_RISK: { label: "Unassessed Risk", icon: HelpCircle },
  LOW_CONFIDENCE: { label: "Low Discovery Confidence", icon: Info },
  UNKNOWN_AUTH_STATE: { label: "Unknown Auth State", icon: KeyRound },
  UNAUTHENTICATED_MUTATION: { label: "Unauthenticated Mutation", icon: ZapOff },
};

export const CoverageGapsPanel: React.FC<CoverageGapsPanelProps> = ({
  applicationId,
  environmentId,
  onSelectEndpointById,
}) => {
  const [report, setReport] = useState<CoverageGapsReport | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  // Filters
  const [selectedType, setSelectedType] = useState<string>("ALL");
  const [selectedSeverity, setSelectedSeverity] = useState<string>("ALL");
  const [search, setSearch] = useState<string>("");

  useEffect(() => {
    if (!applicationId) return;

    const fetchGaps = async () => {
      setIsLoading(true);
      setError(null);
      try {
        const data = await api.inventory.getCoverageGaps({
          application_id: applicationId,
          environment_id: environmentId || undefined,
        });
        setReport(data);
      } catch (err: any) {
        console.error("Failed to load coverage gaps:", err);
        setError(err.response?.data?.detail || "Failed to load coverage gaps report.");
      } finally {
        setIsLoading(false);
      }
    };

    fetchGaps();
  }, [applicationId, environmentId]);

  const filteredFindings = useMemo(() => {
    if (!report?.findings) return [];

    return report.findings.filter((finding) => {
      if (selectedType !== "ALL" && finding.gap_type !== selectedType) return false;
      if (selectedSeverity !== "ALL" && finding.severity !== selectedSeverity) return false;
      if (search.trim()) {
        const term = search.toLowerCase();
        return (
          finding.endpoint_path.toLowerCase().includes(term) ||
          finding.endpoint_method.toLowerCase().includes(term) ||
          finding.title.toLowerCase().includes(term) ||
          finding.description.toLowerCase().includes(term) ||
          finding.reason.toLowerCase().includes(term)
        );
      }
      return true;
    });
  }, [report, selectedType, selectedSeverity, search]);

  if (isLoading) {
    return (
      <div className="py-16 flex flex-col items-center justify-center gap-3 bg-phantom-950 border border-slate-800 rounded-lg">
        <div className="w-8 h-8 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin" />
        <span className="text-xs font-mono text-slate-400">Analyzing catalog completeness gaps...</span>
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-4 bg-rose-500/10 border border-rose-500/30 rounded-lg text-rose-400 text-xs font-mono">
        {error}
      </div>
    );
  }

  if (!report || report.findings.length === 0) {
    return (
      <div className="bg-phantom-950 border border-slate-800 rounded-lg p-10 text-center font-mono space-y-3">
        <CheckCircle2 className="w-10 h-10 text-emerald-400 mx-auto" />
        <h3 className="text-sm font-semibold text-slate-200">Zero Coverage Gaps Detected</h3>
        <p className="text-xs text-slate-500 max-w-md mx-auto">
          All {report?.total_endpoints_analyzed || 0} catalog endpoints have defined schemas, verified
          authentication states, and connected lineage.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4 font-mono">
      {/* Disclaimer Banner: Coverage completeness vs vulnerability */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-3.5 flex items-start gap-3 text-xs text-slate-400">
        <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
        <div>
          <span className="text-slate-200 font-semibold">Inventory Completeness Assessment:</span>{" "}
          Coverage gaps identify missing schemas, isolated endpoints, and incomplete documentation
          that limit security test visibility. These represent inventory blindspots,{" "}
          <strong className="text-amber-400">not confirmed vulnerabilities</strong>.
        </div>
      </div>

      {/* Metrics Summary Row */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="bg-phantom-900 border border-slate-800 rounded-lg p-3">
          <span className="text-[10px] text-slate-500 uppercase tracking-wider block">
            Endpoints Analyzed
          </span>
          <span className="text-xl font-bold text-slate-200 mt-1 block">
            {report.total_endpoints_analyzed}
          </span>
        </div>

        <div className="bg-phantom-900 border border-slate-800 rounded-lg p-3">
          <span className="text-[10px] text-slate-500 uppercase tracking-wider block">
            Total Gaps Identified
          </span>
          <span className="text-xl font-bold text-amber-400 mt-1 block">
            {report.findings.length}
          </span>
        </div>

        <div className="bg-phantom-900 border border-slate-800 rounded-lg p-3">
          <span className="text-[10px] text-slate-500 uppercase tracking-wider block">
            High Severity Gaps
          </span>
          <span className="text-xl font-bold text-rose-400 mt-1 block">
            {report.findings.filter((f) => f.severity === "HIGH").length}
          </span>
        </div>

        <div className="bg-phantom-900 border border-slate-800 rounded-lg p-3">
          <span className="text-[10px] text-slate-500 uppercase tracking-wider block">
            Orphan Endpoints
          </span>
          <span className="text-xl font-bold text-cyan-400 mt-1 block">
            {report.gap_count_by_type["ORPHAN_ENDPOINT"] || 0}
          </span>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="bg-phantom-900 border border-slate-800 rounded-lg p-3 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          {/* Gap Type Filter */}
          <div className="flex items-center gap-1.5">
            <span className="text-slate-500">Type:</span>
            <select
              value={selectedType}
              onChange={(e) => setSelectedType(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Gap Types</option>
              {Object.keys(report.gap_count_by_type).map((type) => (
                <option key={type} value={type}>
                  {type.replace(/_/g, " ")} ({report.gap_count_by_type[type]})
                </option>
              ))}
            </select>
          </div>

          {/* Severity Filter */}
          <div className="flex items-center gap-1.5">
            <span className="text-slate-500">Severity:</span>
            <select
              value={selectedSeverity}
              onChange={(e) => setSelectedSeverity(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Severities</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
              <option value="INFO">INFO</option>
            </select>
          </div>
        </div>

        {/* Search */}
        <div className="relative min-w-[220px]">
          <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search gaps..."
            className="w-full bg-slate-950 border border-slate-800 rounded px-8 py-1 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {/* Findings Table */}
      <div className="bg-phantom-900 border border-slate-800 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/70 text-slate-400 uppercase text-[10px] tracking-wider border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-4">Severity</th>
                <th className="py-2.5 px-3">Category</th>
                <th className="py-2.5 px-3">Endpoint</th>
                <th className="py-2.5 px-4">Description & Technical Reason</th>
                <th className="py-2.5 px-4">Remediation Hint</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-300">
              {filteredFindings.map((finding, idx) => {
                const sevStyle = SEVERITY_BADGES[finding.severity] || SEVERITY_BADGES.INFO;
                const method = finding.endpoint_method.toUpperCase();
                const methodStyle = METHOD_COLORS[method] || METHOD_COLORS.GET;
                const labelInfo = GAP_TYPE_LABELS[finding.gap_type] || {
                  label: finding.gap_type,
                  icon: AlertCircle,
                };
                const IconComponent = labelInfo.icon;

                return (
                  <tr key={idx} className="hover:bg-slate-800/40 transition-colors">
                    <td className="py-3 px-4">
                      <span
                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold border ${sevStyle.bg} ${sevStyle.text} ${sevStyle.border}`}
                      >
                        {finding.severity}
                      </span>
                    </td>

                    <td className="py-3 px-3">
                      <div className="flex items-center gap-1.5 text-slate-200">
                        <IconComponent className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                        <span className="font-semibold text-[11px] whitespace-nowrap">
                          {labelInfo.label}
                        </span>
                      </div>
                    </td>

                    <td className="py-3 px-3">
                      <div className="flex items-center gap-1.5">
                        <span
                          className={`px-1 py-0.5 rounded text-[10px] font-bold border ${methodStyle.bg} ${methodStyle.text} ${methodStyle.border}`}
                        >
                          {method}
                        </span>
                        <span
                          onClick={() =>
                            onSelectEndpointById && onSelectEndpointById(String(finding.endpoint_id))
                          }
                          className="text-slate-200 font-medium hover:text-cyan-400 cursor-pointer transition-colors max-w-[200px] truncate"
                          title={finding.endpoint_path}
                        >
                          {finding.endpoint_path}
                        </span>
                      </div>
                    </td>

                    <td className="py-3 px-4 max-w-sm">
                      <div className="space-y-1">
                        <span className="font-semibold text-slate-200 block">
                          {finding.title}
                        </span>
                        <p className="text-[11px] text-slate-400">{finding.reason}</p>
                      </div>
                    </td>

                    <td className="py-3 px-4 max-w-xs text-[11px] text-slate-400">
                      {finding.remediation_hint || "Update specification with parameter models."}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
