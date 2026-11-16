import React, { useState, useEffect, useMemo } from "react";
import {
  ShieldAlert,
  ArrowUpDown,
  ArrowUp,
  ArrowDown,
  Search,
  Filter,
  Info,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Sparkles,
  Zap,
} from "lucide-react";
import {
  TestingPriorityReport,
  TestingPriorityCandidate,
  TestingPriorityCategory,
} from "../../types/inventory";
import { api } from "../../services/api";
import { METHOD_COLORS } from "./graphTransform";

interface TestingPriorityMatrixProps {
  applicationId: string;
  environmentId?: string;
  onSelectEndpointById?: (endpointId: string) => void;
}

const TIER_STYLES: Record<
  TestingPriorityCategory,
  { bg: string; text: string; border: string; barColor: string }
> = {
  CRITICAL: {
    bg: "bg-rose-500/10",
    text: "text-rose-400",
    border: "border-rose-500/30",
    barColor: "bg-rose-500",
  },
  HIGH: {
    bg: "bg-orange-500/10",
    text: "text-orange-400",
    border: "border-orange-500/30",
    barColor: "bg-orange-500",
  },
  MEDIUM: {
    bg: "bg-amber-500/10",
    text: "text-amber-400",
    border: "border-amber-500/30",
    barColor: "bg-amber-500",
  },
  LOW: {
    bg: "bg-blue-500/10",
    text: "text-blue-400",
    border: "border-blue-500/30",
    barColor: "bg-blue-500",
  },
};

export const TestingPriorityMatrix: React.FC<TestingPriorityMatrixProps> = ({
  applicationId,
  environmentId,
  onSelectEndpointById,
}) => {
  const [report, setReport] = useState<TestingPriorityReport | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  // Sorting & Filtering
  const [categoryFilter, setCategoryFilter] = useState<string>("ALL");
  const [search, setSearch] = useState<string>("");
  const [sortDirection, setSortDirection] = useState<"desc" | "asc">("desc");
  const [expandedCandidates, setExpandedCandidates] = useState<Record<string, boolean>>({});

  useEffect(() => {
    if (!applicationId) return;

    const fetchPriorities = async () => {
      setIsLoading(true);
      setError(null);
      try {
        const data = await api.inventory.getTestingPriorities({
          application_id: applicationId,
          environment_id: environmentId || undefined,
        });
        setReport(data);
      } catch (err: any) {
        console.error("Failed to load testing priorities:", err);
        setError(err.response?.data?.detail || "Failed to calculate testing priorities.");
      } finally {
        setIsLoading(false);
      }
    };

    fetchPriorities();
  }, [applicationId, environmentId]);

  const toggleExpand = (endpointId: string) => {
    setExpandedCandidates((prev) => ({
      ...prev,
      [endpointId]: !prev[endpointId],
    }));
  };

  const filteredCandidates = useMemo(() => {
    if (!report?.candidates) return [];

    let list = [...report.candidates];

    if (categoryFilter !== "ALL") {
      list = list.filter((c) => c.priority_category === categoryFilter);
    }

    if (search.trim()) {
      const term = search.toLowerCase();
      list = list.filter(
        (c) =>
          c.path.toLowerCase().includes(term) ||
          c.method.toLowerCase().includes(term) ||
          c.explanation.toLowerCase().includes(term) ||
          c.contributing_signals.some((s) => s.toLowerCase().includes(term))
      );
    }

    list.sort((a, b) => {
      return sortDirection === "desc"
        ? b.priority_score - a.priority_score
        : a.priority_score - b.priority_score;
    });

    return list;
  }, [report, categoryFilter, search, sortDirection]);

  if (isLoading) {
    return (
      <div className="py-16 flex flex-col items-center justify-center gap-3 bg-phantom-950 border border-slate-800 rounded-lg">
        <div className="w-8 h-8 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin" />
        <span className="text-xs font-mono text-slate-400">Computing deterministic priority rankings...</span>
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

  if (!report || report.candidates.length === 0) {
    return (
      <div className="bg-phantom-950 border border-slate-800 rounded-lg p-10 text-center font-mono space-y-3">
        <CheckCircle2 className="w-10 h-10 text-slate-500 mx-auto" />
        <h3 className="text-sm font-semibold text-slate-300">No Priority Candidates Found</h3>
        <p className="text-xs text-slate-500 max-w-md mx-auto">
          No endpoints were available for testing prioritization in this application/environment.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4 font-mono">
      {/* Disclaimer Banner: Static priority vs vulnerability findings */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-3.5 flex items-start gap-3 text-xs text-slate-400">
        <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
        <div>
          <span className="text-slate-200 font-semibold">Deterministic Security Prioritization:</span>{" "}
          Scores (0&ndash;100) are computed statically from state mutation, path parameters, missing
          authentication, and orphan signals. They indicate which endpoints to target first during security assessments,{" "}
          <strong className="text-amber-400">not confirmed vulnerabilities or exploits</strong>.
        </div>
      </div>

      {/* Filter and Sort Toolbar */}
      <div className="bg-phantom-900 border border-slate-800 rounded-lg p-3 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          {/* Category Filter */}
          <div className="flex items-center gap-1.5">
            <span className="text-slate-500">Tier:</span>
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Priority Tiers</option>
              <option value="CRITICAL">CRITICAL (&ge;80)</option>
              <option value="HIGH">HIGH (60&ndash;79)</option>
              <option value="MEDIUM">MEDIUM (40&ndash;59)</option>
              <option value="LOW">LOW (&lt;40)</option>
            </select>
          </div>

          {/* Sort Toggle */}
          <button
            onClick={() => setSortDirection((prev) => (prev === "desc" ? "asc" : "desc"))}
            className="flex items-center gap-1 px-2.5 py-1 rounded bg-slate-950 border border-slate-800 text-slate-300 hover:text-slate-100 transition-colors"
          >
            <ArrowUpDown className="w-3.5 h-3.5 text-cyan-400" />
            <span>Score: {sortDirection === "desc" ? "Highest First" : "Lowest First"}</span>
          </button>
        </div>

        {/* Search Input */}
        <div className="relative min-w-[220px]">
          <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search endpoint, signal..."
            className="w-full bg-slate-950 border border-slate-800 rounded px-8 py-1 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {/* Candidates Table */}
      <div className="bg-phantom-900 border border-slate-800 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/70 text-slate-400 uppercase text-[10px] tracking-wider border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-4">Score & Tier</th>
                <th className="py-2.5 px-3">Method & Path</th>
                <th className="py-2.5 px-4">Contributing Signals</th>
                <th className="py-2.5 px-4">Suggested Test Categories</th>
                <th className="py-2.5 px-3 text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-300">
              {filteredCandidates.map((candidate) => {
                const epIdStr = String(candidate.endpoint_id);
                const isExpanded = Boolean(expandedCandidates[epIdStr]);
                const tierStyle = TIER_STYLES[candidate.priority_category] || TIER_STYLES.LOW;
                const method = candidate.method.toUpperCase();
                const methodStyle = METHOD_COLORS[method] || METHOD_COLORS.GET;

                return (
                  <React.Fragment key={epIdStr}>
                    <tr className="hover:bg-slate-800/40 transition-colors">
                      {/* Score & Tier */}
                      <td className="py-3 px-4">
                        <div className="flex items-center gap-2.5">
                          <span
                            className={`px-2 py-0.5 rounded text-xs font-bold border ${tierStyle.bg} ${tierStyle.text} ${tierStyle.border}`}
                          >
                            {Math.round(candidate.priority_score)}
                          </span>
                          <span className={`text-[10px] font-semibold ${tierStyle.text}`}>
                            {candidate.priority_category}
                          </span>
                        </div>
                      </td>

                      {/* Method & Path */}
                      <td className="py-3 px-3">
                        <div className="flex items-center gap-2">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-bold border ${methodStyle.bg} ${methodStyle.text} ${methodStyle.border}`}
                          >
                            {method}
                          </span>
                          <span
                            onClick={() => onSelectEndpointById && onSelectEndpointById(epIdStr)}
                            className="text-slate-200 font-semibold hover:text-cyan-400 cursor-pointer transition-colors max-w-[260px] truncate"
                            title={candidate.path}
                          >
                            {candidate.path}
                          </span>
                        </div>
                      </td>

                      {/* Contributing Signals */}
                      <td className="py-3 px-4">
                        <div className="flex flex-wrap gap-1 max-w-sm">
                          {candidate.contributing_signals.map((sig, i) => (
                            <span
                              key={i}
                              className="px-1.5 py-0.5 rounded text-[10px] bg-slate-950 text-slate-300 border border-slate-800"
                            >
                              {sig}
                            </span>
                          ))}
                        </div>
                      </td>

                      {/* Suggested Test Categories */}
                      <td className="py-3 px-4">
                        <div className="flex flex-wrap gap-1 max-w-xs">
                          {candidate.suggested_test_categories &&
                            candidate.suggested_test_categories.map((cat, i) => (
                              <span
                                key={i}
                                className="px-1.5 py-0.5 rounded text-[10px] bg-cyan-500/10 text-cyan-400 border border-cyan-500/20"
                              >
                                {cat}
                              </span>
                            ))}
                        </div>
                      </td>

                      {/* Details Expander */}
                      <td className="py-3 px-3 text-right">
                        <button
                          onClick={() => toggleExpand(epIdStr)}
                          className="p-1 rounded hover:bg-slate-800 text-slate-400 hover:text-slate-200 transition-colors"
                          title="Toggle technical explanation"
                        >
                          {isExpanded ? (
                            <ChevronDown className="w-4 h-4 text-cyan-400" />
                          ) : (
                            <ChevronRight className="w-4 h-4 text-slate-400" />
                          )}
                        </button>
                      </td>
                    </tr>

                    {/* Expanded Technical Explanation Row */}
                    {isExpanded && (
                      <tr className="bg-slate-950/60 border-b border-slate-800/80">
                        <td colSpan={5} className="py-3 px-6 space-y-2 text-xs">
                          <div className="flex items-start gap-2">
                            <span className="text-slate-400 font-semibold whitespace-nowrap">
                              Scoring Explanation:
                            </span>
                            <span className="text-slate-300">{candidate.explanation}</span>
                          </div>
                          <div className="flex items-center gap-2 pt-1 text-[11px] text-slate-500">
                            <span>Endpoint UUID: {epIdStr}</span>
                            <span>&bull;</span>
                            <button
                              onClick={() => onSelectEndpointById && onSelectEndpointById(epIdStr)}
                              className="text-cyan-400 hover:underline"
                            >
                              Inspect Lineage Profile &rarr;
                            </button>
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
