import React, { useState, useEffect, useCallback, useMemo } from "react";
import {
  Gauge,
  AlertOctagon,
  ShieldAlert,
  Flame,
  Filter,
  RefreshCw,
  Search,
  CheckCircle,
  XCircle,
  Clock,
  Layers,
  FileText,
  AlertTriangle,
  ArrowRight,
  Info,
  GitFork,
  HelpCircle,
  SlidersHorizontal,
  ChevronRight,
  TrendingUp,
} from "lucide-react";
import { PageHeader } from "../components/common/PageHeader";
import { LoadingSpinner } from "../components/common/LoadingSpinner";
import { EmptyState } from "../components/common/EmptyState";
import { api } from "../services/api";
import {
  ApplicationResponse,
  VulnerabilityRiskAssessment,
  RiskDistributionSummary,
  RiskLevel,
  RemediationPriority,
  VulnerabilitySeverity,
} from "../types";
import { useAuthStore } from "../stores/authStore";
import {
  RiskAssessmentDetailModal,
  RISK_LEVEL_CONFIG,
  PRIORITY_CONFIG,
} from "../components/risk_scoring/RiskAssessmentDetailModal";

const ALL_RISK_LEVELS: { key: RiskLevel | "ALL"; label: string }[] = [
  { key: "ALL", label: "All Risk Levels" },
  { key: "CRITICAL", label: "Critical Risk (85-100)" },
  { key: "HIGH", label: "High Risk (70-84.9)" },
  { key: "MEDIUM", label: "Medium Risk (45-69.9)" },
  { key: "LOW", label: "Low Risk (20-44.9)" },
  { key: "INFORMATIONAL", label: "Informational (1-19.9)" },
  { key: "UNKNOWN", label: "Unknown / Insufficient" },
];

const ALL_SEVERITIES: { key: VulnerabilitySeverity | "ALL"; label: string }[] = [
  { key: "ALL", label: "All Severities" },
  { key: "CRITICAL", label: "Critical Severity" },
  { key: "HIGH", label: "High Severity" },
  { key: "MEDIUM", label: "Medium Severity" },
  { key: "LOW", label: "Low Severity" },
  { key: "INFO", label: "Info Severity" },
];

export const RiskScoringPage: React.FC = () => {
  const { userRole } = useAuthStore();
  const isAuditor = userRole === "AUDITOR";

  // Application state
  const [applications, setApplications] = useState<ApplicationResponse[]>([]);
  const [selectedAppId, setSelectedAppId] = useState<string>("");

  // Data state
  const [assessments, setAssessments] = useState<VulnerabilityRiskAssessment[]>([]);
  const [summary, setSummary] = useState<RiskDistributionSummary | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [isRecalculating, setIsRecalculating] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Filters & Search
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [selectedRiskLevel, setSelectedRiskLevel] = useState<RiskLevel | "ALL">("ALL");
  const [selectedSeverity, setSelectedSeverity] = useState<VulnerabilitySeverity | "ALL">("ALL");
  const [chokePointOnly, setChokePointOnly] = useState<boolean>(false);
  const [sortBy, setSortBy] = useState<string>("risk_score");
  const [sortOrder, setSortOrder] = useState<string>("desc");

  // Detail Modal
  const [selectedAssessment, setSelectedAssessment] =
    useState<VulnerabilityRiskAssessment | null>(null);

  // 1. Load Applications
  useEffect(() => {
    const fetchApps = async () => {
      try {
        const apps = await api.applications.list();
        setApplications(apps);
        if (apps.length > 0 && !selectedAppId) {
          setSelectedAppId(apps[0].id);
        }
      } catch (err: any) {
        console.error("Failed to load applications:", err);
        setErrorMessage("Unable to retrieve applications.");
      }
    };
    fetchApps();
  }, []);

  // 2. Fetch Prioritized Assessments & Summary
  const fetchData = useCallback(
    async (appId: string) => {
      if (!appId) return;
      setIsLoading(true);
      setErrorMessage(null);
      try {
        const [prioRes, summaryRes] = await Promise.all([
          api.riskScoring.listPrioritized({
            application_id: appId,
            risk_level: selectedRiskLevel !== "ALL" ? selectedRiskLevel : undefined,
            severity: selectedSeverity !== "ALL" ? selectedSeverity : undefined,
            choke_point_only: chokePointOnly,
            sort_by: sortBy,
            sort_order: sortOrder,
            limit: 100,
          }),
          api.riskScoring.getSummary(appId),
        ]);

        setAssessments(prioRes.items || []);
        setSummary(summaryRes);
      } catch (err: any) {
        console.error("Failed to load risk scoring data:", err);
        setErrorMessage(
          err.response?.data?.detail || "Failed to load risk prioritization data."
        );
      } finally {
        setIsLoading(false);
      }
    },
    [selectedRiskLevel, selectedSeverity, chokePointOnly, sortBy, sortOrder]
  );

  useEffect(() => {
    if (selectedAppId) {
      fetchData(selectedAppId);
    }
  }, [selectedAppId, fetchData]);

  // Recalculate Risk Scores
  const handleRecalculate = async () => {
    if (!selectedAppId || isAuditor) return;
    setIsRecalculating(true);
    setErrorMessage(null);
    try {
      await api.riskScoring.assess({
        application_id: selectedAppId,
        force_refresh: true,
      });
      await fetchData(selectedAppId);
    } catch (err: any) {
      console.error("Failed to recalculate risk scores:", err);
      setErrorMessage(
        err.response?.data?.detail || "Failed to recalculate risk scores."
      );
    } finally {
      setIsRecalculating(false);
    }
  };

  // Client-side quick search filtering
  const filteredAssessments = useMemo(() => {
    if (!searchQuery.trim()) return assessments;
    const q = searchQuery.toLowerCase();
    return assessments.filter(
      (a) =>
        a.vulnerability_title.toLowerCase().includes(q) ||
        a.endpoint_path.toLowerCase().includes(q) ||
        (a.cwe_id && a.cwe_id.toLowerCase().includes(q))
    );
  }, [assessments, searchQuery]);

  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        title="Risk Scoring & Prioritization"
        description="Centralized, evidence-grounded vulnerability prioritization. Explains risk scores across 6 deterministic dimensions."
        actions={
          <div className="flex items-center gap-3">
            {/* Application Dropdown */}
            <select
              value={selectedAppId}
              onChange={(e) => setSelectedAppId(e.target.value)}
              className="bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 font-mono"
            >
              {applications.map((app) => (
                <option key={app.id} value={app.id}>
                  {app.name}
                </option>
              ))}
            </select>

            {/* Recalculate Button */}
            <button
              onClick={handleRecalculate}
              disabled={isRecalculating || isAuditor || !selectedAppId}
              title={
                isAuditor
                  ? "Auditor role has read-only access"
                  : "Recalculate risk scores using latest evidence"
              }
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono font-medium transition-colors ${
                isAuditor
                  ? "bg-slate-800/40 text-slate-500 cursor-not-allowed border border-slate-800"
                  : "bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold"
              }`}
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${isRecalculating ? "animate-spin" : ""}`}
              />
              {isRecalculating ? "Calculating..." : "Recalculate Scores"}
            </button>
          </div>
        }
      />

      {/* Error Alert */}
      {errorMessage && (
        <div className="p-3.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs flex items-center justify-between">
          <span>{errorMessage}</span>
          <button
            onClick={() => setErrorMessage(null)}
            className="text-rose-400 hover:text-rose-200"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Summary KPI Cards */}
      {summary && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {/* Total Assessed */}
          <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800/80 space-y-1">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono">
              <span>Total Assessed Findings</span>
              <Layers className="w-4 h-4 text-cyan-400" />
            </div>
            <div className="text-2xl font-bold font-mono text-slate-100">
              {summary.total_assessed}
            </div>
            <div className="text-[11px] text-slate-500 font-mono">
              Model v{summary.model_version}
            </div>
          </div>

          {/* Average Risk Score */}
          <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800/80 space-y-1">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono">
              <span>Average Risk Score</span>
              <Gauge className="w-4 h-4 text-amber-400" />
            </div>
            <div className="text-2xl font-bold font-mono text-amber-300">
              {summary.average_risk_score}
              <span className="text-xs text-slate-500 font-normal"> / 100</span>
            </div>
            <div className="w-full h-1 bg-slate-800 rounded-full overflow-hidden">
              <div
                className="h-full bg-amber-400 rounded-full"
                style={{ width: `${Math.min(100, summary.average_risk_score)}%` }}
              />
            </div>
          </div>

          {/* Critical Choke Points */}
          <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800/80 space-y-1">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono">
              <span>Attack-Chain Choke Points</span>
              <GitFork className="w-4 h-4 text-amber-400" />
            </div>
            <div className="text-2xl font-bold font-mono text-amber-400">
              {summary.critical_choke_points_count}
            </div>
            <div className="text-[11px] text-amber-500/80 font-mono">
              Critical bottlenecks (P0 Immediate)
            </div>
          </div>

          {/* Uncertain Evidence Findings */}
          <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800/80 space-y-1">
            <div className="flex items-center justify-between text-slate-400 text-xs font-mono">
              <span>Uncertain Evidence</span>
              <HelpCircle className="w-4 h-4 text-purple-400" />
            </div>
            <div className="text-2xl font-bold font-mono text-purple-300">
              {summary.uncertain_findings_count}
            </div>
            <div className="text-[11px] text-purple-400/80 font-mono">
              Unobserved or missing signals
            </div>
          </div>
        </div>
      )}

      {/* Risk Level Distribution Badges */}
      {summary && (
        <div className="p-3 rounded-lg bg-slate-950/60 border border-slate-800/80 flex items-center gap-2 flex-wrap text-xs font-mono">
          <span className="text-slate-500 uppercase text-[10px] tracking-wider mr-2">
            Risk Distribution:
          </span>
          <span className="px-2 py-0.5 rounded bg-rose-500/10 text-rose-400 border border-rose-500/20">
            Critical: {summary.by_risk_level["CRITICAL"] || 0}
          </span>
          <span className="px-2 py-0.5 rounded bg-orange-500/10 text-orange-400 border border-orange-500/20">
            High: {summary.by_risk_level["HIGH"] || 0}
          </span>
          <span className="px-2 py-0.5 rounded bg-amber-500/10 text-amber-400 border border-amber-500/20">
            Medium: {summary.by_risk_level["MEDIUM"] || 0}
          </span>
          <span className="px-2 py-0.5 rounded bg-blue-500/10 text-blue-400 border border-blue-500/20">
            Low: {summary.by_risk_level["LOW"] || 0}
          </span>
          <span className="px-2 py-0.5 rounded bg-slate-500/10 text-slate-400 border border-slate-500/20">
            Info: {summary.by_risk_level["INFORMATIONAL"] || 0}
          </span>
        </div>
      )}

      {/* Multi-Filter Controls */}
      <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800/80 space-y-3">
        <div className="flex flex-col md:flex-row gap-3 items-stretch md:items-center justify-between">
          {/* Search Box */}
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
            <input
              type="text"
              placeholder="Search findings by title, endpoint, or CWE..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500 font-mono"
            />
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            {/* Risk Level Filter */}
            <select
              value={selectedRiskLevel}
              onChange={(e) => setSelectedRiskLevel(e.target.value as any)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-300 focus:outline-none focus:border-cyan-500 font-mono"
            >
              {ALL_RISK_LEVELS.map((lvl) => (
                <option key={lvl.key} value={lvl.key}>
                  {lvl.label}
                </option>
              ))}
            </select>

            {/* Severity Filter */}
            <select
              value={selectedSeverity}
              onChange={(e) => setSelectedSeverity(e.target.value as any)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-300 focus:outline-none focus:border-cyan-500 font-mono"
            >
              {ALL_SEVERITIES.map((sev) => (
                <option key={sev.key} value={sev.key}>
                  {sev.label}
                </option>
              ))}
            </select>

            {/* Choke Point Toggle */}
            <button
              onClick={() => setChokePointOnly(!chokePointOnly)}
              className={`px-3 py-1.5 rounded-lg text-xs font-mono font-semibold border transition-colors flex items-center gap-1.5 ${
                chokePointOnly
                  ? "bg-amber-500/20 text-amber-300 border-amber-500/50"
                  : "bg-slate-950 text-slate-400 border-slate-800 hover:text-slate-200"
              }`}
            >
              <GitFork className="w-3.5 h-3.5" />
              Choke Points Only
            </button>

            {/* Sort Field */}
            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-300 focus:outline-none focus:border-cyan-500 font-mono"
            >
              <option value="risk_score">Sort: Risk Score</option>
              <option value="severity">Sort: Severity</option>
              <option value="cvss_score">Sort: CVSS</option>
              <option value="assessed_at">Sort: Assessed At</option>
            </select>
          </div>
        </div>
      </div>

      {/* Content Area */}
      {isLoading ? (
        <LoadingSpinner label="Evaluating deterministic risk scores across 6 dimensions..." />
      ) : filteredAssessments.length === 0 ? (
        <EmptyState
          icon={ShieldAlert}
          title="No Prioritized Vulnerabilities Found"
          description={
            assessments.length === 0
              ? "No vulnerability findings have been assessed for this application yet. Run a scan or click 'Recalculate Scores' to evaluate."
              : "No findings match the current filter criteria. Try broadening your search or resetting filters."
          }
          action={
            assessments.length === 0 && !isAuditor ? (
              <button
                onClick={handleRecalculate}
                className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold font-mono text-xs rounded-lg transition-colors"
              >
                Run First Risk Assessment
              </button>
            ) : undefined
          }
        />
      ) : (
        <div className="border border-slate-800 rounded-xl bg-slate-900/60 overflow-hidden shadow-lg">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950/80 text-slate-400 uppercase text-[10px] tracking-wider border-b border-slate-800">
                <tr>
                  <th className="py-3 px-4">Rank</th>
                  <th className="py-3 px-4">Vulnerability Finding</th>
                  <th className="py-3 px-4">Baseline Sev</th>
                  <th className="py-3 px-4">Risk Score</th>
                  <th className="py-3 px-4">Priority</th>
                  <th className="py-3 px-4">Attack Chain / Choke Point</th>
                  <th className="py-3 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-300">
                {filteredAssessments.map((a, idx) => {
                  const levelCfg =
                    RISK_LEVEL_CONFIG[a.risk_level] || RISK_LEVEL_CONFIG.UNKNOWN;
                  const prioCfg =
                    PRIORITY_CONFIG[a.remediation_priority] || PRIORITY_CONFIG.P3_LOW;

                  return (
                    <tr
                      key={a.vulnerability_id}
                      onClick={() => setSelectedAssessment(a)}
                      className="hover:bg-slate-800/40 cursor-pointer transition-colors"
                    >
                      {/* Rank */}
                      <td className="py-3 px-4 font-bold text-slate-500">
                        #{idx + 1}
                      </td>

                      {/* Finding Title & Endpoint */}
                      <td className="py-3 px-4 max-w-sm">
                        <div className="font-bold text-slate-100 truncate">
                          {a.vulnerability_title}
                        </div>
                        <div className="text-[11px] text-slate-400 flex items-center gap-1.5 mt-0.5 truncate">
                          <span className="text-cyan-400 font-semibold">{a.http_method}</span>
                          <span className="truncate">{a.endpoint_path}</span>
                        </div>
                      </td>

                      {/* Baseline Severity */}
                      <td className="py-3 px-4">
                        <span className="text-[10px] uppercase font-bold text-slate-300">
                          {a.vulnerability_severity}
                        </span>
                      </td>

                      {/* Normalized Risk Score & Level */}
                      <td className="py-3 px-4">
                        <div className="flex items-center gap-2">
                          <span
                            className={`px-2 py-0.5 rounded text-[11px] font-bold border ${levelCfg.bg} ${levelCfg.text} ${levelCfg.border}`}
                          >
                            {a.risk_score}
                          </span>
                          <span className="text-[10px] text-slate-400">
                            {a.risk_level}
                          </span>
                        </div>
                        <div className="w-20 h-1 bg-slate-800 rounded-full mt-1 overflow-hidden">
                          <div
                            className={`h-full ${levelCfg.barColor}`}
                            style={{ width: `${Math.min(100, a.risk_score)}%` }}
                          />
                        </div>
                      </td>

                      {/* Remediation Priority */}
                      <td className="py-3 px-4">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold border ${prioCfg.badge}`}
                        >
                          {a.remediation_priority.replace("_", " ")}
                        </span>
                      </td>

                      {/* Attack Chain Context */}
                      <td className="py-3 px-4">
                        {a.attack_chain_context.is_choke_point ? (
                          <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40 flex items-center gap-1 w-fit">
                            <GitFork className="w-3 h-3" /> Choke Point (
                            {a.attack_chain_context.severed_paths_count} severed)
                          </span>
                        ) : a.attack_chain_context.in_attack_chain ? (
                          <span className="px-2 py-0.5 rounded text-[10px] font-medium bg-purple-500/10 text-purple-300 border border-purple-500/30 flex items-center gap-1 w-fit">
                            In Exploit Chain
                          </span>
                        ) : (
                          <span className="text-slate-500 text-[10px]">Isolated Finding</span>
                        )}
                      </td>

                      {/* Action */}
                      <td className="py-3 px-4 text-right">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedAssessment(a);
                          }}
                          className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] transition-colors"
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Detail Modal */}
      <RiskAssessmentDetailModal
        assessment={selectedAssessment}
        onClose={() => setSelectedAssessment(null)}
      />
    </div>
  );
};
