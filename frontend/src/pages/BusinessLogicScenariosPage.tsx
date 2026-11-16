import React, { useState, useEffect, useCallback, useMemo } from "react";
import {
  Workflow,
  ShieldAlert,
  Zap,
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
  SlidersHorizontal,
} from "lucide-react";
import { PageHeader } from "../components/common/PageHeader";
import { LoadingSpinner } from "../components/common/LoadingSpinner";
import { EmptyState } from "../components/common/EmptyState";
import { api } from "../services/api";
import {
  ApplicationResponse,
  BusinessLogicScenario,
  BusinessLogicCategory,
  EvidenceProvenanceType,
  ScenarioReviewStatus,
  BusinessLogicScenarioSummaryResponse,
} from "../types";
import { useAuthStore } from "../stores/authStore";
import {
  ScenarioDetailModal,
  PROVENANCE_BADGES,
} from "../components/business_logic/ScenarioDetailModal";

const ALL_CATEGORIES: { key: BusinessLogicCategory; label: string }[] = [
  { key: "BOOKING_RESERVATION", label: "Booking & Reservation" },
  { key: "CANCELLATION_REFUND", label: "Cancellation & Refund" },
  { key: "PAYMENT_TRANSACTION", label: "Payment & Transaction" },
  { key: "ORDER_LIFECYCLE", label: "Order Lifecycle" },
  { key: "DUPLICATE_REPLAY", label: "Duplicate Replay" },
  { key: "INVALID_STATE_TRANSITION", label: "State Transitions" },
  { key: "QUANTITY_PRICE_LIMIT", label: "Quantity & Price Limit" },
  { key: "WORKFLOW_SEQUENCE", label: "Workflow Sequence" },
  { key: "TIME_DEPENDENT_RULE", label: "Time-Dependent Rules" },
  { key: "OWNERSHIP_ENTITLEMENT", label: "Ownership & Entitlement" },
];

export const BusinessLogicScenariosPage: React.FC = () => {
  const { userRole } = useAuthStore();
  const isAuditor = userRole === "AUDITOR";

  // State
  const [applications, setApplications] = useState<ApplicationResponse[]>([]);
  const [selectedAppId, setSelectedAppId] = useState<string>("");

  const [scenarios, setScenarios] = useState<BusinessLogicScenario[]>([]);
  const [summary, setSummary] = useState<BusinessLogicScenarioSummaryResponse | null>(null);

  const [isLoadingApps, setIsLoadingApps] = useState(true);
  const [isLoadingScenarios, setIsLoadingScenarios] = useState(false);
  const [isGenerating, setIsGenerating] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Filters
  const [selectedCategory, setSelectedCategory] = useState<string>("");
  const [selectedProvenance, setSelectedProvenance] = useState<string>("");
  const [selectedReviewStatus, setSelectedReviewStatus] = useState<string>("");
  const [searchQuery, setSearchQuery] = useState<string>("");

  // Modal
  const [inspectingScenario, setInspectingScenario] = useState<BusinessLogicScenario | null>(null);

  // 1. Fetch applications
  useEffect(() => {
    const fetchApps = async () => {
      try {
        setIsLoadingApps(true);
        const data = await api.applications.list({ limit: 100 });
        setApplications(data);
        if (data.length > 0) {
          setSelectedAppId(data[0].id);
        }
      } catch (err) {
        setErrorMsg("Failed to load application registry.");
      } finally {
        setIsLoadingApps(false);
      }
    };
    fetchApps();
  }, []);

  // 2. Fetch scenarios & summary for selected app
  const fetchScenariosAndSummary = useCallback(async (appId: string) => {
    if (!appId) {
      setScenarios([]);
      setSummary(null);
      return;
    }

    try {
      setIsLoadingScenarios(true);
      setErrorMsg(null);

      const [scList, sumData] = await Promise.all([
        api.businessLogic.list({ application_id: appId, limit: 100 }),
        api.businessLogic.getSummary(appId),
      ]);

      setScenarios(scList);
      setSummary(sumData);
    } catch (err: any) {
      setErrorMsg("Failed to load business logic scenarios.");
      setScenarios([]);
      setSummary(null);
    } finally {
      setIsLoadingScenarios(false);
    }
  }, []);

  useEffect(() => {
    if (selectedAppId) {
      fetchScenariosAndSummary(selectedAppId);
    }
  }, [selectedAppId, fetchScenariosAndSummary]);

  // 3. Generate handler
  const handleGenerate = async () => {
    if (!selectedAppId || isAuditor || isGenerating) return;

    try {
      setIsGenerating(true);
      setErrorMsg(null);

      await api.businessLogic.generate({
        application_id: selectedAppId,
        max_scenarios: 50,
      });

      await fetchScenariosAndSummary(selectedAppId);
    } catch (err: any) {
      setErrorMsg(
        err.response?.data?.detail || "Scenario generation failed. Ensure API endpoints and workflows are discovered."
      );
    } finally {
      setIsGenerating(false);
    }
  };

  // 4. Update review handler
  const handleUpdateReview = async (
    scenarioId: string,
    status: ScenarioReviewStatus,
    notes?: string
  ) => {
    if (!selectedAppId) return;

    try {
      const updated = await api.businessLogic.updateReview(
        scenarioId,
        { review_status: status, review_notes: notes },
        selectedAppId
      );

      // Update in local state
      setScenarios((prev) =>
        prev.map((s) => (s.scenario_id === scenarioId ? updated : s))
      );
      if (inspectingScenario?.scenario_id === scenarioId) {
        setInspectingScenario(updated);
      }

      // Refresh summary
      api.businessLogic.getSummary(selectedAppId).then(setSummary).catch(() => {});
    } catch (err: any) {
      setErrorMsg(err.response?.data?.detail || "Failed to update review status.");
    }
  };

  // 5. Filtered list
  const filteredScenarios = useMemo(() => {
    return scenarios.filter((s) => {
      if (selectedCategory && s.category !== selectedCategory) return false;
      if (selectedProvenance && s.provenance !== selectedProvenance) return false;
      if (selectedReviewStatus && s.review_status !== selectedReviewStatus) return false;

      if (searchQuery) {
        const q = searchQuery.toLowerCase();
        const matchName = s.name.toLowerCase().includes(q);
        const matchDesc = s.description.toLowerCase().includes(q);
        const matchRule = s.business_rule.rule_statement.toLowerCase().includes(q);
        const matchPath = s.target_endpoint_path.toLowerCase().includes(q);
        if (!matchName && !matchDesc && !matchRule && !matchPath) return false;
      }

      return true;
    });
  }, [scenarios, selectedCategory, selectedProvenance, selectedReviewStatus, searchQuery]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Business Logic Scenario Generation"
        description="Autonomous identification of multi-step business invariants, state transitions, and workflow integrity test candidates."
        badge={
          summary ? (
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded text-xs font-mono font-bold bg-cyan-500/15 text-cyan-400 border border-cyan-500/30">
              <Workflow className="w-4 h-4 text-cyan-400" />
              {summary.total_scenarios} SCENARIOS COMPILED
            </span>
          ) : undefined
        }
      />

      {/* Application Selector & Generate Action Bar */}
      <div className="bg-phantom-900 border border-slate-800 rounded-lg p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div>
            <label className="block text-[10px] font-mono uppercase text-slate-400 mb-1">
              Target Application:
            </label>
            <select
              value={selectedAppId}
              onChange={(e) => setSelectedAppId(e.target.value)}
              disabled={isLoadingApps || isGenerating}
              className="px-3 py-1.5 bg-slate-950 border border-slate-800 rounded text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500 min-w-[240px]"
            >
              {applications.map((app) => (
                <option key={app.id} value={app.id}>
                  {app.name} ({app.target_url})
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={() => fetchScenariosAndSummary(selectedAppId)}
            disabled={isLoadingScenarios || isGenerating || !selectedAppId}
            className="px-3 py-1.5 rounded bg-slate-800/80 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-300 flex items-center gap-1.5 transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoadingScenarios ? "animate-spin" : ""}`} />
            Refresh
          </button>

          {!isAuditor ? (
            <button
              onClick={handleGenerate}
              disabled={isGenerating || isLoadingScenarios || !selectedAppId}
              className="px-4 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-mono font-bold text-xs flex items-center gap-2 transition-colors disabled:opacity-50 shadow-md shadow-cyan-950/40"
            >
              <Zap className={`w-3.5 h-3.5 ${isGenerating ? "animate-bounce" : ""}`} />
              {isGenerating ? "Generating Scenarios..." : "Generate Scenarios"}
            </button>
          ) : (
            <span className="text-[11px] font-mono text-slate-500 italic px-2 py-1 bg-slate-950/50 rounded border border-slate-800">
              Auditor Role: Read-Only
            </span>
          )}
        </div>
      </div>

      {errorMsg && (
        <div className="p-3.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs font-mono flex items-center justify-between">
          <span>{errorMsg}</span>
          <button onClick={() => setErrorMsg(null)} className="text-rose-400 hover:text-rose-200">
            <XCircle className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Aggregate Metric Cards */}
      {summary && (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className="bg-phantom-900 border border-slate-800 rounded-lg p-4">
            <span className="text-[10px] font-mono uppercase text-slate-400 block mb-1">
              Total Scenarios
            </span>
            <div className="text-2xl font-bold font-mono text-slate-100">
              {summary.total_scenarios}
            </div>
            <div className="text-[11px] text-slate-500 mt-1">Across 10 invariant categories</div>
          </div>

          <div className="bg-phantom-900 border border-slate-800 rounded-lg p-4">
            <span className="text-[10px] font-mono uppercase text-slate-400 block mb-1">
              Average Confidence
            </span>
            <div className="text-2xl font-bold font-mono text-cyan-400">
              {Math.round(summary.average_confidence * 100)}%
            </div>
            <div className="text-[11px] text-slate-500 mt-1">Evidence grounding quality</div>
          </div>

          <div className="bg-phantom-900 border border-slate-800 rounded-lg p-4">
            <span className="text-[10px] font-mono uppercase text-slate-400 block mb-1">
              Requires Human Review
            </span>
            <div className="text-2xl font-bold font-mono text-amber-400 flex items-center gap-2">
              <AlertTriangle className="w-5 h-5 text-amber-400" />
              {summary.requires_review_count}
            </div>
            <div className="text-[11px] text-slate-500 mt-1">Hypothetical / Inferred rules</div>
          </div>

          <div className="bg-phantom-900 border border-slate-800 rounded-lg p-4">
            <span className="text-[10px] font-mono uppercase text-slate-400 block mb-1">
              Review Progress
            </span>
            <div className="flex items-center gap-2 text-xs font-mono mt-2">
              <span className="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                {summary.by_review_status?.ACCEPTED || 0} Accepted
              </span>
              <span className="px-2 py-0.5 rounded bg-amber-500/10 text-amber-400 border border-amber-500/20">
                {summary.by_review_status?.PENDING_REVIEW || 0} Pending
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Filter & Search Bar */}
      <div className="bg-phantom-900 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <div className="relative">
            <Search className="w-3.5 h-3.5 absolute left-3 top-3 text-slate-500" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search scenarios or rules..."
              className="w-full pl-9 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500 placeholder-slate-600"
            />
          </div>

          <div>
            <select
              value={selectedCategory}
              onChange={(e) => setSelectedCategory(e.target.value)}
              className="w-full px-3 py-1.5 bg-slate-950 border border-slate-800 rounded text-xs font-mono text-slate-300 focus:outline-none focus:border-cyan-500"
            >
              <option value="">All Categories ({scenarios.length})</option>
              {ALL_CATEGORIES.map((cat) => (
                <option key={cat.key} value={cat.key}>
                  {cat.label} ({summary?.by_category?.[cat.key] || 0})
                </option>
              ))}
            </select>
          </div>

          <div>
            <select
              value={selectedProvenance}
              onChange={(e) => setSelectedProvenance(e.target.value)}
              className="w-full px-3 py-1.5 bg-slate-950 border border-slate-800 rounded text-xs font-mono text-slate-300 focus:outline-none focus:border-cyan-500"
            >
              <option value="">All Provenance Levels</option>
              <option value="OBSERVED">OBSERVED (Runtime Grounded)</option>
              <option value="INFERRED">INFERRED (Schema/Lineage)</option>
              <option value="HYPOTHETICAL">HYPOTHETICAL (Validation Required)</option>
              <option value="UNKNOWN">UNKNOWN</option>
            </select>
          </div>

          <div>
            <select
              value={selectedReviewStatus}
              onChange={(e) => setSelectedReviewStatus(e.target.value)}
              className="w-full px-3 py-1.5 bg-slate-950 border border-slate-800 rounded text-xs font-mono text-slate-300 focus:outline-none focus:border-cyan-500"
            >
              <option value="">All Review Statuses</option>
              <option value="PENDING_REVIEW">Pending Review</option>
              <option value="ACCEPTED">Accepted</option>
              <option value="REJECTED">Rejected</option>
            </select>
          </div>
        </div>
      </div>

      {/* Scenarios Content List */}
      {isLoadingApps || (isLoadingScenarios && scenarios.length === 0) ? (
        <div className="py-24 flex justify-center">
          <LoadingSpinner label="Loading business logic security scenarios..." />
        </div>
      ) : !selectedAppId ? (
        <EmptyState
          icon={Layers}
          title="No Application Selected"
          description="Select an application to evaluate and generate business logic security scenarios."
        />
      ) : scenarios.length === 0 ? (
        <EmptyState
          icon={Workflow}
          title="No Business Logic Scenarios Generated"
          description={
            isAuditor
              ? "No business logic scenarios currently exist for this application."
              : "Generate business logic attack scenarios based on discovered workflows, order state machines, and endpoint parameters."
          }
          action={
            !isAuditor ? (
              <button
                onClick={handleGenerate}
                disabled={isGenerating}
                className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-mono font-bold text-xs flex items-center gap-2 transition-colors"
              >
                <Zap className="w-4 h-4" />
                Generate Scenarios
              </button>
            ) : undefined
          }
        />
      ) : filteredScenarios.length === 0 ? (
        <div className="bg-phantom-900 border border-slate-800 rounded-lg p-12 text-center text-xs font-mono text-slate-400">
          No scenarios match your active filter criteria. Try resetting category or search filters.
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {filteredScenarios.map((sc) => {
            const provCfg = PROVENANCE_BADGES[sc.provenance] || PROVENANCE_BADGES.INFERRED;

            return (
              <div
                key={sc.scenario_id}
                className="bg-phantom-900 border border-slate-800 hover:border-slate-700 rounded-lg p-5 flex flex-col justify-between transition-all shadow-sm space-y-4"
              >
                <div>
                  {/* Top badges */}
                  <div className="flex items-center justify-between gap-2 mb-2 flex-wrap">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-800 text-slate-300 border border-slate-700">
                        {sc.category.replace(/_/g, " ")}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${provCfg.bg} ${provCfg.text} ${provCfg.border}`}
                      >
                        {sc.provenance}
                      </span>
                    </div>

                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                        sc.review_status === "ACCEPTED"
                          ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/30"
                          : sc.review_status === "REJECTED"
                          ? "bg-rose-500/10 text-rose-400 border-rose-500/30"
                          : "bg-amber-500/10 text-amber-400 border-amber-500/30"
                      }`}
                    >
                      {sc.review_status}
                    </span>
                  </div>

                  {/* Title & Description */}
                  <h3 className="text-sm font-bold text-slate-100 mb-1">{sc.name}</h3>
                  <p className="text-xs text-slate-400 line-clamp-2 leading-relaxed mb-3">
                    {sc.description}
                  </p>

                  {/* Target Endpoint */}
                  <div className="text-[11px] font-mono text-cyan-300 bg-slate-950 p-2 rounded border border-slate-800 mb-3 truncate">
                    <span className="text-slate-500 mr-1.5">{sc.target_http_method}</span>
                    {sc.target_endpoint_path}
                  </div>

                  {/* Evaluated Rule Statement Quote */}
                  <blockquote className="p-2.5 rounded bg-slate-950/60 border-l-2 border-cyan-500 text-[11px] font-mono text-slate-300 line-clamp-2">
                    "{sc.business_rule.rule_statement}"
                  </blockquote>
                </div>

                {/* Footer Controls */}
                <div className="pt-3 border-t border-slate-800/80 flex items-center justify-between gap-3 text-xs">
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] font-mono text-slate-500">Confidence:</span>
                    <span className="font-mono font-bold text-cyan-400 text-xs">
                      {Math.round(sc.confidence_score * 100)}%
                    </span>
                  </div>

                  <button
                    onClick={() => setInspectingScenario(sc)}
                    className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono font-medium flex items-center gap-1.5 transition-colors"
                  >
                    Inspect Scenario
                    <ArrowRight className="w-3.5 h-3.5 text-cyan-400" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Inspect Scenario Modal */}
      {inspectingScenario && (
        <ScenarioDetailModal
          scenario={inspectingScenario}
          onClose={() => setInspectingScenario(null)}
          onUpdateReview={handleUpdateReview}
        />
      )}
    </div>
  );
};
