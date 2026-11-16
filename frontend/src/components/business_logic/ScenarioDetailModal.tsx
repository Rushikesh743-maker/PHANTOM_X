import React, { useState } from "react";
import {
  X,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  ArrowRight,
  CheckCircle,
  XCircle,
  Clock,
  ExternalLink,
  HelpCircle,
  FileText,
  UserCheck,
} from "lucide-react";
import {
  BusinessLogicScenario,
  ScenarioReviewStatus,
  EvidenceProvenanceType,
} from "../../types";
import { useAuthStore } from "../../stores/authStore";

interface ScenarioDetailModalProps {
  scenario: BusinessLogicScenario | null;
  onClose: () => void;
  onUpdateReview: (
    scenarioId: string,
    status: ScenarioReviewStatus,
    notes?: string
  ) => Promise<void>;
}

export const PROVENANCE_BADGES: Record<
  EvidenceProvenanceType,
  { label: string; bg: string; text: string; border: string; desc: string }
> = {
  OBSERVED: {
    label: "OBSERVED",
    bg: "bg-cyan-500/10",
    text: "text-cyan-400",
    border: "border-cyan-500/30",
    desc: "Directly grounded in recorded workflows or runtime traffic",
  },
  INFERRED: {
    label: "INFERRED",
    bg: "bg-purple-500/10",
    text: "text-purple-400",
    border: "border-purple-500/30",
    desc: "Derived from endpoint specifications, schemas, or lineage graphs",
  },
  HYPOTHETICAL: {
    label: "HYPOTHETICAL",
    bg: "bg-amber-500/10",
    text: "text-amber-400",
    border: "border-amber-500/30",
    desc: "Plausible business rule anomaly requiring empirical validation",
  },
  UNKNOWN: {
    label: "UNKNOWN",
    bg: "bg-slate-500/10",
    text: "text-slate-400",
    border: "border-slate-500/30",
    desc: "Insufficient evidence to establish rule certainty",
  },
};

export const ScenarioDetailModal: React.FC<ScenarioDetailModalProps> = ({
  scenario,
  onClose,
  onUpdateReview,
}) => {
  const { userRole } = useAuthStore();
  const isAuditor = userRole === "AUDITOR";

  const [notes, setNotes] = useState(scenario?.review_notes || "");
  const [isUpdating, setIsUpdating] = useState(false);

  if (!scenario) return null;

  const prov = PROVENANCE_BADGES[scenario.provenance] || PROVENANCE_BADGES.INFERRED;

  const handleReviewAction = async (newStatus: ScenarioReviewStatus) => {
    if (isAuditor || isUpdating) return;
    try {
      setIsUpdating(true);
      await onUpdateReview(scenario.scenario_id, newStatus, notes);
    } finally {
      setIsUpdating(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm overflow-y-auto">
      <div className="bg-phantom-900 border border-slate-800 rounded-xl w-full max-w-4xl max-h-[90vh] flex flex-col shadow-2xl overflow-hidden my-auto">
        {/* Header */}
        <div className="p-5 border-b border-slate-800 flex items-start justify-between gap-4 bg-phantom-950/50">
          <div>
            <div className="flex items-center gap-2 mb-1.5 flex-wrap">
              <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-800 text-cyan-400 border border-slate-700">
                {scenario.scenario_id}
              </span>
              <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-slate-800/80 text-slate-300 border border-slate-700">
                {scenario.category.replace(/_/g, " ")}
              </span>
              <span
                className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${prov.bg} ${prov.text} ${prov.border}`}
              >
                {scenario.provenance}
              </span>
              <span className="px-2 py-0.5 rounded text-[10px] font-mono text-slate-400 bg-slate-900 border border-slate-800">
                {scenario.safety_classification}
              </span>
            </div>
            <h2 className="text-base font-bold text-slate-100">{scenario.name}</h2>
            <p className="text-xs text-slate-400 mt-0.5">{scenario.description}</p>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 rounded-lg bg-slate-800/60 hover:bg-slate-800 text-slate-400 hover:text-slate-200 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Scrollable Content Body */}
        <div className="p-6 space-y-5 overflow-y-auto flex-1">
          {/* 1. Evaluated Business Rule */}
          <div className="p-4 rounded-lg bg-slate-950/90 border border-slate-800 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-mono font-bold text-cyan-400 flex items-center gap-1.5 uppercase text-[11px]">
                <FileText className="w-3.5 h-3.5" /> Evaluated Business Rule: {scenario.business_rule.rule_name}
              </span>
              <span className="text-[10px] font-mono text-slate-400 bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                {scenario.business_rule.invariant_type}
              </span>
            </div>
            <blockquote className="p-3 rounded bg-cyan-950/20 border-l-2 border-cyan-400 text-xs font-mono text-cyan-200 leading-relaxed">
              "{scenario.business_rule.rule_statement}"
            </blockquote>
            <div className="text-[10px] font-mono text-slate-500">
              Context Source: {scenario.business_rule.context_source}
            </div>
          </div>

          {/* 2. Target Endpoint & Workflow Reference */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
            <div className="p-3 rounded-lg bg-slate-950/60 border border-slate-800">
              <span className="text-[10px] uppercase text-slate-500 block mb-1">
                Target Endpoint:
              </span>
              <div className="text-cyan-300 font-bold bg-slate-900 p-2 rounded border border-slate-800 break-all">
                <span className="text-slate-400 mr-1.5">{scenario.target_http_method}</span>
                {scenario.target_endpoint_path}
              </div>
            </div>

            <div className="p-3 rounded-lg bg-slate-950/60 border border-slate-800">
              <span className="text-[10px] uppercase text-slate-500 block mb-1">
                Associated Workflow:
              </span>
              <div className="text-slate-300 bg-slate-900 p-2 rounded border border-slate-800">
                {scenario.workflow_name ? (
                  <span>{scenario.workflow_name}</span>
                ) : (
                  <span className="text-slate-500 italic">Discovered from Endpoint Topology</span>
                )}
              </div>
            </div>
          </div>

          {/* 3. Dual-Step Strategy: Baseline vs Negative Violating Request */}
          <div className="space-y-3">
            <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider font-mono">
              Scenario Execution Strategy
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {/* Positive Step */}
              <div className="p-3.5 rounded-lg bg-emerald-500/5 border border-emerald-500/20 space-y-2">
                <div className="flex items-center gap-1.5 text-xs font-bold font-mono text-emerald-400">
                  <CheckCircle className="w-3.5 h-3.5" /> Step 1: Valid Baseline Request
                </div>
                <div className="text-xs font-mono text-slate-300 bg-slate-950 p-2 rounded border border-slate-800/80">
                  {scenario.positive_baseline_step.http_method} {scenario.positive_baseline_step.endpoint_path}
                </div>
                {scenario.positive_baseline_step.payload_modifications && (
                  <pre className="text-[11px] font-mono text-slate-400 bg-slate-950/90 p-2 rounded border border-slate-800/60 overflow-x-auto">
                    {JSON.stringify(scenario.positive_baseline_step.payload_modifications, null, 2)}
                  </pre>
                )}
                <div className="text-[11px] text-emerald-300 font-mono">
                  Expected: {scenario.positive_baseline_step.expected_behavior}
                </div>
              </div>

              {/* Negative Step */}
              <div className="p-3.5 rounded-lg bg-rose-500/5 border border-rose-500/20 space-y-2">
                <div className="flex items-center gap-1.5 text-xs font-bold font-mono text-rose-400">
                  <XCircle className="w-3.5 h-3.5" /> Step 2: Negative Violating Request
                </div>
                <div className="text-xs font-mono text-slate-300 bg-slate-950 p-2 rounded border border-slate-800/80">
                  {scenario.negative_test_step.http_method} {scenario.negative_test_step.endpoint_path}
                </div>
                {scenario.negative_test_step.payload_modifications && (
                  <pre className="text-[11px] font-mono text-slate-400 bg-slate-950/90 p-2 rounded border border-slate-800/60 overflow-x-auto">
                    {JSON.stringify(scenario.negative_test_step.payload_modifications, null, 2)}
                  </pre>
                )}
                <div className="text-[11px] text-rose-300 font-mono">
                  Expected Rejection: {scenario.negative_test_step.expected_behavior}
                </div>
              </div>
            </div>
          </div>

          {/* 4. Supporting Evidence & Confidence */}
          <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-mono font-semibold text-slate-400 uppercase text-[11px]">
                Supporting Rationale & Evidence Quality:
              </span>
              <span className="font-mono font-bold text-cyan-400">
                Confidence: {Math.round(scenario.confidence_score * 100)}%
              </span>
            </div>
            <p className="text-slate-300 leading-relaxed font-sans">{scenario.rationale}</p>

            {scenario.supporting_evidence && scenario.supporting_evidence.length > 0 && (
              <div className="pt-2">
                <span className="text-[10px] font-mono uppercase text-slate-500 block mb-1">
                  Correlated Records:
                </span>
                <div className="flex flex-wrap gap-2">
                  {scenario.supporting_evidence.map((ev, i) => (
                    <span
                      key={i}
                      className="px-2 py-0.5 rounded text-[11px] font-mono bg-slate-900 border border-slate-800 text-slate-300"
                    >
                      {ev.source}: {ev.path || ev.workflow_name || ev.endpoint_id || "Persisted Record"}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {scenario.requires_human_review && (
              <div className="p-2.5 rounded bg-amber-500/10 border border-amber-500/30 text-amber-300 text-[11px] flex items-center gap-2 mt-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>
                  Requires Human Review: This business rule is inferred from naming patterns or general invariants rather than an explicitly confirmed specification.
                </span>
              </div>
            )}
          </div>

          {/* 5. Review Notes & Status */}
          <div className="space-y-2 border-t border-slate-800 pt-4">
            <label className="block text-xs font-mono uppercase text-slate-400 font-semibold">
              Human Review Notes:
            </label>
            <textarea
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              disabled={isAuditor || isUpdating}
              placeholder={isAuditor ? "Auditor view (read-only)" : "Enter verification notes or justification for accepting/rejecting this scenario..."}
              className="w-full h-20 px-3 py-2 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500 placeholder-slate-600 resize-none disabled:opacity-60"
            />
          </div>
        </div>

        {/* Footer Actions */}
        <div className="p-4 border-t border-slate-800 bg-phantom-950/70 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2 text-xs font-mono">
            <span className="text-slate-500">Current Status:</span>
            <span
              className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                scenario.review_status === "ACCEPTED"
                  ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/30"
                  : scenario.review_status === "REJECTED"
                  ? "bg-rose-500/10 text-rose-400 border-rose-500/30"
                  : "bg-amber-500/10 text-amber-400 border-amber-500/30"
              }`}
            >
              {scenario.review_status}
            </span>
          </div>

          <div className="flex items-center gap-2">
            {!isAuditor ? (
              <>
                <button
                  onClick={() => handleReviewAction("REJECTED")}
                  disabled={isUpdating}
                  className="px-3 py-1.5 rounded bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-400 text-xs font-mono font-semibold transition-colors disabled:opacity-50"
                >
                  Reject Scenario
                </button>
                <button
                  onClick={() => handleReviewAction("PENDING_REVIEW")}
                  disabled={isUpdating}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono transition-colors disabled:opacity-50"
                >
                  Mark Pending
                </button>
                <button
                  onClick={() => handleReviewAction("ACCEPTED")}
                  disabled={isUpdating}
                  className="px-4 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-slate-950 text-xs font-mono font-bold transition-colors disabled:opacity-50 shadow-md shadow-emerald-950/40"
                >
                  Accept Scenario
                </button>
              </>
            ) : (
              <span className="text-xs font-mono text-slate-500 italic">
                Auditor Role: Read-Only
              </span>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
