import React from "react";
import {
  X,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Flame,
  CheckCircle,
  HelpCircle,
  ArrowRight,
  TrendingUp,
  TrendingDown,
  GitFork,
  FileText,
  Lightbulb,
  ExternalLink,
  Layers,
} from "lucide-react";
import {
  VulnerabilityRiskAssessment,
  RiskLevel,
  RemediationPriority,
  ContributingFactor,
  RiskFactorType,
} from "../../types";

interface RiskAssessmentDetailModalProps {
  assessment: VulnerabilityRiskAssessment | null;
  onClose: () => void;
}

export const RISK_LEVEL_CONFIG: Record<
  RiskLevel,
  { label: string; bg: string; text: string; border: string; barColor: string }
> = {
  CRITICAL: {
    label: "CRITICAL",
    bg: "bg-rose-500/15",
    text: "text-rose-400",
    border: "border-rose-500/40",
    barColor: "bg-rose-500",
  },
  HIGH: {
    label: "HIGH",
    bg: "bg-orange-500/15",
    text: "text-orange-400",
    border: "border-orange-500/40",
    barColor: "bg-orange-500",
  },
  MEDIUM: {
    label: "MEDIUM",
    bg: "bg-amber-500/15",
    text: "text-amber-400",
    border: "border-amber-500/40",
    barColor: "bg-amber-500",
  },
  LOW: {
    label: "LOW",
    bg: "bg-blue-500/15",
    text: "text-blue-400",
    border: "border-blue-500/40",
    barColor: "bg-blue-500",
  },
  INFORMATIONAL: {
    label: "INFORMATIONAL",
    bg: "bg-slate-500/15",
    text: "text-slate-400",
    border: "border-slate-500/40",
    barColor: "bg-slate-400",
  },
  UNKNOWN: {
    label: "UNKNOWN",
    bg: "bg-purple-500/15",
    text: "text-purple-400",
    border: "border-purple-500/40",
    barColor: "bg-purple-400",
  },
};

export const PRIORITY_CONFIG: Record<
  RemediationPriority,
  { label: string; badge: string; desc: string }
> = {
  P0_IMMEDIATE: {
    label: "P0 - Immediate Action",
    badge: "bg-rose-500/20 text-rose-300 border-rose-500/50 animate-pulse",
    desc: "Critical vulnerability or attack-chain choke point requiring immediate hotfix.",
  },
  P1_HIGH: {
    label: "P1 - High Priority",
    badge: "bg-orange-500/20 text-orange-300 border-orange-500/50",
    desc: "Severe vulnerability targeting sprint backlog (SLA: 7 days).",
  },
  P2_MEDIUM: {
    label: "P2 - Medium Priority",
    badge: "bg-amber-500/20 text-amber-300 border-amber-500/50",
    desc: "Moderate risk item for next scheduled sprint (SLA: 30 days).",
  },
  P3_LOW: {
    label: "P3 - Low / Scheduled",
    badge: "bg-blue-500/20 text-blue-300 border-blue-500/50",
    desc: "Low-impact or defense-in-depth finding handled during routine maintenance.",
  },
};

export const RiskAssessmentDetailModal: React.FC<RiskAssessmentDetailModalProps> = ({
  assessment,
  onClose,
}) => {
  if (!assessment) return null;

  const levelCfg =
    RISK_LEVEL_CONFIG[assessment.risk_level] || RISK_LEVEL_CONFIG.UNKNOWN;
  const prioCfg =
    PRIORITY_CONFIG[assessment.remediation_priority] || PRIORITY_CONFIG.P3_LOW;

  const positiveFactors = assessment.contributing_factors.filter(
    (f) => f.factor_type === "POSITIVE_RISK"
  );
  const mitigatingFactors = assessment.contributing_factors.filter(
    (f) => f.factor_type === "MITIGATING"
  );
  const uncertaintyFactors = assessment.contributing_factors.filter(
    (f) => f.factor_type === "UNCERTAINTY"
  );

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
      <div className="relative w-full max-w-4xl max-h-[92vh] flex flex-col bg-slate-900 border border-slate-800 rounded-xl shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="flex items-start justify-between p-6 border-b border-slate-800/80 bg-slate-950/70">
          <div className="space-y-1.5 max-w-2xl">
            <div className="flex items-center gap-2 flex-wrap">
              <span
                className={`px-2.5 py-0.5 rounded text-xs font-mono font-bold border ${levelCfg.bg} ${levelCfg.text} ${levelCfg.border}`}
              >
                {levelCfg.label} RISK ({assessment.risk_score}/100)
              </span>
              <span
                className={`px-2.5 py-0.5 rounded text-xs font-mono font-semibold border ${prioCfg.badge}`}
              >
                {prioCfg.label}
              </span>
              {assessment.attack_chain_context.is_choke_point && (
                <span className="px-2.5 py-0.5 rounded text-xs font-mono font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40 flex items-center gap-1">
                  <GitFork className="w-3.5 h-3.5" /> CHOKE POINT (
                  {assessment.attack_chain_context.severed_paths_count} severed)
                </span>
              )}
            </div>

            <h2 className="text-lg font-bold text-slate-100 leading-snug">
              {assessment.vulnerability_title}
            </h2>

            <div className="flex items-center gap-3 text-xs font-mono text-slate-400">
              <span className="text-cyan-400 font-bold bg-slate-800/80 px-2 py-0.5 rounded">
                {assessment.http_method} {assessment.endpoint_path}
              </span>
              {assessment.cwe_id && (
                <span className="text-slate-400">CWE: {assessment.cwe_id}</span>
              )}
              {assessment.cvss_score !== undefined && assessment.cvss_score !== null && (
                <span className="text-slate-400">CVSS: {assessment.cvss_score}</span>
              )}
            </div>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 rounded-lg bg-slate-800/60 hover:bg-slate-800 text-slate-400 hover:text-slate-200 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Scrollable Body */}
        <div className="p-6 space-y-6 overflow-y-auto flex-1 text-xs">
          {/* Choke Point Highlight Alert */}
          {assessment.attack_chain_context.is_choke_point && (
            <div className="p-4 rounded-lg bg-amber-500/10 border border-amber-500/30 flex items-start gap-3">
              <GitFork className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
              <div className="space-y-1">
                <div className="text-sm font-bold text-amber-300 font-mono">
                  CRITICAL ATTACK-CHAIN BOTTLENECK IDENTIFIED
                </div>
                <p className="text-slate-300 leading-relaxed font-sans text-xs">
                  This vulnerability serves as a vital choke point in synthesized exploit chain{" "}
                  <span className="font-mono text-amber-200 font-semibold">
                    "{assessment.attack_chain_context.chain_title || "Multi-Step Exploit"}"
                  </span>
                  . Remediating this bottleneck permanently severs{" "}
                  <span className="font-mono text-amber-200 font-bold">
                    {assessment.attack_chain_context.severed_paths_count}
                  </span>{" "}
                  interconnected attack trajectories.
                </p>
              </div>
            </div>
          )}

          {/* 6 Dimensions Breakdown */}
          <div className="space-y-3 p-4 rounded-xl bg-slate-950/70 border border-slate-800">
            <div className="flex items-center justify-between">
              <span className="font-mono font-bold text-slate-300 uppercase tracking-wider text-[11px] flex items-center gap-1.5">
                <Layers className="w-3.5 h-3.5 text-cyan-400" /> Multi-Dimensional Score Breakdown
              </span>
              <span className="text-[10px] font-mono text-slate-400">
                Formula: Weighted Composite (Model v{assessment.scoring_model_version})
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
              {/* Dim 1: Severity */}
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5">
                <div className="flex items-center justify-between font-mono">
                  <span className="text-slate-400">Severity (25% weight)</span>
                  <span className="font-bold text-slate-200">
                    {assessment.dimension_breakdown.severity_score}/100
                  </span>
                </div>
                <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-rose-500 rounded-full transition-all duration-300"
                    style={{ width: `${assessment.dimension_breakdown.severity_score}%` }}
                  />
                </div>
              </div>

              {/* Dim 2: Exploitability */}
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5">
                <div className="flex items-center justify-between font-mono">
                  <span className="text-slate-400">Exploitability (20% weight)</span>
                  <span className="font-bold text-slate-200">
                    {assessment.dimension_breakdown.exploitability_score}/100
                  </span>
                </div>
                <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-orange-500 rounded-full transition-all duration-300"
                    style={{ width: `${assessment.dimension_breakdown.exploitability_score}%` }}
                  />
                </div>
              </div>

              {/* Dim 3: Business Impact */}
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5">
                <div className="flex items-center justify-between font-mono">
                  <span className="text-slate-400">Business Impact (20% weight)</span>
                  <span className="font-bold text-slate-200">
                    {assessment.dimension_breakdown.business_impact_score}/100
                  </span>
                </div>
                <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-amber-500 rounded-full transition-all duration-300"
                    style={{ width: `${assessment.dimension_breakdown.business_impact_score}%` }}
                  />
                </div>
              </div>

              {/* Dim 4: Application Exposure */}
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5">
                <div className="flex items-center justify-between font-mono">
                  <span className="text-slate-400">Exposure (15% weight)</span>
                  <span className="font-bold text-slate-200">
                    {assessment.dimension_breakdown.exposure_score}/100
                  </span>
                </div>
                <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-blue-500 rounded-full transition-all duration-300"
                    style={{ width: `${assessment.dimension_breakdown.exposure_score}%` }}
                  />
                </div>
              </div>

              {/* Dim 5: Evidence Confidence */}
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5">
                <div className="flex items-center justify-between font-mono">
                  <span className="text-slate-400">Confidence (10% weight)</span>
                  <span className="font-bold text-slate-200">
                    {assessment.dimension_breakdown.confidence_score}/100
                  </span>
                </div>
                <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-cyan-500 rounded-full transition-all duration-300"
                    style={{ width: `${assessment.dimension_breakdown.confidence_score}%` }}
                  />
                </div>
              </div>

              {/* Dim 6: Attack-Chain Context */}
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5">
                <div className="flex items-center justify-between font-mono">
                  <span className="text-slate-400">Attack Chain (10% weight)</span>
                  <span className="font-bold text-slate-200">
                    {assessment.dimension_breakdown.attack_chain_score}/100
                  </span>
                </div>
                <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-purple-500 rounded-full transition-all duration-300"
                    style={{ width: `${assessment.dimension_breakdown.attack_chain_score}%` }}
                  />
                </div>
              </div>
            </div>
          </div>

          {/* Contributing Factors: Positive & Mitigating */}
          <div className="space-y-4">
            <h3 className="font-mono font-bold text-slate-300 uppercase tracking-wider text-[11px]">
              Evidence-Grounded Contributing Factors
            </h3>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {/* Positive Risk Factors */}
              <div className="p-4 rounded-lg bg-rose-500/5 border border-rose-500/20 space-y-2.5">
                <div className="flex items-center gap-1.5 font-mono font-bold text-rose-400 text-xs">
                  <TrendingUp className="w-4 h-4" /> Risk-Elevating Factors (+Δ)
                </div>
                {positiveFactors.length === 0 ? (
                  <p className="text-slate-500 italic text-[11px]">No specific elevated risk multipliers recorded.</p>
                ) : (
                  <div className="space-y-2">
                    {positiveFactors.map((f, idx) => (
                      <div
                        key={idx}
                        className="p-2.5 rounded bg-slate-950/80 border border-slate-800 text-[11px] space-y-1"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-bold text-rose-300 font-mono">{f.name}</span>
                          <span className="font-mono font-bold text-rose-400 bg-rose-500/10 px-1.5 py-0.5 rounded text-[10px]">
                            +{f.score_delta}
                          </span>
                        </div>
                        <p className="text-slate-400 text-[11px] leading-relaxed">{f.description}</p>
                        {f.evidence_reference && (
                          <div className="text-[10px] font-mono text-cyan-400/80 flex items-center gap-1">
                            Ref: {f.evidence_reference}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Mitigating Factors */}
              <div className="p-4 rounded-lg bg-emerald-500/5 border border-emerald-500/20 space-y-2.5">
                <div className="flex items-center gap-1.5 font-mono font-bold text-emerald-400 text-xs">
                  <TrendingDown className="w-4 h-4" /> Mitigating Factors (-Δ)
                </div>
                {mitigatingFactors.length === 0 ? (
                  <p className="text-slate-500 italic text-[11px]">No mitigating environmental safeguards observed.</p>
                ) : (
                  <div className="space-y-2">
                    {mitigatingFactors.map((f, idx) => (
                      <div
                        key={idx}
                        className="p-2.5 rounded bg-slate-950/80 border border-slate-800 text-[11px] space-y-1"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-bold text-emerald-300 font-mono">{f.name}</span>
                          <span className="font-mono font-bold text-emerald-400 bg-emerald-500/10 px-1.5 py-0.5 rounded text-[10px]">
                            {f.score_delta}
                          </span>
                        </div>
                        <p className="text-slate-400 text-[11px] leading-relaxed">{f.description}</p>
                        {f.evidence_reference && (
                          <div className="text-[10px] font-mono text-cyan-400/80 flex items-center gap-1">
                            Ref: {f.evidence_reference}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Missing Information & Uncertainties */}
          {assessment.missing_information_factors.length > 0 && (
            <div className="p-4 rounded-lg bg-amber-500/10 border border-amber-500/30 space-y-2">
              <div className="flex items-center gap-2 font-mono font-bold text-amber-400 text-xs">
                <HelpCircle className="w-4 h-4" /> Missing Evidence & Uncertainty Notices
              </div>
              <p className="text-slate-300 text-[11px]">
                The following context was unobserved or missing. Per safety policy, missing evidence is not treated as safe and increases assessment uncertainty:
              </p>
              <ul className="list-disc list-inside space-y-1 text-slate-400 font-mono text-[11px]">
                {assessment.missing_information_factors.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
          )}

          {/* Actionable Remediation Guidance */}
          <div className="p-4 rounded-xl bg-slate-950/90 border border-slate-800 space-y-2">
            <div className="flex items-center gap-2 font-mono font-bold text-cyan-400 text-xs uppercase tracking-wider">
              <Lightbulb className="w-4 h-4 text-cyan-400" /> Actionable Remediation Recommendation
            </div>
            <p className="text-slate-200 font-mono text-xs leading-relaxed bg-slate-900 p-3 rounded-lg border border-slate-800">
              {assessment.remediation_recommendation}
            </p>
          </div>
        </div>

        {/* Footer */}
        <div className="p-4 border-t border-slate-800/80 bg-slate-950/80 flex items-center justify-between text-xs font-mono text-slate-500">
          <span>Assessed at: {new Date(assessment.assessed_at).toLocaleString()}</span>
          <button
            onClick={onClose}
            className="px-4 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 transition-colors font-sans font-medium text-xs"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
