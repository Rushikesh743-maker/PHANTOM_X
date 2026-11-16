import React from "react";
import { Zap, ShieldCheck, AlertCircle, ArrowRight, CornerDownRight, ExternalLink } from "lucide-react";
import { ChokePointItem, ChokePointReport } from "../../types";
import { PROVENANCE_CONFIG } from "./AttackChainGraphView";

interface ChokePointPanelProps {
  report: ChokePointReport | null;
  isLoading?: boolean;
  onSelectChokePointNode?: (nodeId: string) => void;
}

export const ChokePointPanel: React.FC<ChokePointPanelProps> = ({
  report,
  isLoading,
  onSelectChokePointNode,
}) => {
  if (isLoading) {
    return (
      <div className="bg-phantom-900 border border-slate-800 rounded-lg p-5">
        <div className="flex items-center gap-2 mb-3">
          <Zap className="w-4 h-4 text-amber-400 animate-pulse" />
          <h3 className="text-sm font-semibold text-slate-200">Choke-Point Analysis</h3>
        </div>
        <div className="flex items-center justify-center py-8 text-xs font-mono text-slate-400">
          Calculating articulation points and severed path topology...
        </div>
      </div>
    );
  }

  if (!report || report.choke_points.length === 0) {
    return (
      <div className="bg-phantom-900 border border-slate-800 rounded-lg p-5">
        <div className="flex items-center gap-2 mb-2">
          <Zap className="w-4 h-4 text-amber-400" />
          <h3 className="text-sm font-semibold text-slate-200">Choke-Point Bottleneck Analysis</h3>
        </div>
        <div className="py-6 text-center text-xs text-slate-500 font-mono">
          No critical articulation points identified for this chain topology.
          Remediating any single constituent node does not independently sever multiple trajectories.
        </div>
      </div>
    );
  }

  return (
    <div className="bg-phantom-900 border border-slate-800 rounded-lg p-5 space-y-4">
      <div className="flex items-center justify-between border-b border-slate-800 pb-3">
        <div className="flex items-center gap-2">
          <div className="p-1.5 rounded bg-amber-500/10 border border-amber-500/30">
            <Zap className="w-4 h-4 text-amber-400" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-slate-200">Pivotal Choke Points</h3>
            <p className="text-xs text-slate-400">
              Deterministic articulation vertices whose remediation disconnects multiple exploit paths.
            </p>
          </div>
        </div>
        <span className="px-2.5 py-1 rounded text-xs font-mono font-bold bg-amber-500/10 text-amber-400 border border-amber-500/30">
          {report.total_choke_points} BOTTLENECK{report.total_choke_points > 1 ? "S" : ""} IDENTIFIED
        </span>
      </div>

      <div className="space-y-3">
        {report.choke_points.map((cp, idx) => {
          const provCfg = PROVENANCE_CONFIG[cp.provenance] || PROVENANCE_CONFIG.INFERRED;

          return (
            <div
              key={cp.node_id || idx}
              className="p-3.5 rounded-lg bg-slate-950/80 border border-slate-800 hover:border-slate-700 transition-colors"
            >
              <div className="flex items-start justify-between gap-2 mb-2">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40">
                    SEVERS {cp.severed_paths_count} {cp.severed_paths_count === 1 ? "PATH" : "PATHS"}
                  </span>
                  <span
                    className={`px-1.5 py-0.5 rounded text-[10px] font-mono font-bold border ${provCfg.bgBadge} ${provCfg.textBadge} ${provCfg.borderBadge}`}
                  >
                    {cp.provenance}
                  </span>
                  <span className="text-[10px] font-mono uppercase text-slate-400">
                    {cp.step_type}
                  </span>
                </div>

                <div className="text-right">
                  <span className="text-xs font-mono font-bold text-amber-400">
                    Impact Score: {cp.impact_score.toFixed(1)}/100
                  </span>
                </div>
              </div>

              <div className="flex items-baseline justify-between gap-3 mb-1.5">
                <div className="text-xs font-semibold text-slate-100">
                  {cp.label}
                </div>
                {onSelectChokePointNode && (
                  <button
                    onClick={() => onSelectChokePointNode(cp.node_id)}
                    className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 flex items-center gap-1 shrink-0"
                  >
                    Locate in Graph
                    <ArrowRight className="w-3 h-3" />
                  </button>
                )}
              </div>

              {cp.endpoint && (
                <div className="text-[11px] font-mono text-cyan-300 bg-slate-900/90 px-2 py-1 rounded border border-slate-800 mb-2">
                  {cp.endpoint}
                </div>
              )}

              <div className="p-2.5 rounded bg-emerald-500/5 border border-emerald-500/20 text-xs">
                <div className="flex items-center gap-1.5 text-emerald-400 font-mono font-semibold text-[11px] mb-1">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  Recommended Targeted Remediation:
                </div>
                <p className="text-slate-300 text-[11px] leading-relaxed">
                  {cp.recommendation}
                </p>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
