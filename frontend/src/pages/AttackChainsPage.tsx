import React, { useState, useEffect, useCallback } from "react";
import {
  GitFork,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Zap,
  Layers,
  ArrowRight,
  Filter,
  RefreshCw,
  ExternalLink,
  X,
  Info,
} from "lucide-react";
import { PageHeader } from "../components/common/PageHeader";
import { SeverityBadge } from "../components/common/Badge";
import { LoadingSpinner } from "../components/common/LoadingSpinner";
import { EmptyState } from "../components/common/EmptyState";
import { api } from "../services/api";
import {
  ApplicationResponse,
  AttackChainResponse,
  AttackChainNode,
  AttackChainEdge,
  ChokePointReport,
  ProvenanceType,
} from "../types";
import { useAuthStore } from "../stores/authStore";
import {
  AttackChainGraphView,
  PROVENANCE_CONFIG,
} from "../components/attack-chains/AttackChainGraphView";
import { ChokePointPanel } from "../components/attack-chains/ChokePointPanel";

export const AttackChainsPage: React.FC = () => {
  const { userRole } = useAuthStore();
  const isAuditor = userRole === "AUDITOR";

  // Application selection
  const [applications, setApplications] = useState<ApplicationResponse[]>([]);
  const [selectedAppId, setSelectedAppId] = useState<string>("");

  // Attack chains state
  const [chains, setChains] = useState<AttackChainResponse[]>([]);
  const [selectedChainId, setSelectedChainId] = useState<string>("");
  const [selectedChain, setSelectedChain] = useState<AttackChainResponse | null>(null);

  // Choke points state
  const [chokePointReport, setChokePointReport] = useState<ChokePointReport | null>(null);
  const [isChokeLoading, setIsChokeLoading] = useState(false);

  // Selected graph elements
  const [selectedNode, setSelectedNode] = useState<AttackChainNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<AttackChainEdge | null>(null);

  // Loading & error states
  const [isLoadingApps, setIsLoadingApps] = useState(true);
  const [isLoadingChains, setIsLoadingChains] = useState(false);
  const [isSynthesizing, setIsSynthesizing] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // 1. Fetch applications on mount
  useEffect(() => {
    const fetchApps = async () => {
      try {
        setIsLoadingApps(true);
        const data = await api.applications.list({ limit: 100 });
        setApplications(data);
        if (data.length > 0) {
          setSelectedAppId(data[0].id);
        }
      } catch (err: any) {
        setErrorMsg("Failed to load application registry.");
      } finally {
        setIsLoadingApps(false);
      }
    };
    fetchApps();
  }, []);

  // 2. Fetch attack chains whenever selectedAppId changes
  const fetchChains = useCallback(async (appId: string) => {
    if (!appId) {
      setChains([]);
      setSelectedChainId("");
      setSelectedChain(null);
      setChokePointReport(null);
      return;
    }

    try {
      setIsLoadingChains(true);
      setErrorMsg(null);
      setSelectedNode(null);
      setSelectedEdge(null);

      const data = await api.attackChains.list({ application_id: appId });
      setChains(data);

      if (data.length > 0) {
        setSelectedChainId(data[0].id);
        setSelectedChain(data[0]);
      } else {
        setSelectedChainId("");
        setSelectedChain(null);
        setChokePointReport(null);
      }
    } catch (err: any) {
      setErrorMsg("Failed to load attack chains for selected application.");
      setChains([]);
      setSelectedChain(null);
    } finally {
      setIsLoadingChains(false);
    }
  }, []);

  useEffect(() => {
    if (selectedAppId) {
      fetchChains(selectedAppId);
    }
  }, [selectedAppId, fetchChains]);

  // 3. Fetch choke points whenever selectedChainId changes
  const fetchChokePoints = useCallback(async (chainId: string) => {
    if (!chainId) {
      setChokePointReport(null);
      return;
    }

    try {
      setIsChokeLoading(true);
      const report = await api.attackChains.getChokePoints(chainId);
      setChokePointReport(report);
    } catch (err) {
      // Graceful fallback if choke points endpoint fails or is empty
      setChokePointReport(null);
    } finally {
      setIsChokeLoading(false);
    }
  }, []);

  useEffect(() => {
    if (selectedChainId) {
      const active = chains.find((c) => c.id === selectedChainId) || null;
      setSelectedChain(active);
      setSelectedNode(null);
      setSelectedEdge(null);
      fetchChokePoints(selectedChainId);
    }
  }, [selectedChainId, chains, fetchChokePoints]);

  // 4. Synthesize attack chains handler
  const handleSynthesize = async () => {
    if (!selectedAppId || isAuditor || isSynthesizing) return;

    try {
      setIsSynthesizing(true);
      setErrorMsg(null);
      const synthesized = await api.attackChains.synthesize({
        application_id: selectedAppId,
        max_chains: 10,
      });

      if (synthesized && synthesized.length > 0) {
        setChains(synthesized);
        setSelectedChainId(synthesized[0].id);
        setSelectedChain(synthesized[0]);
      } else {
        await fetchChains(selectedAppId);
      }
    } catch (err: any) {
      setErrorMsg(
        err.response?.data?.detail || "Chain synthesis failed. Ensure API endpoints and vulnerabilities are present."
      );
    } finally {
      setIsSynthesizing(false);
    }
  };

  // Node highlight / jump from choke point panel
  const handleSelectChokePointNode = (nodeId: string) => {
    if (!selectedChain) return;
    const node = selectedChain.nodes.find((n) => n.id === nodeId);
    if (node) {
      setSelectedNode(node);
      setSelectedEdge(null);
    }
  };

  const chokePointNodeIds = chokePointReport
    ? chokePointReport.choke_points.map((cp) => cp.node_id)
    : selectedChain?.choke_points || [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Attack Chain Intelligence"
        description="Autonomous multi-stage exploit paths synthesized by connecting discrete vulnerabilities, lineage graphs, and observed behaviors."
        badge={
          selectedChain ? (
            selectedChain.is_verified ? (
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded text-xs font-mono font-bold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                CHAIN VERIFIED (100% PROVENANCE)
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded text-xs font-mono font-semibold bg-amber-500/10 text-amber-300 border border-amber-500/30">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                CONSERVATIVE COMPOSITE: UNVERIFIED
              </span>
            )
          ) : (
            <SeverityBadge severity="HIGH" />
          )
        }
      />

      {/* Top Application & Control Selector Bar */}
      <div className="bg-white border border-gray-200 shadow-sm rounded-xl p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <div>
            <label className="block text-xs font-medium text-gray-500 mb-1">
              Target Application:
            </label>
            <select
              value={selectedAppId}
              onChange={(e) => setSelectedAppId(e.target.value)}
              disabled={isLoadingApps || isSynthesizing}
              className="px-3 py-1.5 bg-gray-50 border border-gray-200 rounded-lg text-xs text-gray-800 focus:outline-none focus:ring-2 focus:ring-emerald-500 min-w-[220px]"
            >
              {applications.map((app) => (
                <option key={app.id} value={app.id}>
                  {app.name} ({app.target_url})
                </option>
              ))}
            </select>
          </div>

          {chains.length > 0 && (
            <div>
              <label className="block text-xs font-medium text-gray-500 mb-1">
                Select Attack Chain:
              </label>
              <select
                value={selectedChainId}
                onChange={(e) => setSelectedChainId(e.target.value)}
                disabled={isLoadingChains || isSynthesizing}
                className="px-3 py-1.5 bg-gray-50 border border-gray-200 rounded-lg text-xs text-gray-800 focus:outline-none focus:ring-2 focus:ring-emerald-500 min-w-[280px]"
              >
                {chains.map((chain) => (
                  <option key={chain.id} value={chain.id}>
                    {chain.is_verified ? "✓ [VERIFIED] " : "• "}
                    {chain.title} ({chain.severity})
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={() => fetchChains(selectedAppId)}
            disabled={isLoadingChains || isSynthesizing || !selectedAppId}
            className="px-3 py-1.5 rounded-lg bg-gray-50 hover:bg-gray-100 border border-gray-200 text-xs text-gray-700 flex items-center gap-1.5 transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoadingChains ? "animate-spin" : ""}`} />
            Refresh
          </button>

          {!isAuditor ? (
            <button
              onClick={handleSynthesize}
              disabled={isSynthesizing || isLoadingChains || !selectedAppId}
              className="px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-medium text-xs flex items-center gap-2 transition-colors disabled:opacity-50 shadow-sm"
            >
              <Zap className={`w-3.5 h-3.5 ${isSynthesizing ? "animate-bounce" : ""}`} />
              {isSynthesizing ? "Synthesizing Chains..." : "Synthesize Chains"}
            </button>
          ) : (
            <span className="text-xs text-gray-400 italic px-2 py-1 bg-gray-50 rounded border border-gray-200">
              Auditor Role: Read-Only
            </span>
          )}
        </div>
      </div>

      {errorMsg && (
        <div className="p-3.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs font-mono flex items-center justify-between">
          <span>{errorMsg}</span>
          <button onClick={() => setErrorMsg(null)} className="text-rose-400 hover:text-rose-200">
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Main Content Area */}
      {isLoadingApps || (isLoadingChains && chains.length === 0) ? (
        <div className="py-24 flex justify-center">
          <LoadingSpinner label="Loading attack chain intelligence..." />
        </div>
      ) : !selectedAppId ? (
        <EmptyState
          icon={Layers}
          title="No Application Selected"
          description="Register an application in Feature 1 to synthesize and view multi-stage attack chains."
        />
      ) : chains.length === 0 ? (
        <EmptyState
          icon={GitFork}
          title="No Attack Chains Synthesized"
          description={
            isAuditor
              ? "No attack chains currently exist for this application."
              : "No attack chains have been synthesized yet. Click 'Synthesize Chains' to evaluate multi-stage exploit paths from confirmed vulnerabilities and API topology."
          }
          action={
            !isAuditor ? (
              <button
                onClick={handleSynthesize}
                disabled={isSynthesizing}
                className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-mono font-bold text-xs flex items-center gap-2 transition-colors"
              >
                <Zap className="w-4 h-4" />
                Synthesize Chains
              </button>
            ) : undefined
          }
        />
      ) : selectedChain ? (
        <div className="space-y-6">
          {/* Active Chain Summary Banner */}
          <div className="surface-card p-6">
            <div className="flex flex-wrap items-start justify-between gap-4 mb-3">
              <div>
                <div className="flex items-center gap-2 mb-1.5">
                  <span className="px-2.5 py-0.5 rounded text-[11px] font-mono font-semibold bg-[#F0F3F5] text-[#171A21] border border-[#E7E9EE]">
                    CHAIN ID: {selectedChain.id.slice(0, 8)}
                  </span>
                  <SeverityBadge severity={selectedChain.severity} />
                  {selectedChain.is_verified ? (
                    <span className="px-2.5 py-0.5 rounded text-[11px] font-semibold bg-emerald-50 text-emerald-800 border border-emerald-200">
                      COMPOSITE: VERIFIED
                    </span>
                  ) : (
                    <span className="px-2.5 py-0.5 rounded text-[11px] font-semibold bg-amber-50 text-amber-800 border border-amber-200">
                      COMPOSITE: UNVERIFIED
                    </span>
                  )}
                </div>
                <h2 className="text-base font-bold text-[#171A21]">{selectedChain.title}</h2>
                <p className="text-xs text-[#747D8C] mt-1 max-w-4xl leading-relaxed">{selectedChain.description}</p>
              </div>

              {/* Provenance Badge Breakdown */}
              {selectedChain.provenance_summary && (
                <div className="bg-[#F6F7F9] border border-[#E7E9EE] rounded-xl p-3.5 text-xs">
                  <div className="text-[10px] uppercase text-[#747D8C] mb-1.5 font-semibold">
                    Constituent Provenance:
                  </div>
                  <div className="flex items-center gap-2 flex-wrap">
                    {(Object.keys(PROVENANCE_CONFIG) as ProvenanceType[]).map((prov) => {
                      const count = selectedChain.provenance_summary?.[prov] || 0;
                      const cfg = PROVENANCE_CONFIG[prov];
                      return (
                        <span
                          key={prov}
                          className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${cfg.bgBadge} ${cfg.textBadge} ${cfg.borderBadge}`}
                        >
                          {prov}: {count}
                        </span>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>

            {/* Composite Verification Invariant Alert if unverified */}
            {!selectedChain.is_verified && (
              <div className="mt-3 p-3.5 rounded-xl bg-amber-50 border border-amber-200 text-xs text-amber-900 flex items-start gap-2.5">
                <Info className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
                <div className="leading-relaxed">
                  <span className="font-semibold text-amber-950">
                    Conservative Composite Verification Rule:
                  </span>{" "}
                  An attack chain is marked <span className="font-semibold text-emerald-800">VERIFIED</span> only
                  when every constituent node and connecting edge carries independent empirical proof.
                  Mixed-evidence and inferred stages are preserved with granular badges.
                </div>
              </div>
            )}
          </div>

          {/* Graph View + Detail Side Panel */}
          <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
            <div className="lg:col-span-3">
              <AttackChainGraphView
                nodes={selectedChain.nodes}
                edges={selectedChain.edges}
                chokePointNodeIds={chokePointNodeIds}
                selectedNodeId={selectedNode?.id}
                selectedEdgeId={selectedEdge?.id}
                onSelectNode={setSelectedNode}
                onSelectEdge={setSelectedEdge}
              />
            </div>

            {/* Interactive Detail Drawer */}
            <div className="lg:col-span-1 space-y-4">
              {selectedNode ? (
                <div className="surface-card p-5 space-y-3.5">
                  <div className="flex items-center justify-between border-b border-[#E7E9EE] pb-2.5">
                    <span className="text-[11px] font-bold uppercase text-[#079B73]">
                      Node Details
                    </span>
                    <button
                      onClick={() => setSelectedNode(null)}
                      className="text-[#747D8C] hover:text-[#171A21]"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>

                  <div>
                    <span className="text-[10px] uppercase text-[#747D8C] block mb-0.5">
                      Step Type
                    </span>
                    <div className="text-xs font-semibold text-[#171A21]">
                      {selectedNode.step_type}
                    </div>
                  </div>

                  <div>
                    <span className="text-[10px] uppercase text-[#747D8C] block mb-0.5">
                      Label
                    </span>
                    <div className="text-xs font-semibold text-[#171A21]">
                      {selectedNode.label}
                    </div>
                  </div>

                  {selectedNode.endpoint && (
                    <div>
                      <span className="text-[10px] uppercase text-[#747D8C] block mb-0.5">
                        Endpoint
                      </span>
                      <div className="text-xs font-mono text-[#171A21] bg-[#F6F7F9] p-2 rounded-lg border border-[#E7E9EE] break-all">
                        {selectedNode.endpoint}
                      </div>
                    </div>
                  )}

                  <div className="flex items-center justify-between pt-1">
                    <div>
                      <span className="text-[10px] uppercase text-[#747D8C] block mb-1">
                        Provenance
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${PROVENANCE_CONFIG[selectedNode.provenance]?.bgBadge
                          } ${PROVENANCE_CONFIG[selectedNode.provenance]?.textBadge} ${PROVENANCE_CONFIG[selectedNode.provenance]?.borderBadge
                          }`}
                      >
                        {selectedNode.provenance}
                      </span>
                    </div>

                    <div>
                      <span className="text-[10px] uppercase text-[#747D8C] block mb-1">
                        Severity
                      </span>
                      <SeverityBadge severity={selectedNode.severity} />
                    </div>
                  </div>

                  {chokePointNodeIds.includes(selectedNode.id) && (
                    <div className="p-2.5 rounded-lg bg-amber-50 border border-amber-200 text-xs">
                      <span className="font-bold text-amber-800 text-[11px] flex items-center gap-1">
                        <Zap className="w-3.5 h-3.5" /> Critical Choke Point
                      </span>
                      <p className="text-amber-900 text-[11px] mt-1">
                        Remediating this node breaks multiple exploit paths across this chain.
                      </p>
                    </div>
                  )}

                  {selectedNode.evidence_summary && (
                    <div>
                      <span className="text-[10px] uppercase text-[#747D8C] block mb-1">
                        Evidence / Rationale
                      </span>
                      <p className="text-xs text-[#171A21] bg-[#F6F7F9] p-2.5 rounded-lg border border-[#E7E9EE] leading-relaxed">
                        {selectedNode.evidence_summary}
                      </p>
                    </div>
                  )}

                  {selectedNode.vulnerability_id && (
                    <div className="pt-1">
                      <span className="text-[10px] uppercase text-[#747D8C] block mb-1">
                        Linked Vulnerability
                      </span>
                      <div className="text-[11px] font-mono text-[#171A21] bg-[#F6F7F9] p-2 rounded-lg border border-[#E7E9EE] break-all">
                        ID: {selectedNode.vulnerability_id}
                      </div>
                    </div>
                  )}
                </div>
              ) : selectedEdge ? (
                <div className="surface-card p-5 space-y-3.5">
                  <div className="flex items-center justify-between border-b border-[#E7E9EE] pb-2.5">
                    <span className="text-[11px] font-bold uppercase text-[#079B73]">
                      Edge Transition Details
                    </span>
                    <button
                      onClick={() => setSelectedEdge(null)}
                      className="text-[#747D8C] hover:text-[#171A21]"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>

                  <div>
                    <span className="text-[10px] uppercase text-[#747D8C] block mb-0.5">
                      Transition Rationale
                    </span>
                    <div className="text-xs font-semibold text-[#171A21] mt-0.5">
                      {selectedEdge.description}
                    </div>
                  </div>

                  <div className="flex items-center justify-between">
                    <div>
                      <span className="text-[10px] uppercase text-[#747D8C] block mb-1">
                        Edge Provenance
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${PROVENANCE_CONFIG[selectedEdge.provenance]?.bgBadge
                          } ${PROVENANCE_CONFIG[selectedEdge.provenance]?.textBadge} ${PROVENANCE_CONFIG[selectedEdge.provenance]?.borderBadge
                          }`}
                      >
                        {selectedEdge.provenance}
                      </span>
                    </div>

                    {selectedEdge.transition_type && (
                      <div>
                        <span className="text-[10px] uppercase text-[#747D8C] block mb-1">
                          Type
                        </span>
                        <span className="text-[10px] font-mono text-[#171A21] bg-[#F6F7F9] px-2 py-0.5 rounded border border-[#E7E9EE]">
                          {selectedEdge.transition_type}
                        </span>
                      </div>
                    )}
                  </div>

                  <div className="text-[11px] font-mono text-[#747D8C] bg-[#F6F7F9] p-2.5 rounded-lg border border-[#E7E9EE]">
                    <div>Source: {selectedEdge.source}</div>
                    <div className="text-[#079B73]">Target: {selectedEdge.target}</div>
                  </div>
                </div>
              ) : (
                <div className="surface-card p-6 text-center text-xs text-[#747D8C]">
                  <Info className="w-5 h-5 text-[#9AA3B0] mx-auto mb-2" />
                  Select any node or edge in the graph to inspect detailed provenance, transition rationale, and supporting evidence.
                </div>
              )}

              {/* Choke Point Bottleneck Analysis Panel */}
              <ChokePointPanel
                report={chokePointReport}
                isLoading={isChokeLoading}
                onSelectChokePointNode={handleSelectChokePointNode}
              />
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
};
