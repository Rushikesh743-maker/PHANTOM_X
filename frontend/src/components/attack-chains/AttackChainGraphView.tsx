import React, { useMemo, useState, useCallback } from "react";
import {
  ReactFlow,
  Background,
  Controls,
  Node,
  Edge,
  MarkerType,
  NodeMouseHandler,
  EdgeMouseHandler,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  ShieldAlert,
  GitBranch,
  Eye,
  CheckCircle2,
  HelpCircle,
  AlertTriangle,
  XCircle,
  Filter,
  Maximize2,
  Zap,
} from "lucide-react";
import {
  AttackChainNode,
  AttackChainEdge,
  ProvenanceType,
} from "../../types";

export const PROVENANCE_CONFIG: Record<
  ProvenanceType,
  {
    label: string;
    strokeColor: string;
    dashed: boolean;
    bgBadge: string;
    textBadge: string;
    borderBadge: string;
    description: string;
  }
> = {
  OBSERVED: {
    label: "OBSERVED",
    strokeColor: "#06b6d4", // Solid cyan
    dashed: false,
    bgBadge: "bg-cyan-500/10",
    textBadge: "text-cyan-400",
    borderBadge: "border-cyan-500/30",
    description: "Directly recorded authorized traffic or observed telemetry",
  },
  VERIFIED: {
    label: "VERIFIED",
    strokeColor: "#10b981", // Solid emerald
    dashed: false,
    bgBadge: "bg-emerald-500/10",
    textBadge: "text-emerald-400",
    borderBadge: "border-emerald-500/30",
    description: "Independently reproduced & confirmed by proof engine",
  },
  INFERRED: {
    label: "INFERRED",
    strokeColor: "#a855f7", // Dashed purple
    dashed: true,
    bgBadge: "bg-purple-500/10",
    textBadge: "text-purple-400",
    borderBadge: "border-purple-500/30",
    description: "Derived from API specs, lineage, or resource mappings",
  },
  HYPOTHETICAL: {
    label: "HYPOTHETICAL",
    strokeColor: "#f59e0b", // Dashed amber
    dashed: true,
    bgBadge: "bg-amber-500/10",
    textBadge: "text-amber-400",
    borderBadge: "border-amber-500/30",
    description: "Plausible relationship lacking active validation",
  },
  DISPUTED: {
    label: "DISPUTED",
    strokeColor: "#ef4444", // Dashed red
    dashed: true,
    bgBadge: "bg-rose-500/10",
    textBadge: "text-rose-400",
    borderBadge: "border-rose-500/30",
    description: "Contradicted by empirical differential testing or invariants",
  },
};

interface AttackChainGraphViewProps {
  nodes: AttackChainNode[];
  edges: AttackChainEdge[];
  chokePointNodeIds?: string[];
  selectedNodeId?: string | null;
  selectedEdgeId?: string | null;
  onSelectNode: (node: AttackChainNode | null) => void;
  onSelectEdge: (edge: AttackChainEdge | null) => void;
}

export const AttackChainGraphView: React.FC<AttackChainGraphViewProps> = ({
  nodes,
  edges,
  chokePointNodeIds = [],
  selectedNodeId,
  selectedEdgeId,
  onSelectNode,
  onSelectEdge,
}) => {
  const [activeProvenanceFilter, setActiveProvenanceFilter] = useState<string | null>(null);

  // Layout calculation: DAG levels from sources to sinks
  const { flowNodes, flowEdges } = useMemo(() => {
    if (!nodes || nodes.length === 0) {
      return { flowNodes: [], flowEdges: [] };
    }

    // Build in-degree map for topological layering
    const inDegree: Record<string, number> = {};
    const adj: Record<string, string[]> = {};
    nodes.forEach((n) => {
      inDegree[n.id] = 0;
      adj[n.id] = [];
    });

    edges.forEach((e) => {
      if (adj[e.source]) adj[e.source].push(e.target);
      inDegree[e.target] = (inDegree[e.target] || 0) + 1;
    });

    // Assign rank via BFS/longest path
    const rank: Record<string, number> = {};
    nodes.forEach((n) => {
      if ((inDegree[n.id] || 0) === 0) rank[n.id] = 0;
    });

    // Propagate ranks
    for (let iter = 0; iter < nodes.length; iter++) {
      edges.forEach((e) => {
        const srcRank = rank[e.source] ?? 0;
        if (rank[e.target] === undefined || rank[e.target] < srcRank + 1) {
          rank[e.target] = srcRank + 1;
        }
      });
    }

    // Group nodes by rank
    const rankGroups: Record<number, AttackChainNode[]> = {};
    nodes.forEach((n) => {
      const r = rank[n.id] ?? 0;
      if (!rankGroups[r]) rankGroups[r] = [];
      rankGroups[r].push(n);
    });

    const HORIZONTAL_GAP = 360;
    const VERTICAL_GAP = 140;

    const rfNodes: Node[] = nodes.map((node) => {
      const r = rank[node.id] ?? 0;
      const group = rankGroups[r] || [node];
      const indexInGroup = group.findIndex((gn) => gn.id === node.id);
      const isChoke = chokePointNodeIds.includes(node.id);
      const isSelected = selectedNodeId === node.id;
      const provCfg = PROVENANCE_CONFIG[node.provenance] || PROVENANCE_CONFIG.INFERRED;

      // Dim if active filter does not match
      const isFilteredOut = activeProvenanceFilter && node.provenance !== activeProvenanceFilter;
      const opacity = isFilteredOut ? 0.25 : 1.0;

      const borderColor = isSelected
        ? "#38bdf8"
        : isChoke
        ? "#f59e0b"
        : provCfg.strokeColor;

      return {
        id: node.id,
        position: {
          x: 40 + r * HORIZONTAL_GAP,
          y: 40 + indexInGroup * VERTICAL_GAP,
        },
        data: {
          label: (
            <div
              className={`text-left p-2.5 rounded-lg border transition-all ${
                isSelected
                  ? "bg-slate-900/95 ring-2 ring-cyan-500 shadow-lg shadow-cyan-950/50"
                  : isChoke
                  ? "bg-slate-900/90 ring-1 ring-amber-500/50"
                  : "bg-slate-900/85 hover:bg-slate-900"
              }`}
              style={{
                borderColor,
                minWidth: "260px",
                maxWidth: "300px",
                opacity,
              }}
            >
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-[10px] font-mono font-semibold uppercase tracking-wider text-slate-400">
                  {node.step_type}
                </span>
                <div className="flex items-center gap-1.5">
                  {isChoke && (
                    <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[9px] font-mono font-bold bg-amber-500/20 text-amber-300 border border-amber-500/40">
                      <Zap className="w-2.5 h-2.5 text-amber-400" />
                      CHOKE
                    </span>
                  )}
                  <span
                    className={`px-1.5 py-0.5 rounded text-[9px] font-mono font-bold border ${provCfg.bgBadge} ${provCfg.textBadge} ${provCfg.borderBadge}`}
                  >
                    {node.provenance}
                  </span>
                </div>
              </div>

              <div className="text-xs font-semibold text-slate-100 line-clamp-2 leading-tight mb-1">
                {node.label}
              </div>

              {node.endpoint && (
                <div className="text-[11px] font-mono text-cyan-300 truncate bg-slate-950/70 px-1.5 py-0.5 rounded border border-slate-800">
                  {node.endpoint}
                </div>
              )}
            </div>
          ),
          rawNode: node,
        },
        style: {
          background: "transparent",
          border: "none",
          padding: 0,
        },
      };
    });

    const rfEdges: Edge[] = edges.map((edge) => {
      const provCfg = PROVENANCE_CONFIG[edge.provenance] || PROVENANCE_CONFIG.INFERRED;
      const isSelected = selectedEdgeId === edge.id;
      const isFilteredOut = activeProvenanceFilter && edge.provenance !== activeProvenanceFilter;
      const opacity = isFilteredOut ? 0.15 : 1.0;

      return {
        id: edge.id,
        source: edge.source,
        target: edge.target,
        type: "smoothstep",
        label: edge.description,
        labelStyle: {
          fill: isSelected ? "#38bdf8" : "#94a3b8",
          fontSize: 10,
          fontFamily: "monospace",
          fontWeight: isSelected ? 600 : 400,
        },
        labelBgStyle: {
          fill: "#0b0f17",
          fillOpacity: 0.9,
          stroke: isSelected ? "#38bdf8" : "#1e293b",
          strokeWidth: 1,
          rx: 4,
          ry: 4,
        },
        animated: edge.provenance === "VERIFIED",
        markerEnd: {
          type: MarkerType.ArrowClosed,
          width: 14,
          height: 14,
          color: isSelected ? "#38bdf8" : provCfg.strokeColor,
        },
        style: {
          stroke: isSelected ? "#38bdf8" : provCfg.strokeColor,
          strokeWidth: isSelected ? 2.5 : 1.8,
          strokeDasharray: provCfg.dashed ? "5 5" : undefined,
          opacity,
        },
        data: {
          rawEdge: edge,
        },
      };
    });

    return { flowNodes: rfNodes, flowEdges: rfEdges };
  }, [nodes, edges, chokePointNodeIds, selectedNodeId, selectedEdgeId, activeProvenanceFilter]);

  const handleNodeClick: NodeMouseHandler = useCallback(
    (_, rfNode) => {
      const raw = rfNode.data?.rawNode as AttackChainNode | undefined;
      if (raw) {
        onSelectNode(raw.id === selectedNodeId ? null : raw);
        onSelectEdge(null);
      }
    },
    [onSelectNode, onSelectEdge, selectedNodeId]
  );

  const handleEdgeClick: EdgeMouseHandler = useCallback(
    (_, rfEdge) => {
      const raw = rfEdge.data?.rawEdge as AttackChainEdge | undefined;
      if (raw) {
        onSelectEdge(raw.id === selectedEdgeId ? null : raw);
        onSelectNode(null);
      }
    },
    [onSelectEdge, onSelectNode, selectedEdgeId]
  );

  return (
    <div className="space-y-3">
      {/* Interactive Provenance Filter & Legend Bar */}
      <div className="bg-phantom-900 border border-slate-800 rounded-lg p-3 flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-slate-400 font-semibold font-mono text-[11px] uppercase tracking-wider flex items-center gap-1.5 mr-1">
            <Filter className="w-3.5 h-3.5 text-slate-400" />
            Provenance Filter:
          </span>
          <button
            onClick={() => setActiveProvenanceFilter(null)}
            className={`px-2 py-1 rounded text-[11px] font-mono transition-colors ${
              activeProvenanceFilter === null
                ? "bg-slate-700 text-white font-semibold"
                : "bg-slate-800/60 text-slate-400 hover:text-slate-200"
            }`}
          >
            ALL ({nodes.length + edges.length})
          </button>
          {(Object.keys(PROVENANCE_CONFIG) as ProvenanceType[]).map((prov) => {
            const cfg = PROVENANCE_CONFIG[prov];
            const isSelected = activeProvenanceFilter === prov;
            const count =
              nodes.filter((n) => n.provenance === prov).length +
              edges.filter((e) => e.provenance === prov).length;

            return (
              <button
                key={prov}
                onClick={() => setActiveProvenanceFilter(isSelected ? null : prov)}
                className={`inline-flex items-center gap-1.5 px-2 py-1 rounded text-[11px] font-mono font-medium border transition-colors ${
                  isSelected
                    ? `${cfg.bgBadge} ${cfg.textBadge} border-cyan-400 ring-1 ring-cyan-400`
                    : `bg-slate-900/50 ${cfg.textBadge} border-slate-800 hover:border-slate-700`
                }`}
              >
                <span
                  className="w-2 h-2 rounded-full inline-block"
                  style={{ backgroundColor: cfg.strokeColor }}
                />
                {prov} ({count})
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-3 text-[11px] font-mono text-slate-400">
          <span className="flex items-center gap-1">
            <span className="inline-block w-4 h-0.5 bg-cyan-400" /> Solid = Observed/Verified
          </span>
          <span className="flex items-center gap-1">
            <span className="inline-block w-4 h-0.5 border-b-2 border-dashed border-purple-400" /> Dashed = Inferred/Hypo
          </span>
        </div>
      </div>

      {/* React Flow Viewport */}
      <div className="h-[540px] w-full rounded-lg border border-slate-800/80 bg-phantom-950 overflow-hidden relative">
        <ReactFlow
          nodes={flowNodes}
          edges={flowEdges}
          onNodeClick={handleNodeClick}
          onEdgeClick={handleEdgeClick}
          fitView
          minZoom={0.2}
          maxZoom={1.8}
        >
          <Background color="#1e293b" gap={20} size={1} />
          <Controls className="bg-slate-900 border border-slate-800 text-slate-200 fill-slate-200" />
        </ReactFlow>
      </div>

      {/* Explanatory Legend Footer */}
      <div className="grid grid-cols-1 md:grid-cols-5 gap-2 pt-1 text-[11px]">
        {(Object.keys(PROVENANCE_CONFIG) as ProvenanceType[]).map((prov) => {
          const cfg = PROVENANCE_CONFIG[prov];
          return (
            <div
              key={prov}
              className={`p-2 rounded border bg-phantom-900/70 border-slate-800/80`}
            >
              <div className="flex items-center gap-1.5 mb-0.5">
                <span
                  className="w-2 h-2 rounded-full inline-block"
                  style={{ backgroundColor: cfg.strokeColor }}
                />
                <span className={`font-mono font-bold text-[10px] ${cfg.textBadge}`}>
                  {prov}
                </span>
              </div>
              <p className="text-slate-400 text-[10px] leading-tight">
                {cfg.description}
              </p>
            </div>
          );
        })}
      </div>
    </div>
  );
};
