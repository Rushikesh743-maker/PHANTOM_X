import React, { useMemo, useState, useCallback } from "react";
import {
  ReactFlow,
  Background,
  Controls,
  Node,
  Edge,
  NodeMouseHandler,
  EdgeMouseHandler,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Layers,
  Info,
  Shield,
  Key,
  AlertTriangle,
  ExternalLink,
  HelpCircle,
  Activity,
  GitCommit,
  Sparkles,
} from "lucide-react";
import {
  TopologyGraphResponse,
  TopologyNode,
  TopologyEdge,
  RelationshipClassification,
} from "../../types/inventory";
import {
  transformTopologyToFlow,
  CLASSIFICATION_STYLES,
  METHOD_COLORS,
} from "./graphTransform";

interface TopologyGraphViewProps {
  graphData: TopologyGraphResponse;
  onSelectEndpoint?: (endpoint: TopologyNode) => void;
  isLoading?: boolean;
}

export const TopologyGraphView: React.FC<TopologyGraphViewProps> = ({
  graphData,
  onSelectEndpoint,
  isLoading,
}) => {
  const [selectedEdge, setSelectedEdge] = useState<TopologyEdge | null>(null);

  const { nodes, edges } = useMemo(() => {
    return transformTopologyToFlow(graphData);
  }, [graphData]);

  const handleNodeClick: NodeMouseHandler = useCallback(
    (_, node) => {
      if (node.data?.endpoint && onSelectEndpoint) {
        onSelectEndpoint(node.data.endpoint as TopologyNode);
      }
    },
    [onSelectEndpoint]
  );

  const handleEdgeClick: EdgeMouseHandler = useCallback((_, edge) => {
    if (edge.data?.rawEdge) {
      setSelectedEdge(edge.data.rawEdge as TopologyEdge);
    }
  }, []);

  if (isLoading) {
    return (
      <div className="h-[600px] w-full flex items-center justify-center bg-phantom-950 border border-slate-800 rounded-lg">
        <div className="flex flex-col items-center gap-3">
          <div className="w-8 h-8 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin" />
          <span className="text-sm font-mono text-slate-400">Rendering topology graph...</span>
        </div>
      </div>
    );
  }

  if (!graphData.nodes || graphData.nodes.length === 0) {
    return (
      <div className="h-[500px] w-full flex flex-col items-center justify-center bg-phantom-950 border border-slate-800 rounded-lg p-8 text-center">
        <Layers className="w-12 h-12 text-slate-600 mb-3" />
        <h3 className="text-base font-semibold text-slate-300">No API Topology Available</h3>
        <p className="text-xs text-slate-500 max-w-md mt-1">
          No discovered endpoints or relationships were found for this application/environment.
          Upload a specification or run discovery to populate topology.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Legend & Summary Bar */}
      <div className="bg-phantom-900 border border-slate-800 rounded-lg p-3.5 flex flex-wrap items-center justify-between gap-4 text-xs font-mono">
        <div className="flex items-center gap-6">
          <span className="text-slate-400 font-semibold uppercase tracking-wider text-[11px] flex items-center gap-1.5">
            <Info className="w-3.5 h-3.5 text-slate-400" /> Relationship Legend:
          </span>

          <div className="flex items-center gap-2">
            <span className="w-3.5 h-0.5 bg-emerald-500 inline-block rounded" />
            <span className="text-emerald-400 font-medium">DECLARED</span>
            <span className="text-slate-500 text-[11px]">(OpenAPI / Specs)</span>
          </div>

          <div className="flex items-center gap-2">
            <span className="w-3.5 h-0.5 bg-cyan-400 inline-block rounded animate-pulse" />
            <span className="text-cyan-400 font-medium">OBSERVED</span>
            <span className="text-slate-500 text-[11px]">(Live Traffic / Sequences)</span>
          </div>

          <div className="flex items-center gap-2">
            <span className="w-3.5 h-0.5 border-t border-dashed border-purple-400 inline-block" />
            <span className="text-purple-400 font-medium">INFERRED</span>
            <span className="text-slate-500 text-[11px]">(Parameter Matching &mdash; Not confirmed traffic)</span>
          </div>
        </div>

        <div className="flex items-center gap-4 text-slate-400">
          <span>
            Endpoints: <strong className="text-slate-200">{graphData.total_endpoints}</strong>
          </span>
          <span>
            Edges: <strong className="text-slate-200">{graphData.total_edges}</strong>
          </span>
          <span>
            Clusters: <strong className="text-slate-200">{graphData.clusters?.length || 0}</strong>
          </span>
        </div>
      </div>

      {/* Main Flow Canvas */}
      <div className="relative h-[650px] w-full rounded-lg border border-slate-800/80 bg-phantom-950 overflow-hidden">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodeClick={handleNodeClick}
          onEdgeClick={handleEdgeClick}
          fitView
          minZoom={0.2}
          maxZoom={1.5}
        >
          <Background color="#1e293b" gap={20} />
          <Controls className="bg-slate-900 border border-slate-800 text-slate-200" />
        </ReactFlow>

        {/* Selected Edge Inspector Card */}
        {selectedEdge && (
          <div className="absolute bottom-4 right-4 z-20 w-80 bg-slate-900/95 backdrop-blur border border-slate-700 rounded-lg p-4 shadow-2xl text-xs space-y-2">
            <div className="flex items-center justify-between pb-1.5 border-b border-slate-800">
              <span className="font-semibold text-slate-200">Relationship Provenance</span>
              <button
                onClick={() => setSelectedEdge(null)}
                className="text-slate-400 hover:text-slate-200 font-mono text-sm"
              >
                &times;
              </button>
            </div>

            <div className="space-y-1.5 font-mono">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Classification:</span>
                <span
                  className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                    CLASSIFICATION_STYLES[selectedEdge.classification]?.badgeBg || "bg-slate-800"
                  } ${
                    CLASSIFICATION_STYLES[selectedEdge.classification]?.badgeText || "text-slate-300"
                  }`}
                >
                  {selectedEdge.classification}
                </span>
              </div>

              <div className="flex items-center justify-between">
                <span className="text-slate-400">Type:</span>
                <span className="text-slate-200 font-semibold">{selectedEdge.relationship_type}</span>
              </div>

              {selectedEdge.matched_parameters && selectedEdge.matched_parameters.length > 0 && (
                <div className="pt-2 border-t border-slate-800">
                  <span className="text-slate-400 block mb-1">Matched Parameters:</span>
                  <div className="space-y-1 max-h-24 overflow-y-auto">
                    {selectedEdge.matched_parameters.map((param, i) => (
                      <div key={i} className="bg-slate-950/70 p-1.5 rounded text-[10px]">
                        <span className="text-cyan-400">{param.source_property}</span>
                        <span className="text-slate-500"> &rarr; </span>
                        <span className="text-amber-400">{param.target_parameter}</span>
                        <span className="text-slate-500 ml-1">({param.location})</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <p className="text-[11px] text-slate-400 pt-1 italic">
                {CLASSIFICATION_STYLES[selectedEdge.classification]?.description}
              </p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
