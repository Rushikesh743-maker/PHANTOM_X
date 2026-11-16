import { Node, Edge, MarkerType } from "@xyflow/react";
import { TopologyGraphResponse, TopologyNode, TopologyEdge, RelationshipClassification } from "../../types/inventory";

export interface GraphLayoutResult {
  nodes: Node[];
  edges: Edge[];
}

export const METHOD_COLORS: Record<string, { bg: string; text: string; border: string }> = {
  GET: { bg: "bg-blue-500/10", text: "text-blue-400", border: "border-blue-500/30" },
  POST: { bg: "bg-emerald-500/10", text: "text-emerald-400", border: "border-emerald-500/30" },
  PUT: { bg: "bg-amber-500/10", text: "text-amber-400", border: "border-amber-500/30" },
  PATCH: { bg: "bg-purple-500/10", text: "text-purple-400", border: "border-purple-500/30" },
  DELETE: { bg: "bg-rose-500/10", text: "text-rose-400", border: "border-rose-500/30" },
  OPTIONS: { bg: "bg-slate-500/10", text: "text-slate-400", border: "border-slate-500/30" },
  HEAD: { bg: "bg-indigo-500/10", text: "text-indigo-400", border: "border-indigo-500/30" },
};

export const CLASSIFICATION_STYLES: Record<
  RelationshipClassification,
  { stroke: string; strokeDasharray?: string; animated: boolean; badgeBg: string; badgeText: string; description: string }
> = {
  DECLARED: {
    stroke: "#10b981", // Emerald
    animated: false,
    badgeBg: "bg-emerald-500/10",
    badgeText: "text-emerald-400",
    description: "Explicitly declared in API specification / links",
  },
  OBSERVED: {
    stroke: "#06b6d4", // Cyan
    animated: true,
    badgeBg: "bg-cyan-500/10",
    badgeText: "text-cyan-400",
    description: "Directly observed in recorded traffic or behavioral transitions",
  },
  INFERRED: {
    stroke: "#a855f7", // Purple
    strokeDasharray: "5 5",
    animated: false,
    badgeBg: "bg-purple-500/10",
    badgeText: "text-purple-400",
    description: "Inferred via parameter/response heuristic matching (Unverified traffic)",
  },
  UNKNOWN: {
    stroke: "#64748b", // Slate
    strokeDasharray: "3 3",
    animated: false,
    badgeBg: "bg-slate-500/10",
    badgeText: "text-slate-400",
    description: "Unverified relationship with undetermined provenance",
  },
};

/**
 * Transforms raw backend TopologyGraphResponse into @xyflow/react compatible nodes and edges.
 * Performs deterministic grid clustering so nodes are cleanly arranged without overlapping.
 */
export function transformTopologyToFlow(graphData: TopologyGraphResponse): GraphLayoutResult {
  const { nodes: rawNodes, edges: rawEdges, clusters } = graphData;

  if (!rawNodes || rawNodes.length === 0) {
    return { nodes: [], edges: [] };
  }

  // Group nodes by cluster (or 'unclustered')
  const clusterMap = new Map<string, TopologyNode[]>();
  rawNodes.forEach((node) => {
    const key = node.cluster_id || node.resource_group || "default";
    if (!clusterMap.has(key)) {
      clusterMap.set(key, []);
    }
    clusterMap.get(key)!.push(node);
  });

  const flowNodes: Node[] = [];
  const flowEdges: Edge[] = [];

  let clusterIndex = 0;
  const CLUSTER_COL_WIDTH = 340;
  const NODE_ROW_HEIGHT = 140;

  clusterMap.forEach((nodesInCluster, clusterKey) => {
    const startX = 60 + clusterIndex * CLUSTER_COL_WIDTH;

    nodesInCluster.forEach((node, nodeIndex) => {
      const startY = 80 + nodeIndex * NODE_ROW_HEIGHT;

      const method = (node.method || "GET").toUpperCase();
      const methodStyle = METHOD_COLORS[method] || METHOD_COLORS.GET;

      flowNodes.push({
        id: node.id,
        position: { x: startX, y: startY },
        data: {
          label: `${method} ${node.path}`,
          endpoint: node,
          clusterKey,
        },
        style: {
          background: "#0b0f17",
          color: "#f1f5f9",
          border: node.is_orphan ? "1px dashed #f59e0b" : "1px solid #1e293b",
          borderRadius: "8px",
          padding: "12px",
          width: 280,
          boxShadow: "0 4px 6px -1px rgba(0, 0, 0, 0.5)",
        },
      });
    });

    clusterIndex++;
  });

  rawEdges.forEach((edge) => {
    const classification = edge.classification || "UNKNOWN";
    const styleInfo = CLASSIFICATION_STYLES[classification] || CLASSIFICATION_STYLES.UNKNOWN;

    flowEdges.push({
      id: edge.id,
      source: edge.source,
      target: edge.target,
      label: edge.label || edge.relationship_type.replace(/_/g, " "),
      type: "smoothstep",
      animated: styleInfo.animated,
      style: {
        stroke: styleInfo.stroke,
        strokeWidth: classification === "DECLARED" || classification === "OBSERVED" ? 2 : 1.5,
        strokeDasharray: styleInfo.strokeDasharray,
      },
      markerEnd: {
        type: MarkerType.ArrowClosed,
        color: styleInfo.stroke,
        width: 14,
        height: 14,
      },
      data: {
        rawEdge: edge,
        classification,
      },
    });
  });

  return { nodes: flowNodes, edges: flowEdges };
}
