import React, { useState, useMemo } from "react";
import {
  Folder,
  Layers,
  ChevronDown,
  ChevronRight,
  Shield,
  Key,
  AlertTriangle,
  GitFork,
  Search,
  Filter,
  CheckCircle2,
  XCircle,
} from "lucide-react";
import {
  TopologyGraphResponse,
  TopologyNode,
  ResourceClusterNode,
} from "../../types/inventory";
import { METHOD_COLORS } from "./graphTransform";

interface GroupedInventoryViewProps {
  graphData: TopologyGraphResponse;
  groupBy: string;
  onGroupByChange: (newGroupBy: string) => void;
  onSelectEndpoint: (endpoint: TopologyNode) => void;
  onViewOnTopology?: (endpoint: TopologyNode) => void;
}

export const GroupedInventoryView: React.FC<GroupedInventoryViewProps> = ({
  graphData,
  groupBy,
  onGroupByChange,
  onSelectEndpoint,
  onViewOnTopology,
}) => {
  const [search, setSearch] = useState("");
  const [collapsedClusters, setCollapsedClusters] = useState<Record<string, boolean>>({});

  const toggleCluster = (clusterId: string) => {
    setCollapsedClusters((prev) => ({
      ...prev,
      [clusterId]: !prev[clusterId],
    }));
  };

  // Group endpoints by cluster
  const groupedData = useMemo(() => {
    const rawNodes = graphData.nodes || [];
    const clusters = graphData.clusters || [];

    // Filter by search
    const filteredNodes = rawNodes.filter((node) => {
      if (!search.trim()) return true;
      const term = search.toLowerCase();
      return (
        node.path.toLowerCase().includes(term) ||
        node.method.toLowerCase().includes(term) ||
        node.resource_group.toLowerCase().includes(term) ||
        (node.tags && node.tags.some((t) => t.toLowerCase().includes(term)))
      );
    });

    if (clusters.length === 0 || groupBy === "none") {
      return [
        {
          id: "all",
          name: "All Discovered Endpoints",
          endpoints: filteredNodes,
          count: filteredNodes.length,
        },
      ];
    }

    // Build clusters map
    const nodeMap = new Map<string, TopologyNode>();
    filteredNodes.forEach((n) => nodeMap.set(n.id, n));

    const result = clusters.map((c) => {
      const endpointsInCluster = c.endpoint_ids
        .map((id) => nodeMap.get(id))
        .filter((n): n is TopologyNode => Boolean(n));

      return {
        id: c.id,
        name: c.name,
        endpoints: endpointsInCluster,
        count: endpointsInCluster.length,
      };
    });

    // Handle any orphaned nodes not in any cluster
    const assignedIds = new Set(clusters.flatMap((c) => c.endpoint_ids));
    const unclustered = filteredNodes.filter((n) => !assignedIds.has(n.id));
    if (unclustered.length > 0) {
      result.push({
        id: "unclustered",
        name: "Unclustered / Miscellaneous",
        endpoints: unclustered,
        count: unclustered.length,
      });
    }

    return result.filter((g) => g.count > 0);
  }, [graphData, groupBy, search]);

  return (
    <div className="space-y-4">
      {/* Controls Bar: Grouping selector & Search */}
      <div className="bg-phantom-900 border border-slate-800 rounded-lg p-4 flex flex-wrap items-center justify-between gap-4">
        {/* Group By Selector */}
        <div className="flex items-center gap-3">
          <span className="text-xs font-mono text-slate-400 font-semibold flex items-center gap-1.5">
            <Layers className="w-3.5 h-3.5 text-cyan-400" /> Group By:
          </span>
          <div className="flex rounded-md bg-slate-950 p-0.5 border border-slate-800 text-xs font-mono">
            {(["resource", "path", "tag", "none"] as const).map((strategy) => (
              <button
                key={strategy}
                onClick={() => onGroupByChange(strategy)}
                className={`px-3 py-1 rounded capitalize transition-colors ${
                  groupBy === strategy
                    ? "bg-cyan-500/20 text-cyan-300 font-bold border border-cyan-500/30"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {strategy}
              </button>
            ))}
          </div>
        </div>

        {/* Search Input */}
        <div className="relative min-w-[260px]">
          <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by path, method, tag..."
            className="w-full bg-slate-950 border border-slate-800 rounded px-8 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono"
          />
        </div>
      </div>

      {/* Groups List */}
      {groupedData.length === 0 ? (
        <div className="bg-phantom-950 border border-slate-800 rounded-lg p-8 text-center text-xs text-slate-500 font-mono">
          No endpoints match the current grouping or filter criteria.
        </div>
      ) : (
        <div className="space-y-3">
          {groupedData.map((group) => {
            const isCollapsed = Boolean(collapsedClusters[group.id]);

            return (
              <div
                key={group.id}
                className="bg-phantom-900 border border-slate-800/90 rounded-lg overflow-hidden shadow-sm"
              >
                {/* Group Accordion Header */}
                <button
                  onClick={() => toggleCluster(group.id)}
                  className="w-full flex items-center justify-between px-4 py-3 bg-slate-900/60 hover:bg-slate-900 border-b border-slate-800/60 text-left transition-colors"
                >
                  <div className="flex items-center gap-2.5">
                    {isCollapsed ? (
                      <ChevronRight className="w-4 h-4 text-slate-400" />
                    ) : (
                      <ChevronDown className="w-4 h-4 text-cyan-400" />
                    )}
                    <Folder className="w-4 h-4 text-cyan-400" />
                    <span className="text-sm font-semibold text-slate-200 font-mono">
                      {group.name}
                    </span>
                  </div>
                  <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-slate-800 text-slate-300 border border-slate-700">
                    {group.count} {group.count === 1 ? "endpoint" : "endpoints"}
                  </span>
                </button>

                {/* Endpoints Table inside Group */}
                {!isCollapsed && (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs font-mono">
                      <thead className="bg-slate-950/70 text-slate-400 uppercase text-[10px] tracking-wider border-b border-slate-800/80">
                        <tr>
                          <th className="py-2.5 px-4">Method & Path</th>
                          <th className="py-2.5 px-3">Auth</th>
                          <th className="py-2.5 px-3">Schemas</th>
                          <th className="py-2.5 px-3">Risk Level</th>
                          <th className="py-2.5 px-3">Status</th>
                          <th className="py-2.5 px-3">Lineage / Orphan</th>
                          <th className="py-2.5 px-4 text-right">Actions</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/50 text-slate-300">
                        {group.endpoints.map((ep) => {
                          const method = ep.method.toUpperCase();
                          const methodStyle = METHOD_COLORS[method] || METHOD_COLORS.GET;

                          return (
                            <tr
                              key={ep.id}
                              className="hover:bg-slate-800/40 transition-colors"
                            >
                              <td className="py-2.5 px-4">
                                <div className="flex items-center gap-2">
                                  <span
                                    className={`px-1.5 py-0.5 rounded text-[10px] font-bold border ${methodStyle.bg} ${methodStyle.text} ${methodStyle.border}`}
                                  >
                                    {method}
                                  </span>
                                  <span className="text-slate-200 font-medium">{ep.path}</span>
                                </div>
                              </td>

                              <td className="py-2.5 px-3">
                                {ep.auth_required ? (
                                  <span className="inline-flex items-center gap-1 text-[11px] text-emerald-400">
                                    <Key className="w-3 h-3" /> Required
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center gap-1 text-[11px] text-amber-400">
                                    <AlertTriangle className="w-3 h-3" /> None / Public
                                  </span>
                                )}
                              </td>

                              <td className="py-2.5 px-3">
                                <div className="flex items-center gap-2 text-[10px]">
                                  <span
                                    className={`px-1 py-0.5 rounded ${
                                      ep.has_request_schema
                                        ? "text-emerald-400 bg-emerald-500/10"
                                        : "text-slate-500 bg-slate-800"
                                    }`}
                                  >
                                    REQ
                                  </span>
                                  <span
                                    className={`px-1 py-0.5 rounded ${
                                      ep.has_response_schema
                                        ? "text-emerald-400 bg-emerald-500/10"
                                        : "text-slate-500 bg-slate-800"
                                    }`}
                                  >
                                    RES
                                  </span>
                                </div>
                              </td>

                              <td className="py-2.5 px-3">
                                <span
                                  className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                                    ep.risk_level === "CRITICAL"
                                      ? "bg-rose-500/10 text-rose-400 border border-rose-500/30"
                                      : ep.risk_level === "HIGH"
                                      ? "bg-orange-500/10 text-orange-400 border border-orange-500/30"
                                      : ep.risk_level === "MEDIUM"
                                      ? "bg-amber-500/10 text-amber-400 border border-amber-500/30"
                                      : "bg-slate-800 text-slate-400"
                                  }`}
                                >
                                  {ep.risk_level}
                                </span>
                              </td>

                              <td className="py-2.5 px-3 text-slate-400 text-[11px]">
                                {ep.discovery_status}
                              </td>

                              <td className="py-2.5 px-3">
                                {ep.is_orphan ? (
                                  <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] bg-amber-500/10 text-amber-400 border border-amber-500/30">
                                    <AlertTriangle className="w-2.5 h-2.5" /> Orphan (No Links)
                                  </span>
                                ) : (
                                  <span className="text-[11px] text-cyan-400 font-medium">
                                    Connected
                                  </span>
                                )}
                              </td>

                              <td className="py-2.5 px-4 text-right">
                                <div className="flex items-center justify-end gap-2">
                                  <button
                                    onClick={() => onSelectEndpoint(ep)}
                                    className="px-2 py-1 rounded text-[11px] bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 transition-colors flex items-center gap-1"
                                    title="View incoming and outgoing parameter dependencies"
                                  >
                                    <GitFork className="w-3 h-3" /> Lineage
                                  </button>
                                  {onViewOnTopology && (
                                    <button
                                      onClick={() => onViewOnTopology(ep)}
                                      className="px-2 py-1 rounded text-[11px] bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition-colors"
                                    >
                                      Graph
                                    </button>
                                  )}
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
