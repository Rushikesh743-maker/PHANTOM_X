import React, { useState, useEffect } from "react";
import {
  X,
  GitFork,
  ArrowRight,
  ArrowLeft,
  AlertTriangle,
  Info,
  Key,
  Shield,
  Layers,
  CheckCircle2,
  HelpCircle,
} from "lucide-react";
import {
  TopologyNode,
  EndpointLineageProfile,
  LineageEdge,
} from "../../types/inventory";
import { api } from "../../services/api";
import { CLASSIFICATION_STYLES, METHOD_COLORS } from "./graphTransform";

interface EndpointLineageDrawerProps {
  endpoint: TopologyNode | null;
  applicationId: string;
  environmentId?: string;
  onClose: () => void;
  onSelectConnectedEndpoint?: (endpointId: string) => void;
}

export const EndpointLineageDrawer: React.FC<EndpointLineageDrawerProps> = ({
  endpoint,
  applicationId,
  environmentId,
  onClose,
  onSelectConnectedEndpoint,
}) => {
  const [lineage, setLineage] = useState<EndpointLineageProfile | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!endpoint || !applicationId) {
      setLineage(null);
      return;
    }

    const fetchLineage = async () => {
      setIsLoading(true);
      setError(null);
      try {
        const data = await api.inventory.getEndpointLineage(endpoint.id, {
          application_id: applicationId,
          environment_id: environmentId || undefined,
        });
        setLineage(data);
      } catch (err: any) {
        console.error("Failed to load endpoint lineage:", err);
        setError(
          err.response?.data?.detail || "Failed to load data lineage for this endpoint."
        );
      } finally {
        setIsLoading(false);
      }
    };

    fetchLineage();
  }, [endpoint, applicationId, environmentId]);

  if (!endpoint) return null;

  const method = endpoint.method.toUpperCase();
  const methodStyle = METHOD_COLORS[method] || METHOD_COLORS.GET;

  return (
    <div className="fixed inset-y-0 right-0 z-50 w-full max-w-xl bg-phantom-950 border-l border-slate-800 shadow-2xl flex flex-col font-mono text-slate-200">
      {/* Drawer Header */}
      <div className="p-4 bg-phantom-900 border-b border-slate-800 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <GitFork className="w-4 h-4 text-cyan-400" />
          <h2 className="text-sm font-bold text-slate-100">Endpoint Data Lineage Profile</h2>
        </div>
        <button
          onClick={onClose}
          className="p-1 rounded hover:bg-slate-800 text-slate-400 hover:text-slate-200 transition-colors"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      {/* Target Endpoint Summary */}
      <div className="p-4 bg-slate-900/50 border-b border-slate-800 space-y-2 text-xs">
        <div className="flex items-center gap-2">
          <span
            className={`px-2 py-0.5 rounded text-[11px] font-bold border ${methodStyle.bg} ${methodStyle.text} ${methodStyle.border}`}
          >
            {method}
          </span>
          <span className="text-slate-100 font-semibold text-sm break-all">{endpoint.path}</span>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400 pt-1">
          <span>
            Resource: <strong className="text-slate-300">{endpoint.resource_group}</strong>
          </span>
          <span>&bull;</span>
          <span>
            Auth:{" "}
            <strong className={endpoint.auth_required ? "text-emerald-400" : "text-amber-400"}>
              {endpoint.auth_required ? "Required" : "Public / Unset"}
            </strong>
          </span>
          <span>&bull;</span>
          <span>
            Risk: <strong className="text-slate-300">{endpoint.risk_level}</strong>
          </span>
        </div>
      </div>

      {/* Drawer Body */}
      <div className="flex-1 overflow-y-auto p-4 space-y-6 text-xs">
        {isLoading && (
          <div className="py-12 flex flex-col items-center justify-center gap-3">
            <div className="w-6 h-6 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin" />
            <span className="text-xs text-slate-500">Tracing dependency lineage...</span>
          </div>
        )}

        {error && (
          <div className="p-3 bg-rose-500/10 border border-rose-500/30 rounded text-rose-400 text-xs">
            {error}
          </div>
        )}

        {!isLoading && !error && lineage && (
          <>
            {/* Orphan Banner */}
            {lineage.is_orphan && (
              <div className="p-3 bg-amber-500/10 border border-amber-500/30 rounded-lg text-amber-300 space-y-1">
                <div className="flex items-center gap-2 font-bold text-xs">
                  <AlertTriangle className="w-4 h-4 text-amber-400" />
                  <span>Isolated / Orphan Endpoint Detected</span>
                </div>
                <p className="text-[11px] text-amber-300/80">
                  This endpoint has neither upstream parameter producers nor downstream consumers in
                  the current catalog. It operates as an isolated entry point.
                </p>
              </div>
            )}

            {/* Upstream Dependencies (Producers) */}
            <div className="space-y-3">
              <div className="flex items-center justify-between pb-1.5 border-b border-slate-800">
                <span className="font-semibold text-slate-200 flex items-center gap-1.5 text-xs">
                  <ArrowLeft className="w-3.5 h-3.5 text-cyan-400" /> Upstream Dependencies (Producers)
                </span>
                <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-800 text-slate-400">
                  {lineage.total_incoming} incoming
                </span>
              </div>

              {lineage.incoming.length === 0 ? (
                <p className="text-slate-500 text-[11px] italic py-2">
                  No upstream producers detected. (Endpoint does not depend on preceding API responses)
                </p>
              ) : (
                <div className="space-y-2.5">
                  {lineage.incoming.map((edge, idx) => (
                    <LineageEdgeCard
                      key={`incoming-${idx}`}
                      edge={edge}
                      direction="incoming"
                      onSelectEndpoint={onSelectConnectedEndpoint}
                    />
                  ))}
                </div>
              )}
            </div>

            {/* Downstream Dependencies (Consumers) */}
            <div className="space-y-3">
              <div className="flex items-center justify-between pb-1.5 border-b border-slate-800">
                <span className="font-semibold text-slate-200 flex items-center gap-1.5 text-xs">
                  <ArrowRight className="w-3.5 h-3.5 text-cyan-400" /> Downstream Dependencies (Consumers)
                </span>
                <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-800 text-slate-400">
                  {lineage.total_outgoing} outgoing
                </span>
              </div>

              {lineage.outgoing.length === 0 ? (
                <p className="text-slate-500 text-[11px] italic py-2">
                  No downstream consumers detected. (Endpoint output is not consumed by catalog endpoints)
                </p>
              ) : (
                <div className="space-y-2.5">
                  {lineage.outgoing.map((edge, idx) => (
                    <LineageEdgeCard
                      key={`outgoing-${idx}`}
                      edge={edge}
                      direction="outgoing"
                      onSelectEndpoint={onSelectConnectedEndpoint}
                    />
                  ))}
                </div>
              )}
            </div>
          </>
        )}
      </div>

      {/* Drawer Footer */}
      <div className="p-3 bg-phantom-900 border-t border-slate-800 text-[11px] text-slate-500 flex items-center justify-between">
        <span>Provenance: Spec Links &bull; Live Traffic &bull; Inferred Params</span>
        <button
          onClick={onClose}
          className="px-3 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 transition-colors"
        >
          Close
        </button>
      </div>
    </div>
  );
};

interface LineageEdgeCardProps {
  edge: LineageEdge;
  direction: "incoming" | "outgoing";
  onSelectEndpoint?: (id: string) => void;
}

const LineageEdgeCard: React.FC<LineageEdgeCardProps> = ({
  edge,
  direction,
  onSelectEndpoint,
}) => {
  const targetId = direction === "incoming" ? edge.source_endpoint_id : edge.target_endpoint_id;
  const classification = edge.classification || "UNKNOWN";
  const styleInfo = CLASSIFICATION_STYLES[classification] || CLASSIFICATION_STYLES.UNKNOWN;

  return (
    <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3 space-y-2 text-xs">
      <div className="flex items-center justify-between">
        <span
          className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${styleInfo.badgeBg} ${styleInfo.badgeText}`}
        >
          {classification}
        </span>
        <span className="text-slate-400 text-[10px]">
          Confidence: {Math.round((edge.confidence || 1.0) * 100)}%
        </span>
      </div>

      <div className="flex items-center gap-2 text-slate-300">
        <span className="text-slate-500 text-[11px]">
          {direction === "incoming" ? "Source ID:" : "Target ID:"}
        </span>
        <span
          onClick={() => onSelectEndpoint && onSelectEndpoint(targetId)}
          className="text-cyan-400 hover:underline cursor-pointer text-[11px] font-mono truncate max-w-[280px]"
          title={targetId}
        >
          {targetId}
        </span>
      </div>

      <div className="text-[11px] text-slate-400">
        <span className="text-slate-500">Relationship: </span>
        <span className="text-slate-200 font-semibold">{edge.relationship_type}</span>
      </div>

      {edge.matched_parameters && edge.matched_parameters.length > 0 && (
        <div className="pt-2 border-t border-slate-800/80 space-y-1">
          <span className="text-slate-500 text-[10px] block">Parameter Propagation:</span>
          {edge.matched_parameters.map((p, idx) => (
            <div
              key={idx}
              className="bg-slate-950 p-1.5 rounded flex items-center justify-between text-[10px]"
            >
              <div>
                <span className="text-cyan-400">{p.source_property}</span>
                <span className="text-slate-500"> &rarr; </span>
                <span className="text-amber-400">{p.target_parameter}</span>
              </div>
              <span className="text-slate-500">[{p.location}]</span>
            </div>
          ))}
        </div>
      )}

      {classification === "INFERRED" && (
        <p className="text-[10px] text-purple-400/90 italic pt-1">
          * Parameter matching heuristic: Potential parameter handoff identified statically. Not verified by recorded traffic.
        </p>
      )}
    </div>
  );
};
