import React, { useState } from "react";
import {
  X,
  Shield,
  Key,
  Calendar,
  Layers,
  Code2,
  Edit2,
  Trash2,
  Clock,
  Sparkles,
  Info,
} from "lucide-react";
import { EndpointResponse } from "../../types";

interface EndpointDetailDrawerProps {
  endpoint: EndpointResponse | null;
  isOpen: boolean;
  onClose: () => void;
  onEdit: (endpoint: EndpointResponse) => void;
  onDecommission: (endpoint: EndpointResponse) => void;
  canManage: boolean;
}

export const EndpointDetailDrawer: React.FC<EndpointDetailDrawerProps> = ({
  endpoint,
  isOpen,
  onClose,
  onEdit,
  onDecommission,
  canManage,
}) => {
  const [activeTab, setActiveTab] = useState<"overview" | "params" | "schemas" | "metadata">("overview");

  if (!isOpen || !endpoint) return null;

  const isDecommissioned = endpoint.discovery_status === "DEPRECATED";

  const getMethodBadge = (method: string) => {
    switch (method.toUpperCase()) {
      case "GET":
        return "bg-emerald-500/10 text-emerald-400 border-emerald-500/30";
      case "POST":
        return "bg-blue-500/10 text-blue-400 border-blue-500/30";
      case "PUT":
        return "bg-amber-500/10 text-amber-400 border-amber-500/30";
      case "PATCH":
        return "bg-purple-500/10 text-purple-400 border-purple-500/30";
      case "DELETE":
        return "bg-rose-500/10 text-rose-400 border-rose-500/30";
      default:
        return "bg-slate-500/10 text-slate-400 border-slate-500/30";
    }
  };

  const getRiskBadge = (risk: string) => {
    switch (risk.toUpperCase()) {
      case "CRITICAL":
        return "bg-rose-500/10 text-rose-400 border-rose-500/30";
      case "HIGH":
        return "bg-orange-500/10 text-orange-400 border-orange-500/30";
      case "MEDIUM":
        return "bg-amber-500/10 text-amber-400 border-amber-500/30";
      case "LOW":
        return "bg-emerald-500/10 text-emerald-400 border-emerald-500/30";
      default:
        return "bg-slate-500/10 text-slate-400 border-slate-500/30";
    }
  };

  return (
    <div className="fixed inset-0 z-50 overflow-hidden bg-black/60 backdrop-blur-sm flex justify-end">
      <div className="w-full max-w-2xl bg-phantom-900 border-l border-slate-800 h-full flex flex-col shadow-2xl animate-in slide-in-from-right duration-200">
        {/* Drawer Header */}
        <div className="px-6 py-4 border-b border-slate-800 flex items-start justify-between bg-phantom-950/40">
          <div className="space-y-1.5 overflow-hidden pr-4">
            <div className="flex items-center gap-2 flex-wrap">
              <span
                className={`px-2 py-0.5 text-xs font-bold rounded border uppercase ${getMethodBadge(
                  endpoint.method
                )}`}
              >
                {endpoint.method}
              </span>
              <span
                className={`px-2 py-0.5 text-[11px] font-semibold rounded border uppercase ${getRiskBadge(
                  endpoint.risk_level
                )}`}
              >
                {endpoint.risk_level} RISK
              </span>
              {endpoint.auth_required ? (
                <span className="px-2 py-0.5 text-[11px] font-semibold rounded border bg-cyan-500/10 text-cyan-400 border-cyan-500/30 flex items-center gap-1">
                  <Key className="w-3 h-3" /> Auth Required
                </span>
              ) : (
                <span className="px-2 py-0.5 text-[11px] font-medium rounded border bg-slate-800/80 text-slate-400 border-slate-700">
                  Public / No Auth
                </span>
              )}
              {isDecommissioned && (
                <span className="px-2 py-0.5 text-[11px] font-bold rounded border bg-rose-950/50 text-rose-400 border-rose-800/50 uppercase">
                  DEPRECATED
                </span>
              )}
            </div>
            <h2 className="text-base font-mono font-semibold text-slate-100 break-all">
              {endpoint.normalized_path || endpoint.path}
            </h2>
            {endpoint.normalized_path && endpoint.normalized_path !== endpoint.path && (
              <p className="text-xs text-slate-400 font-mono">Original: {endpoint.path}</p>
            )}
          </div>
          <button
            onClick={onClose}
            className="p-1 rounded text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Tab Navigation */}
        <div className="flex border-b border-slate-800 px-6 bg-phantom-950/20 text-xs">
          <button
            onClick={() => setActiveTab("overview")}
            className={`py-2.5 px-3 font-medium border-b-2 transition-colors ${
              activeTab === "overview"
                ? "border-cyan-500 text-cyan-400"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            Overview
          </button>
          <button
            onClick={() => setActiveTab("params")}
            className={`py-2.5 px-3 font-medium border-b-2 transition-colors ${
              activeTab === "params"
                ? "border-cyan-500 text-cyan-400"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            Parameters ({endpoint.parameters?.length || 0})
          </button>
          <button
            onClick={() => setActiveTab("schemas")}
            className={`py-2.5 px-3 font-medium border-b-2 transition-colors ${
              activeTab === "schemas"
                ? "border-cyan-500 text-cyan-400"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            Schemas & Codes
          </button>
          <button
            onClick={() => setActiveTab("metadata")}
            className={`py-2.5 px-3 font-medium border-b-2 transition-colors ${
              activeTab === "metadata"
                ? "border-cyan-500 text-cyan-400"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            Metadata
          </button>
        </div>

        {/* Drawer Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-6 text-xs text-slate-300">
          {activeTab === "overview" && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-3">
                <div className="p-3 rounded bg-slate-950/60 border border-slate-800">
                  <div className="text-[10px] uppercase text-slate-500 mb-1 flex items-center gap-1">
                    <Layers className="w-3 h-3" /> Discovery Source
                  </div>
                  <div className="font-semibold text-slate-200 font-mono">
                    {endpoint.discovery_source || "MANUAL"}
                  </div>
                </div>

                <div className="p-3 rounded bg-slate-950/60 border border-slate-800">
                  <div className="text-[10px] uppercase text-slate-500 mb-1 flex items-center gap-1">
                    <Sparkles className="w-3 h-3" /> Confidence Score
                  </div>
                  <div className="font-semibold text-cyan-400">
                    {((endpoint.confidence_score ?? 1.0) * 100).toFixed(0)}%
                  </div>
                </div>

                <div className="p-3 rounded bg-slate-950/60 border border-slate-800">
                  <div className="text-[10px] uppercase text-slate-500 mb-1 flex items-center gap-1">
                    <Clock className="w-3 h-3" /> Last Seen At
                  </div>
                  <div className="font-mono text-slate-300">
                    {endpoint.last_seen_at
                      ? new Date(endpoint.last_seen_at).toLocaleString()
                      : "Never"}
                  </div>
                </div>

                <div className="p-3 rounded bg-slate-950/60 border border-slate-800">
                  <div className="text-[10px] uppercase text-slate-500 mb-1 flex items-center gap-1">
                    <Calendar className="w-3 h-3" /> Discovered At
                  </div>
                  <div className="font-mono text-slate-300">
                    {new Date(endpoint.created_at).toLocaleString()}
                  </div>
                </div>
              </div>

              {endpoint.response_codes && endpoint.response_codes.length > 0 && (
                <div>
                  <h4 className="text-xs font-semibold text-slate-200 mb-2">Response Codes</h4>
                  <div className="flex gap-1.5 flex-wrap">
                    {endpoint.response_codes.map((code) => (
                      <span
                        key={code}
                        className={`px-2 py-0.5 rounded font-mono font-medium ${
                          code < 300
                            ? "bg-emerald-950 text-emerald-300 border border-emerald-800"
                            : code < 400
                            ? "bg-cyan-950 text-cyan-300 border border-cyan-800"
                            : "bg-amber-950 text-amber-300 border border-amber-800"
                        }`}
                      >
                        {code}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {activeTab === "params" && (
            <div>
              {endpoint.parameters && endpoint.parameters.length > 0 ? (
                <div className="overflow-x-auto border border-slate-800 rounded">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-950/80 border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="p-2.5">Name</th>
                        <th className="p-2.5">In</th>
                        <th className="p-2.5">Type</th>
                        <th className="p-2.5">Required</th>
                        <th className="p-2.5">Example</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60 font-mono">
                      {endpoint.parameters.map((param: any, idx) => (
                        <tr key={idx} className="hover:bg-slate-800/30">
                          <td className="p-2.5 font-medium text-cyan-300">{param.name}</td>
                          <td className="p-2.5 text-slate-400 capitalize">{param.location || param.in || "query"}</td>
                          <td className="p-2.5 text-slate-300">{param.param_type || param.schema?.type || "string"}</td>
                          <td className="p-2.5">
                            {param.required ? (
                              <span className="text-rose-400 font-bold">Yes</span>
                            ) : (
                              <span className="text-slate-500">No</span>
                            )}
                          </td>
                          <td className="p-2.5 text-slate-400 truncate max-w-xs">
                            {param.example !== undefined ? String(param.example) : "—"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="p-6 text-center text-slate-500 border border-dashed border-slate-800 rounded">
                  No parameters defined or discovered for this endpoint.
                </div>
              )}
            </div>
          )}

          {activeTab === "schemas" && (
            <div className="space-y-4">
              <div>
                <h4 className="text-xs font-semibold text-slate-200 mb-1 flex items-center gap-1.5">
                  <Code2 className="w-3.5 h-3.5 text-cyan-400" /> Request Schema
                </h4>
                {endpoint.request_schema && Object.keys(endpoint.request_schema).length > 0 ? (
                  <pre className="p-3 bg-slate-950 rounded border border-slate-800 text-[11px] font-mono text-cyan-300 overflow-x-auto max-h-56">
                    {JSON.stringify(endpoint.request_schema, null, 2)}
                  </pre>
                ) : (
                  <div className="p-3 text-slate-500 bg-slate-950/40 rounded border border-slate-800">
                    No request body schema recorded.
                  </div>
                )}
              </div>

              <div>
                <h4 className="text-xs font-semibold text-slate-200 mb-1 flex items-center gap-1.5">
                  <Code2 className="w-3.5 h-3.5 text-emerald-400" /> Response Schema
                </h4>
                {endpoint.response_schema && Object.keys(endpoint.response_schema).length > 0 ? (
                  <pre className="p-3 bg-slate-950 rounded border border-slate-800 text-[11px] font-mono text-emerald-300 overflow-x-auto max-h-56">
                    {JSON.stringify(endpoint.response_schema, null, 2)}
                  </pre>
                ) : (
                  <div className="p-3 text-slate-500 bg-slate-950/40 rounded border border-slate-800">
                    No response body schema recorded.
                  </div>
                )}
              </div>
            </div>
          )}

          {activeTab === "metadata" && (
            <div className="space-y-3">
              <h4 className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                <Info className="w-3.5 h-3.5 text-slate-400" /> Raw Metadata & System Attributes
              </h4>
              {endpoint.raw_metadata && Object.keys(endpoint.raw_metadata).length > 0 ? (
                <pre className="p-3 bg-slate-950 rounded border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto">
                  {JSON.stringify(endpoint.raw_metadata, null, 2)}
                </pre>
              ) : (
                <div className="p-3 text-slate-500 bg-slate-950/40 rounded border border-slate-800">
                  No additional raw metadata present.
                </div>
              )}
            </div>
          )}
        </div>

        {/* Drawer Footer Actions */}
        {canManage && (
          <div className="px-6 py-3 border-t border-slate-800 bg-phantom-950/60 flex items-center justify-between">
            <div>
              {!isDecommissioned && (
                <button
                  type="button"
                  onClick={() => onDecommission(endpoint)}
                  className="px-3 py-1.5 text-xs font-medium rounded border border-rose-900/60 text-rose-400 hover:bg-rose-950/30 transition-colors flex items-center gap-1.5"
                >
                  <Trash2 className="w-3.5 h-3.5" /> Decommission Endpoint
                </button>
              )}
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => onEdit(endpoint)}
                className="px-3 py-1.5 text-xs font-semibold rounded bg-cyan-600 hover:bg-cyan-500 text-white transition-colors flex items-center gap-1.5"
              >
                <Edit2 className="w-3.5 h-3.5" /> Edit Metadata
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

