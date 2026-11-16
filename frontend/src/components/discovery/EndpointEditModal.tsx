import React, { useState, useEffect } from "react";
import { AlertCircle, Loader2, ShieldAlert } from "lucide-react";
import { Modal } from "../common/Modal";
import { api } from "../../services/api";
import { EndpointResponse, EndpointRiskLevel } from "../../types";

interface EndpointEditModalProps {
  endpoint: EndpointResponse | null;
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (updated: EndpointResponse) => void;
}

export const EndpointEditModal: React.FC<EndpointEditModalProps> = ({
  endpoint,
  isOpen,
  onClose,
  onSuccess,
}) => {
  const [authRequired, setAuthRequired] = useState<boolean>(true);
  const [riskLevel, setRiskLevel] = useState<EndpointRiskLevel>("UNASSESSED");
  const [responseCodesText, setResponseCodesText] = useState<string>("200");
  const [customMetadataJson, setCustomMetadataJson] = useState<string>("{}");
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    if (isOpen && endpoint) {
      setAuthRequired(endpoint.auth_required);
      setRiskLevel(endpoint.risk_level);
      setResponseCodesText(
        endpoint.response_codes && endpoint.response_codes.length > 0
          ? endpoint.response_codes.join(", ")
          : "200"
      );
      setCustomMetadataJson(
        endpoint.raw_metadata && Object.keys(endpoint.raw_metadata).length > 0
          ? JSON.stringify(endpoint.raw_metadata, null, 2)
          : "{}"
      );
      setErrorMessage(null);
    }
  }, [isOpen, endpoint]);

  if (!isOpen || !endpoint) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      setIsSubmitting(true);
      setErrorMessage(null);

      // Parse response codes
      const parsedCodes = responseCodesText
        .split(",")
        .map((s) => parseInt(s.trim(), 10))
        .filter((n) => !isNaN(n));

      // Parse custom metadata JSON
      let parsedMetadata: Record<string, any> | undefined = undefined;
      if (customMetadataJson.trim() && customMetadataJson.trim() !== "{}") {
        try {
          parsedMetadata = JSON.parse(customMetadataJson);
        } catch (jsonErr: any) {
          setErrorMessage(`Invalid JSON in Custom Metadata: ${jsonErr.message}`);
          setIsSubmitting(false);
          return;
        }
      }

      const updated = await api.discovery.updateEndpoint(endpoint.id, {
        auth_required: authRequired,
        risk_level: riskLevel,
        response_codes: parsedCodes.length > 0 ? parsedCodes : undefined,
        raw_metadata: parsedMetadata,
      });

      onSuccess(updated);
      onClose();
    } catch (err: any) {
      console.error("Update endpoint error:", err);
      const detail = err.response?.data?.detail;
      setErrorMessage(typeof detail === "string" ? detail : err.message || "Failed to update endpoint.");
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title="Edit Endpoint Metadata"
      footer={
        <div className="flex justify-end gap-3 w-full">
          <button
            type="button"
            onClick={onClose}
            disabled={isSubmitting}
            className="px-4 py-2 text-xs font-medium rounded border border-slate-700 hover:bg-slate-800 text-slate-300 transition-colors"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={handleSubmit}
            disabled={isSubmitting}
            className="px-4 py-2 text-xs font-semibold rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 disabled:cursor-not-allowed text-white flex items-center gap-2 transition-colors"
          >
            {isSubmitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            {isSubmitting ? "Saving..." : "Save Changes"}
          </button>
        </div>
      }
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        {errorMessage && (
          <div className="p-3 rounded bg-rose-500/10 border border-rose-500/30 flex items-start gap-2.5 text-xs text-rose-300">
            <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            <span>{errorMessage}</span>
          </div>
        )}

        {/* Readonly Endpoint Header */}
        <div className="p-3 rounded bg-slate-950 border border-slate-800 text-xs">
          <div className="text-[10px] uppercase text-slate-500 mb-1">Target Endpoint</div>
          <div className="font-mono text-cyan-300 font-semibold truncate">
            {endpoint.method} {endpoint.normalized_path || endpoint.path}
          </div>
        </div>

        {/* Risk Level */}
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1">Risk Level</label>
          <select
            value={riskLevel}
            onChange={(e) => setRiskLevel(e.target.value as EndpointRiskLevel)}
            className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
          >
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="UNASSESSED">UNASSESSED</option>
          </select>
        </div>

        {/* Auth Required Toggle */}
        <div className="flex items-center justify-between p-3 rounded bg-slate-950/60 border border-slate-800">
          <div>
            <div className="text-xs font-medium text-slate-200">Authentication Required</div>
            <div className="text-[11px] text-slate-400">
              Check if this route requires an authenticated session or API token
            </div>
          </div>
          <input
            type="checkbox"
            checked={authRequired}
            onChange={(e) => setAuthRequired(e.target.checked)}
            className="w-4 h-4 rounded border-slate-700 bg-slate-900 text-cyan-500 focus:ring-0 focus:outline-none cursor-pointer"
          />
        </div>

        {/* Expected Response Codes */}
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1">
            Expected HTTP Response Codes <span className="text-slate-500">(comma-separated)</span>
          </label>
          <input
            type="text"
            value={responseCodesText}
            onChange={(e) => setResponseCodesText(e.target.value)}
            placeholder="200, 201, 400, 404"
            className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500 font-mono"
          />
        </div>

        {/* Custom Metadata JSON */}
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1">
            Custom Metadata <span className="text-slate-500">(JSON object)</span>
          </label>
          <textarea
            rows={3}
            value={customMetadataJson}
            onChange={(e) => setCustomMetadataJson(e.target.value)}
            className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500 font-mono"
          />
        </div>

        <div className="text-[11px] text-slate-500 flex items-center gap-1.5">
          <ShieldAlert className="w-3.5 h-3.5 text-slate-400" />
          <span>Tenant ownership and automated confidence scores remain immutable.</span>
        </div>
      </form>
    </Modal>
  );
};

