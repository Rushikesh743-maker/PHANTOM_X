import React, { useState, useEffect } from "react";
import { Globe, ShieldCheck, AlertCircle, CheckCircle2, Loader2 } from "lucide-react";
import { Modal } from "../common/Modal";
import { api } from "../../services/api";
import { ApplicationResponse, SpecificationUploadResponse } from "../../types";

interface SpecificationUrlModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (response: SpecificationUploadResponse) => void;
  applications: ApplicationResponse[];
  selectedAppId: string;
}

export const SpecificationUrlModal: React.FC<SpecificationUrlModalProps> = ({
  isOpen,
  onClose,
  onSuccess,
  applications,
  selectedAppId,
}) => {
  const [appId, setAppId] = useState<string>(selectedAppId || "");
  const [envId, setEnvId] = useState<string>("");
  const [sourceUrl, setSourceUrl] = useState<string>("");
  const [specType, setSpecType] = useState<string>("");
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [result, setResult] = useState<SpecificationUploadResponse | null>(null);

  useEffect(() => {
    if (isOpen) {
      setAppId(selectedAppId || (applications.length > 0 ? applications[0].id : ""));
      setEnvId("");
      setSourceUrl("");
      setSpecType("");
      setErrorMessage(null);
      setResult(null);
    }
  }, [isOpen, selectedAppId, applications]);

  const selectedApp = applications.find((a) => a.id === appId);
  const environments = selectedApp?.environments || [];

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!appId) {
      setErrorMessage("Please select a target application.");
      return;
    }
    if (!sourceUrl.trim()) {
      setErrorMessage("Please enter a valid specification URL.");
      return;
    }

    try {
      setIsSubmitting(true);
      setErrorMessage(null);
      const res = await api.discovery.importSpecificationUrl({
        application_id: appId,
        source_url: sourceUrl.trim(),
        environment_id: envId ? envId : undefined,
        spec_type: specType ? specType : undefined,
      });
      setResult(res);
      onSuccess(res);
    } catch (err: any) {
      console.error("Fetch specification URL error:", err);
      const detail = err.response?.data?.detail;
      setErrorMessage(typeof detail === "string" ? detail : err.message || "Failed to fetch specification from URL.");
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title="Fetch Specification from Remote URL"
      footer={
        result ? (
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 text-xs font-semibold rounded bg-cyan-600 hover:bg-cyan-500 text-white transition-colors"
          >
            Done
          </button>
        ) : (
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
              disabled={isSubmitting || !sourceUrl.trim() || !appId}
              className="px-4 py-2 text-xs font-semibold rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 disabled:cursor-not-allowed text-white flex items-center gap-2 transition-colors"
            >
              {isSubmitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              {isSubmitting ? "Fetching & Ingesting..." : "Fetch & Ingest"}
            </button>
          </div>
        )
      }
    >
      {result ? (
        <div className="space-y-4">
          <div className="p-4 rounded-lg bg-emerald-500/10 border border-emerald-500/30 flex items-start gap-3">
            <CheckCircle2 className="w-5 h-5 text-emerald-400 mt-0.5 shrink-0" />
            <div>
              <h4 className="text-sm font-semibold text-emerald-300">Specification Fetched Successfully</h4>
              <p className="text-xs text-emerald-200/80 mt-1">
                Ingested from <span className="font-mono break-all">{sourceUrl}</span>.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3 p-3 bg-slate-900/60 rounded border border-slate-800 text-center">
            <div>
              <div className="text-xs text-slate-400">Discovered</div>
              <div className="text-lg font-bold text-slate-100">{result.endpoints_discovered}</div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Created</div>
              <div className="text-lg font-bold text-cyan-400">{result.endpoints_created}</div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Updated</div>
              <div className="text-lg font-bold text-amber-400">{result.endpoints_updated}</div>
            </div>
          </div>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="space-y-4">
          {errorMessage && (
            <div className="p-3 rounded bg-rose-500/10 border border-rose-500/30 flex items-start gap-2.5 text-xs text-rose-300">
              <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <span>{errorMessage}</span>
            </div>
          )}

          {/* Scope Protection Warning */}
          <div className="p-3 rounded bg-cyan-950/40 border border-cyan-800/40 flex items-start gap-2.5 text-xs text-cyan-300">
            <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
            <div className="space-y-0.5">
              <div className="font-medium text-cyan-200">Scope-Controlled Ingestion</div>
              <div className="text-[11px] text-cyan-300/80">
                Outbound requests are strictly guarded against SSRF. Target hosts must match the application authorization domain.
              </div>
            </div>
          </div>

          {/* Application Selector */}
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Target Application <span className="text-rose-400">*</span>
            </label>
            <select
              value={appId}
              onChange={(e) => {
                setAppId(e.target.value);
                setEnvId("");
              }}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
              required
            >
              <option value="" disabled>
                Select target application...
              </option>
              {applications.map((app) => (
                <option key={app.id} value={app.id}>
                  {app.name} ({app.target_url})
                </option>
              ))}
            </select>
          </div>

          {/* Environment Selector (Optional) */}
          {environments.length > 0 && (
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Environment <span className="text-slate-500">(Optional)</span>
              </label>
              <select
                value={envId}
                onChange={(e) => setEnvId(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
              >
                <option value="">Default (Application Target URL)</option>
                {environments.map((env) => (
                  <option key={env.id} value={env.id}>
                    {env.name} ({env.base_url}) - {env.env_type}
                  </option>
                ))}
              </select>
            </div>
          )}

          {/* URL Input */}
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Remote Specification URL <span className="text-rose-400">*</span>
            </label>
            <div className="relative">
              <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-500">
                <Globe className="w-4 h-4" />
              </div>
              <input
                type="url"
                value={sourceUrl}
                onChange={(e) => setSourceUrl(e.target.value)}
                placeholder="https://api.example.com/openapi.json"
                className="w-full pl-9 pr-3 py-2 bg-slate-950 border border-slate-800 rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                required
              />
            </div>
          </div>

          {/* Spec Type (Optional) */}
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Format Hint <span className="text-slate-500">(Optional)</span>
            </label>
            <select
              value={specType}
              onChange={(e) => setSpecType(e.target.value)}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="">Auto-Detect Format</option>
              <option value="OPENAPI_V3">OpenAPI 3.0 / 3.1</option>
              <option value="OPENAPI_V2">Swagger 2.0</option>
              <option value="POSTMAN">Postman Collection</option>
            </select>
          </div>
        </form>
      )}
    </Modal>
  );
};

