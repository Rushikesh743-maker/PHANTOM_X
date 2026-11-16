import React, { useState, useEffect, useCallback } from "react";
import { GitFork, ArrowRight, ArrowLeftRight, Loader2, AlertCircle, RefreshCw, X } from "lucide-react";
import { api } from "../../services/api";
import { ResourceRelationshipResponse } from "../../types";

interface ResourceRelationshipsPanelProps {
  applicationId: string;
  applicationName: string;
  isOpen: boolean;
  onClose: () => void;
}

export const ResourceRelationshipsPanel: React.FC<ResourceRelationshipsPanelProps> = ({
  applicationId,
  applicationName,
  isOpen,
  onClose,
}) => {
  const [relationships, setRelationships] = useState<ResourceRelationshipResponse[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const fetchRelationships = useCallback(async () => {
    if (!applicationId) return;
    try {
      setIsLoading(true);
      setErrorMessage(null);
      const data = await api.discovery.listRelationships({ application_id: applicationId });
      setRelationships(data);
    } catch (err: any) {
      console.error("Fetch resource relationships error:", err);
      const detail = err.response?.data?.detail;
      setErrorMessage(typeof detail === "string" ? detail : err.message || "Failed to load resource relationships.");
      setRelationships([]);
    } finally {
      setIsLoading(false);
    }
  }, [applicationId]);

  useEffect(() => {
    if (isOpen && applicationId) {
      fetchRelationships();
    }
  }, [isOpen, applicationId, fetchRelationships]);

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 overflow-hidden bg-black/60 backdrop-blur-sm flex justify-end">
      <div className="w-full max-w-xl bg-phantom-900 border-l border-slate-800 h-full flex flex-col shadow-2xl animate-in slide-in-from-right duration-200">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between bg-phantom-950/40">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <GitFork className="w-4 h-4 text-cyan-400" />
              <h2 className="text-base font-semibold text-slate-100">Discovered Resource Hierarchy</h2>
            </div>
            <p className="text-xs text-slate-400 truncate">
              Application: <span className="text-slate-200 font-medium">{applicationName}</span>
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={fetchRelationships}
              disabled={isLoading}
              className="p-1 rounded text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
              title="Refresh relationships"
            >
              <RefreshCw className={`w-4 h-4 ${isLoading ? "animate-spin" : ""}`} />
            </button>
            <button
              onClick={onClose}
              className="p-1 rounded text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Content */}
        <div className="flex-1 overflow-y-auto p-6 space-y-4 text-xs text-slate-300">
          {errorMessage && (
            <div className="p-3 rounded bg-rose-500/10 border border-rose-500/30 flex items-start gap-2.5 text-xs text-rose-300">
              <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <span>{errorMessage}</span>
            </div>
          )}

          {isLoading ? (
            <div className="py-12 flex flex-col items-center justify-center text-slate-500">
              <Loader2 className="w-6 h-6 animate-spin mb-2 text-cyan-500" />
              <span>Loading resource relationships...</span>
            </div>
          ) : relationships.length === 0 ? (
            <div className="py-12 text-center border border-dashed border-slate-800 rounded-lg p-6 space-y-2">
              <GitFork className="w-8 h-8 text-slate-600 mx-auto" />
              <div className="text-sm font-medium text-slate-400">No Resource Relationships Discovered</div>
              <div className="text-xs text-slate-500 max-w-sm mx-auto">
                Resource hierarchies (e.g. parent-child containment and resource dependencies) are synthesized from parsed OpenAPI paths and crawl observations.
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="text-xs text-slate-400">
                Found <span className="text-cyan-400 font-semibold">{relationships.length}</span> resource relationships
              </div>
              <div className="space-y-2">
                {relationships.map((rel) => (
                  <div
                    key={rel.id}
                    className="p-3 bg-slate-950/70 border border-slate-800 rounded flex items-center justify-between hover:border-slate-700 transition-colors"
                  >
                    <div className="flex items-center gap-3 overflow-hidden">
                      <div className="px-2.5 py-1 bg-cyan-950/60 border border-cyan-800/60 rounded font-mono font-medium text-cyan-300">
                        {rel.source_resource}
                      </div>

                      <div className="flex items-center gap-1 text-slate-500">
                        {rel.is_bidirectional ? (
                          <ArrowLeftRight className="w-4 h-4 text-amber-400" />
                        ) : (
                          <ArrowRight className="w-4 h-4 text-cyan-400" />
                        )}
                        <span className="text-[10px] uppercase font-semibold text-slate-400">
                          {rel.relationship_type}
                        </span>
                      </div>

                      <div className="px-2.5 py-1 bg-purple-950/60 border border-purple-800/60 rounded font-mono font-medium text-purple-300">
                        {rel.target_resource}
                      </div>
                    </div>

                    <div className="text-[10px] text-slate-500">
                      {new Date(rel.created_at).toLocaleDateString()}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

