import React, { useState, useEffect, useCallback } from "react";
import { Link } from "react-router-dom";
import {
  Server,
  Plus,
  Globe,
  ExternalLink,
  RefreshCw,
  Archive,
  RotateCcw,
  ShieldCheck,
  ShieldAlert,
  AlertCircle,
  Filter,
} from "lucide-react";
import { PageHeader } from "../components/common/PageHeader";
import { EmptyState } from "../components/common/EmptyState";
import { LoadingSpinner } from "../components/common/LoadingSpinner";
import {
  RegisterApplicationModal,
  ArchiveRestoreModal,
} from "../components/applications";
import { api } from "../services/api";
import { useAuthStore } from "../stores/authStore";
import { ApplicationResponse } from "../types";

export const ApplicationsPage: React.FC = () => {
  const { userRole } = useAuthStore();
  const [apps, setApps] = useState<ApplicationResponse[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Filters
  const [search, setSearch] = useState("");
  const [appTypeFilter, setAppTypeFilter] = useState<string>("ALL");
  const [includeArchived, setIncludeArchived] = useState(false);

  // Modals
  const [isRegisterModalOpen, setIsRegisterModalOpen] = useState(false);
  const [targetForArchiveModal, setTargetForArchiveModal] = useState<ApplicationResponse | null>(null);
  const [archiveModalAction, setArchiveModalAction] = useState<"archive" | "restore">("archive");

  // Role permissions
  const canRegister = userRole === "ADMIN" || userRole === "SECURITY_ENGINEER" || userRole === "DEVELOPER";
  const canArchive = userRole === "ADMIN" || userRole === "SECURITY_ENGINEER";

  const fetchApps = useCallback(async () => {
    try {
      setIsLoading(true);
      setError(null);
      const params: {
        include_archived?: boolean;
        app_type?: string;
        search?: string;
      } = {
        include_archived: includeArchived,
      };
      if (appTypeFilter !== "ALL") {
        params.app_type = appTypeFilter;
      }
      if (search.trim()) {
        params.search = search.trim();
      }

      const data = await api.applications.list(params);
      setApps(data);
    } catch (err: any) {
      console.error("Error fetching applications:", err);
      setError(err.response?.data?.detail || err.message || "Failed to load applications from backend.");
      setApps([]);
    } finally {
      setIsLoading(false);
    }
  }, [includeArchived, appTypeFilter, search]);

  useEffect(() => {
    fetchApps();
  }, [fetchApps]);

  const handleOpenArchiveModal = (app: ApplicationResponse, action: "archive" | "restore") => {
    setTargetForArchiveModal(app);
    setArchiveModalAction(action);
  };

  const formatProfilingStatus = (status: string) => {
    switch (status) {
      case "PROFILED":
        return { label: "PROFILED", style: "bg-emerald-500/10 text-emerald-400 border-emerald-500/30" };
      case "PROFILING_IN_PROGRESS":
        return { label: "IN PROGRESS", style: "bg-cyan-500/10 text-cyan-400 border-cyan-500/30 animate-pulse" };
      case "ERROR":
        return { label: "ERROR", style: "bg-rose-500/10 text-rose-400 border-rose-500/30" };
      case "DISCOVERY_READY":
        return { label: "DISCOVERY READY", style: "bg-blue-500/10 text-blue-400 border-blue-500/30" };
      case "UNPROFILED":
      default:
        return { label: "UNPROFILED", style: "bg-slate-500/10 text-slate-400 border-slate-500/30" };
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Target Applications"
        description="Register and manage authorized target applications for autonomous security profiling and testing."
        actions={
          <div className="flex items-center gap-2">
            <button
              onClick={fetchApps}
              title="Refresh applications list"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-800 hover:bg-slate-800 text-slate-300 font-mono text-xs transition-colors"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? "animate-spin text-cyan-400" : ""}`} />
              <span>Refresh</span>
            </button>

            {canRegister && (
              <button
                onClick={() => setIsRegisterModalOpen(true)}
                className="inline-flex items-center gap-2 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs transition-colors"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Register Application</span>
              </button>
            )}
          </div>
        }
      />

      {/* Filter and Search Bar */}
      <div className="bg-phantom-900 border border-slate-800 rounded-lg p-4 flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
        <div className="flex-1 flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
          {/* Search Input */}
          <div className="relative flex-1">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by application name or URL..."
              className="w-full pl-3 pr-3 py-2 bg-phantom-950 border border-slate-800 rounded text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono"
            />
          </div>

          {/* Type Filter */}
          <div className="flex items-center gap-2">
            <Filter className="w-3.5 h-3.5 text-slate-500 shrink-0" />
            <select
              value={appTypeFilter}
              onChange={(e) => setAppTypeFilter(e.target.value)}
              className="px-2.5 py-2 bg-phantom-950 border border-slate-800 rounded text-xs text-slate-300 font-mono focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Application Types</option>
              <option value="WEB_APP">Web Application</option>
              <option value="REST_API">REST API</option>
              <option value="GRAPHQL_API">GraphQL API</option>
              <option value="MOBILE_BACKEND">Mobile Backend</option>
              <option value="MICROSERVICE">Microservice</option>
            </select>
          </div>
        </div>

        {/* Archived Toggle */}
        <label className="flex items-center gap-2 text-xs font-mono text-slate-400 cursor-pointer select-none">
          <input
            type="checkbox"
            checked={includeArchived}
            onChange={(e) => setIncludeArchived(e.target.checked)}
            className="w-3.5 h-3.5 rounded bg-phantom-950 border-slate-700 text-cyan-600 focus:ring-0 focus:ring-offset-0"
          />
          <span>Show Archived ({includeArchived ? "Visible" : "Hidden"})</span>
        </label>
      </div>

      {/* Error Banner */}
      {error && (
        <div className="flex items-center justify-between p-4 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs">
          <div className="flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
          <button
            onClick={fetchApps}
            className="px-2.5 py-1 rounded border border-rose-500/30 hover:bg-rose-500/20 text-rose-200 font-mono"
          >
            Retry
          </button>
        </div>
      )}

      {/* Content State */}
      {isLoading ? (
        <LoadingSpinner />
      ) : apps.length === 0 ? (
        <EmptyState
          icon={Server}
          title="No Applications Found"
          description={
            search || appTypeFilter !== "ALL" || includeArchived
              ? "No applications matched your search filters."
              : "Register your first target application to configure authorized scope boundaries and establish application intelligence."
          }
          action={
            canRegister ? (
              <button
                onClick={() => setIsRegisterModalOpen(true)}
                className="inline-flex items-center gap-2 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs transition-colors"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Register Target Application</span>
              </button>
            ) : undefined
          }
        />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {apps.map((app) => {
            const profiling = formatProfilingStatus(app.profiling_status);
            return (
              <div
                key={app.id}
                className={`border rounded-lg p-5 flex flex-col justify-between transition-colors ${
                  app.is_archived
                    ? "bg-slate-950/40 border-slate-800/60 opacity-80"
                    : "bg-phantom-900 border-slate-800 hover:border-slate-700"
                }`}
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <h3 className="text-base font-semibold text-slate-100 truncate">{app.name}</h3>
                      <div className="flex items-center gap-1.5 mt-1">
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-300 border border-slate-700">
                          {app.app_type || "WEB_APP"}
                        </span>
                        {app.is_archived && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-amber-500/10 text-amber-400 border border-amber-500/20">
                            ARCHIVED
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="flex flex-col items-end gap-1 shrink-0">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono border ${profiling.style}`}>
                        {profiling.label}
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 text-xs text-slate-400 font-mono mt-3 break-all">
                    <Globe className="w-3.5 h-3.5 shrink-0 text-slate-500" />
                    <span className="truncate">{app.target_url}</span>
                  </div>

                  {app.description && (
                    <p className="text-xs text-slate-400 mt-2 line-clamp-2">{app.description}</p>
                  )}

                  {/* Readiness & Environments Status */}
                  <div className="mt-3 pt-3 border-t border-slate-800/60 flex items-center justify-between text-[11px] font-mono">
                    <div className="flex items-center gap-1.5">
                      {app.discovery_ready ? (
                        <>
                          <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                          <span className="text-emerald-400">Discovery Ready</span>
                        </>
                      ) : (
                        <>
                          <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                          <span className="text-amber-400">Prerequisites Pending</span>
                        </>
                      )}
                    </div>
                    <span className="text-slate-500">
                      Risk: <strong className="text-cyan-400">{app.risk_score}</strong>
                    </span>
                  </div>
                </div>

                {/* Footer Actions */}
                <div className="mt-4 pt-3 border-t border-slate-800 flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    {canArchive && (
                      app.is_archived ? (
                        <button
                          onClick={() => handleOpenArchiveModal(app, "restore")}
                          title="Restore application"
                          className="p-1 rounded text-slate-400 hover:text-cyan-400 hover:bg-slate-800 transition-colors"
                        >
                          <RotateCcw className="w-3.5 h-3.5" />
                        </button>
                      ) : (
                        <button
                          onClick={() => handleOpenArchiveModal(app, "archive")}
                          title="Archive application"
                          className="p-1 rounded text-slate-400 hover:text-amber-400 hover:bg-slate-800 transition-colors"
                        >
                          <Archive className="w-3.5 h-3.5" />
                        </button>
                      )
                    )}
                  </div>

                  <Link
                    to={`/applications/${app.id}`}
                    className="text-xs text-cyan-400 hover:text-cyan-300 font-mono flex items-center gap-1 transition-colors"
                  >
                    <span>View Profile</span>
                    <ExternalLink className="w-3 h-3" />
                  </Link>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Register Modal */}
      <RegisterApplicationModal
        isOpen={isRegisterModalOpen}
        onClose={() => setIsRegisterModalOpen(false)}
        onSuccess={() => {
          fetchApps();
        }}
      />

      {/* Archive / Restore Confirmation Modal */}
      {targetForArchiveModal && (
        <ArchiveRestoreModal
          isOpen={!!targetForArchiveModal}
          onClose={() => setTargetForArchiveModal(null)}
          onSuccess={() => {
            fetchApps();
          }}
          application={targetForArchiveModal}
          action={archiveModalAction}
        />
      )}
    </div>
  );
};
