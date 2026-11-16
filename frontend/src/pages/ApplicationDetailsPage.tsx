import React, { useState, useEffect, useCallback } from "react";
import { useParams, Link, useNavigate } from "react-router-dom";
import {
  Server,
  Globe,
  Radar,
  Compass,
  ArrowLeft,
  ShieldAlert,
  Cpu,
  GitBranch,
  Key,
  Edit,
  Archive,
  RotateCcw,
  Trash2,
  ExternalLink,
  Shield,
  Layers,
  Code,
  Tag,
  AlertTriangle,
} from "lucide-react";
import { PageHeader } from "../components/common/PageHeader";
import { LoadingSpinner } from "../components/common/LoadingSpinner";
import { BehavioralDigitalTwinPanel } from "../components/behavioral_digital_twin";
import { WorkflowDiscoveryPanel } from "../components/workflow_discovery";
import { RoleResourceMappingPanel } from "../components/role_resource_mapping";
import {
  UpdateApplicationModal,
  ArchiveRestoreModal,
  PurgeConfirmModal,
  DiscoveryReadinessGauge,
} from "../components/applications";
import { api } from "../services/api";
import { useAuthStore } from "../stores/authStore";
import { ApplicationResponse } from "../types";

export const ApplicationDetailsPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { userRole } = useAuthStore();

  const [app, setApp] = useState<ApplicationResponse | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<"twin" | "workflows" | "role_resource">("twin");

  // Modals
  const [isUpdateModalOpen, setIsUpdateModalOpen] = useState(false);
  const [isArchiveModalOpen, setIsArchiveModalOpen] = useState(false);
  const [archiveAction, setArchiveAction] = useState<"archive" | "restore">("archive");
  const [isPurgeModalOpen, setIsPurgeModalOpen] = useState(false);

  // Role permissions
  const canEdit = userRole === "ADMIN" || userRole === "SECURITY_ENGINEER" || userRole === "DEVELOPER";
  const canArchive = userRole === "ADMIN" || userRole === "SECURITY_ENGINEER";
  const canPurge = userRole === "ADMIN";

  const fetchApp = useCallback(async (silent = false) => {
    if (!id) return;
    try {
      if (!silent) setIsLoading(true);
      setError(null);
      const data = await api.applications.getById(id);
      setApp(data);
    } catch (err: any) {
      console.error("Failed to load application details:", err);
      setError(err.response?.data?.detail || err.message || "Application not found or inaccessible.");
    } finally {
      if (!silent) setIsLoading(false);
    }
  }, [id]);

  useEffect(() => {
    fetchApp(false);
  }, [fetchApp]);

  if (isLoading) return <LoadingSpinner />;
  if (error || !app) {
    return (
      <div className="space-y-4">
        <Link to="/applications" className="text-xs font-mono text-cyan-400 hover:text-cyan-300 flex items-center gap-1">
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Applications</span>
        </Link>
        <div className="p-6 rounded-lg bg-phantom-900 border border-slate-800 text-center space-y-3">
          <AlertTriangle className="w-8 h-8 text-amber-400 mx-auto" />
          <h2 className="text-base font-semibold text-slate-100">Application Unavailable</h2>
          <p className="text-xs text-slate-400">{error || "The requested application could not be loaded."}</p>
          <button
            onClick={() => fetchApp(false)}
            className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs transition-colors"
          >
            Retry
          </button>
        </div>
      </div>
    );
  }

  const meta = app.app_metadata || {};
  const tags: string[] = Array.isArray(meta.custom_tags) ? meta.custom_tags : [];

  return (
    <div className="space-y-6">
      {/* Back breadcrumb */}
      <div className="flex items-center justify-between">
        <Link to="/applications" className="text-xs font-mono text-slate-400 hover:text-slate-200 flex items-center gap-1">
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Applications</span>
        </Link>

        {app.is_archived && (
          <span className="px-2.5 py-0.5 rounded text-xs font-mono font-medium bg-amber-500/10 text-amber-400 border border-amber-500/30">
            APPLICATION ARCHIVED ({app.archived_at ? new Date(app.archived_at).toLocaleDateString() : "Archived"})
          </span>
        )}
      </div>

      {/* Page Header */}
      <PageHeader
        title={app.name}
        description={app.description || "Target application profiling, discovery readiness, and attack surface mapping."}
        actions={
          <div className="flex items-center flex-wrap gap-2">
            {canEdit && (
              <button
                onClick={() => setIsUpdateModalOpen(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-800 hover:bg-slate-800 text-slate-200 text-xs font-mono transition-colors"
              >
                <Edit className="w-3.5 h-3.5 text-slate-400" />
                <span>Edit Profile</span>
              </button>
            )}

            {canArchive && (
              app.is_archived ? (
                <button
                  onClick={() => {
                    setArchiveAction("restore");
                    setIsArchiveModalOpen(true);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-800 hover:bg-slate-800 text-slate-200 text-xs font-mono transition-colors"
                >
                  <RotateCcw className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Restore</span>
                </button>
              ) : (
                <button
                  onClick={() => {
                    setArchiveAction("archive");
                    setIsArchiveModalOpen(true);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-800 hover:bg-slate-800 text-slate-200 text-xs font-mono transition-colors"
                >
                  <Archive className="w-3.5 h-3.5 text-amber-400" />
                  <span>Archive</span>
                </button>
              )
            )}

            {canPurge && (
              <button
                onClick={() => setIsPurgeModalOpen(true)}
                title="Admin only: Permanently purge application"
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-rose-900/60 bg-rose-950/20 hover:bg-rose-900/30 text-rose-300 text-xs font-mono transition-colors"
              >
                <Trash2 className="w-3.5 h-3.5 text-rose-400" />
                <span>Purge</span>
              </button>
            )}

            <Link
              to={`/discovery?app_id=${app.id}`}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono border border-slate-700 transition-colors"
            >
              <Compass className="w-3.5 h-3.5" />
              <span>Explore APIs</span>
            </Link>

            <Link
              to={`/scans?app_id=${app.id}`}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs transition-colors"
            >
              <Radar className="w-3.5 h-3.5" />
              <span>Launch Scan</span>
            </Link>
          </div>
        }
      />

      {/* Top Section: Target Profile & Discovery Readiness */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column: Target Profile Details */}
        <div className="bg-phantom-900 border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-mono font-semibold text-slate-400 uppercase tracking-wider">Target Profile</h3>
            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
              {app.app_type || "WEB_APP"}
            </span>
          </div>

          <div className="text-xs space-y-3 font-mono">
            <div>
              <span className="text-slate-500 block text-[11px]">TARGET BASE URL</span>
              <a
                href={app.target_url}
                target="_blank"
                rel="noreferrer"
                className="text-cyan-400 hover:underline break-all inline-flex items-center gap-1"
              >
                <span>{app.target_url}</span>
                <ExternalLink className="w-3 h-3 shrink-0" />
              </a>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div>
                <span className="text-slate-500 block text-[11px]">STATUS</span>
                <span className={app.is_archived ? "text-amber-400" : "text-emerald-400"}>
                  {app.is_archived ? "ARCHIVED" : app.status}
                </span>
              </div>
              <div>
                <span className="text-slate-500 block text-[11px]">RISK SCORE</span>
                <span className="text-cyan-400 font-bold">{app.risk_score} / 100</span>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2 pt-2 border-t border-slate-800/80">
              <div>
                <span className="text-slate-500 block text-[11px]">PROFILING STATUS</span>
                <span className="text-slate-200">{app.profiling_status}</span>
              </div>
              <div>
                <span className="text-slate-500 block text-[11px]">DISCOVERY READY</span>
                <span className={app.discovery_ready ? "text-emerald-400" : "text-amber-400"}>
                  {app.discovery_ready ? "YES" : "NO"}
                </span>
              </div>
            </div>

            <div className="pt-2 border-t border-slate-800/80 text-[11px] text-slate-500">
              <div>Registered: {new Date(app.created_at).toLocaleString()}</div>
              <div>Updated: {new Date(app.updated_at).toLocaleString()}</div>
            </div>

            {/* Environments */}
            {app.environments && app.environments.length > 0 && (
              <div className="pt-2 border-t border-slate-800/80">
                <span className="text-slate-500 block text-[11px] mb-1">ENVIRONMENTS ({app.environments.length})</span>
                <div className="space-y-1">
                  {app.environments.map((env) => (
                    <div key={env.id} className="flex items-center justify-between text-[11px] bg-slate-950/60 px-2 py-1 rounded border border-slate-800/60">
                      <span className="text-slate-200">{env.name}</span>
                      <span className="text-slate-400 text-[10px] uppercase font-mono">{env.env_type}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Metadata Tags */}
            {(meta.framework || meta.tech_stack || meta.business_criticality || tags.length > 0) && (
              <div className="pt-2 border-t border-slate-800/80 space-y-2">
                <span className="text-slate-500 block text-[11px]">METADATA ATTRIBUTES</span>
                <div className="flex flex-wrap gap-1.5">
                  {meta.framework && (
                    <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-800 text-slate-300 border border-slate-700">
                      Framework: {meta.framework}
                    </span>
                  )}
                  {meta.tech_stack && (
                    <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-800 text-slate-300 border border-slate-700">
                      Stack: {meta.tech_stack}
                    </span>
                  )}
                  {meta.business_criticality && (
                    <span className="px-1.5 py-0.5 rounded text-[10px] bg-amber-500/10 text-amber-400 border border-amber-500/20">
                      Criticality: {meta.business_criticality}
                    </span>
                  )}
                  {tags.map((tag, idx) => (
                    <span key={idx} className="px-1.5 py-0.5 rounded text-[10px] bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
                      #{tag}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Middle & Right: Readiness Gauge & Scope Summary */}
        <div className="lg:col-span-2 space-y-4">
          <DiscoveryReadinessGauge applicationId={app.id} onRefresh={() => fetchApp(true)} />

          {/* Scope Policy Summary */}
          {app.scope_policy && (
            <div className="bg-phantom-900 border border-slate-800 rounded-lg p-4">
              <div className="flex items-center justify-between mb-3">
                <div className="flex items-center gap-2">
                  <Shield className="w-4 h-4 text-cyan-400" />
                  <h4 className="text-xs font-mono font-semibold text-slate-300 uppercase tracking-wider">
                    Associated Scope Policy Summary
                  </h4>
                </div>
                <div className="flex items-center gap-2">
                  <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-300 border border-slate-700">
                    Domain: {app.scope_policy.target_domain}
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-mono">
                <div className="p-2.5 rounded bg-slate-950/60 border border-slate-800/80">
                  <span className="text-slate-500 block text-[10px]">SCOPE STATUS</span>
                  <span className={app.scope_policy.scope_status === "ACTIVE" ? "text-emerald-400 font-semibold" : "text-amber-400 font-semibold"}>
                    {app.scope_policy.scope_status}
                  </span>
                </div>

                <div className="p-2.5 rounded bg-slate-950/60 border border-slate-800/80">
                  <span className="text-slate-500 block text-[10px]">AUTHORIZATION STATUS</span>
                  <span className={app.scope_policy.authorization_status === "AUTHORIZED" ? "text-emerald-400 font-semibold" : "text-amber-400 font-semibold"}>
                    {app.scope_policy.authorization_status}
                  </span>
                </div>

                <div className="p-2.5 rounded bg-slate-950/60 border border-slate-800/80">
                  <span className="text-slate-500 block text-[10px]">PERMITTED PATHS</span>
                  <span className="text-slate-200">
                    {app.scope_policy.permitted_paths && app.scope_policy.permitted_paths.length > 0
                      ? `${app.scope_policy.permitted_paths.length} configured`
                      : "0 paths (Pending Feature 26)"}
                  </span>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Feature 4, 5, 6 Panels */}
      <div className="space-y-4 pt-2">
        {/* Tab Navigation */}
        <div className="flex items-center gap-2 border-b border-slate-800 pb-2">
          <button
            onClick={() => setActiveTab("twin")}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono transition-colors ${
              activeTab === "twin"
                ? "bg-cyan-600/20 text-cyan-400 border border-cyan-800/60 font-semibold"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60 border border-transparent"
            }`}
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>Behavioral Digital Twin</span>
          </button>
          <button
            onClick={() => setActiveTab("workflows")}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono transition-colors ${
              activeTab === "workflows"
                ? "bg-cyan-600/20 text-cyan-400 border border-cyan-800/60 font-semibold"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60 border border-transparent"
            }`}
          >
            <GitBranch className="w-3.5 h-3.5" />
            <span>Workflow Discovery</span>
          </button>
          <button
            onClick={() => setActiveTab("role_resource")}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono transition-colors ${
              activeTab === "role_resource"
                ? "bg-cyan-600/20 text-cyan-400 border border-cyan-800/60 font-semibold"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/60 border border-transparent"
            }`}
          >
            <Key className="w-3.5 h-3.5" />
            <span>Role &amp; Resource Mapping</span>
          </button>
        </div>

        {/* Panel Display */}
        {activeTab === "twin" ? (
          <BehavioralDigitalTwinPanel applicationId={app.id} />
        ) : activeTab === "workflows" ? (
          <WorkflowDiscoveryPanel applicationId={app.id} />
        ) : (
          <RoleResourceMappingPanel applicationId={app.id} />
        )}
      </div>

      {/* Modals */}
      {isUpdateModalOpen && (
        <UpdateApplicationModal
          isOpen={isUpdateModalOpen}
          onClose={() => setIsUpdateModalOpen(false)}
          onSuccess={() => {
            fetchApp();
          }}
          application={app}
        />
      )}

      {isArchiveModalOpen && (
        <ArchiveRestoreModal
          isOpen={isArchiveModalOpen}
          onClose={() => setIsArchiveModalOpen(false)}
          onSuccess={() => {
            fetchApp();
          }}
          application={app}
          action={archiveAction}
        />
      )}

      {isPurgeModalOpen && (
        <PurgeConfirmModal
          isOpen={isPurgeModalOpen}
          onClose={() => setIsPurgeModalOpen(false)}
          onSuccess={() => {
            navigate("/applications");
          }}
          application={app}
        />
      )}
    </div>
  );
};
