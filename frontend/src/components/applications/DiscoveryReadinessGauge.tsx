import React, { useState, useEffect } from "react";
import { CheckCircle2, XCircle, AlertTriangle, RefreshCw, ShieldCheck, ShieldAlert, Info } from "lucide-react";
import { api } from "../../services/api";
import { DiscoveryReadinessResponse } from "../../types";

interface DiscoveryReadinessGaugeProps {
  applicationId: string;
  initialReadiness?: DiscoveryReadinessResponse | null;
  onRefresh?: () => void;
}

interface PrerequisiteCheck {
  id: string;
  label: string;
  description: string;
  isSatisfied: boolean;
  issueDetail?: string;
}

export const DiscoveryReadinessGauge: React.FC<DiscoveryReadinessGaugeProps> = ({
  applicationId,
  initialReadiness,
  onRefresh,
}) => {
  const [readiness, setReadiness] = useState<DiscoveryReadinessResponse | null>(
    initialReadiness || null
  );
  const [isLoading, setIsLoading] = useState(!initialReadiness);
  const [error, setError] = useState<string | null>(null);

  const fetchReadiness = async () => {
    try {
      setIsLoading(true);
      setError(null);
      const data = await api.applications.getReadiness(applicationId);
      setReadiness(data);
    } catch (err: any) {
      setError(err.response?.data?.detail || err.message || "Failed to assess discovery readiness");
    } finally {
      setIsLoading(false);
    }
  };

  const handleManualRefresh = async () => {
    await fetchReadiness();
    if (onRefresh) onRefresh();
  };

  useEffect(() => {
    if (initialReadiness) {
      setReadiness(initialReadiness);
    } else {
      fetchReadiness();
    }
  }, [applicationId, initialReadiness]);

  const missingList = readiness?.missing_prerequisites || [];

  // Map the 6 canonical prerequisites against missing items
  const checks: PrerequisiteCheck[] = [
    {
      id: "active_lifecycle",
      label: "Application Lifecycle Active",
      description: "Application is active and not archived.",
      isSatisfied: !missingList.some(
        (m) => m.toLowerCase().includes("archived") || m.toLowerCase().includes("inactive")
      ),
      issueDetail: missingList.find(
        (m) => m.toLowerCase().includes("archived") || m.toLowerCase().includes("inactive")
      ),
    },
    {
      id: "valid_target_url",
      label: "Target Base URL Validated",
      description: "Target URL has valid HTTP/HTTPS syntax and non-prohibited host.",
      isSatisfied: !missingList.some((m) => m.toLowerCase().includes("target url")),
      issueDetail: missingList.find((m) => m.toLowerCase().includes("target url")),
    },
    {
      id: "active_environment",
      label: "Active Environment Configured",
      description: "At least one target environment tier is registered.",
      isSatisfied: !missingList.some((m) => m.toLowerCase().includes("environment")),
      issueDetail: missingList.find((m) => m.toLowerCase().includes("environment")),
    },
    {
      id: "scope_policy_active",
      label: "Scope Policy Active",
      description: "Scope policy exists with ACTIVE status.",
      isSatisfied: !missingList.some(
        (m) => m.toLowerCase().includes("scope policy") || m.toLowerCase().includes("scope not active")
      ),
      issueDetail: missingList.find(
        (m) => m.toLowerCase().includes("scope policy") || m.toLowerCase().includes("scope not active")
      ),
    },
    {
      id: "scope_authorized",
      label: "Scope Authorized & Unexpired",
      description: "Authorization status is AUTHORIZED and within valid time window.",
      isSatisfied: !missingList.some(
        (m) => m.toLowerCase().includes("authorization") || m.toLowerCase().includes("window has expired")
      ),
      issueDetail: missingList.find(
        (m) => m.toLowerCase().includes("authorization") || m.toLowerCase().includes("window has expired")
      ),
    },
    {
      id: "permitted_paths",
      label: "Permitted Paths Configured",
      description: "At least one target endpoint path is explicitly permitted.",
      isSatisfied: !missingList.some((m) => m.toLowerCase().includes("permitted path")),
      issueDetail: missingList.find((m) => m.toLowerCase().includes("permitted path")),
    },
  ];

  const satisfiedCount = checks.filter((c) => c.isSatisfied).length;
  const isReady = readiness ? readiness.discovery_ready : false;

  return (
    <div className="bg-phantom-900 border border-slate-800 rounded-lg p-5 space-y-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          {isReady ? (
            <ShieldCheck className="w-5 h-5 text-emerald-400" />
          ) : (
            <ShieldAlert className="w-5 h-5 text-amber-400" />
          )}
          <div>
            <h3 className="text-sm font-semibold text-slate-100">Discovery Readiness</h3>
            <span className="text-[11px] font-mono text-slate-400">
              {satisfiedCount} of 6 prerequisites satisfied
            </span>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <span
            className={`px-2.5 py-1 rounded text-xs font-mono font-semibold border ${
              isReady
                ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/30"
                : "bg-amber-500/10 text-amber-400 border-amber-500/30"
            }`}
          >
            {isReady ? "DISCOVERY READY" : "PREREQUISITES PENDING"}
          </span>

          <button
            type="button"
            onClick={handleManualRefresh}
            disabled={isLoading}
            title="Re-evaluate Readiness"
            className="p-1.5 rounded border border-slate-800 hover:bg-slate-800 text-slate-400 hover:text-slate-200 transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? "animate-spin text-cyan-400" : ""}`} />
          </button>
        </div>
      </div>

      {/* Progress Bar */}
      <div className="w-full bg-slate-950 rounded-full h-1.5 border border-slate-800 overflow-hidden">
        <div
          className={`h-full transition-all duration-300 ${
            isReady ? "bg-emerald-500" : "bg-amber-500"
          }`}
          style={{ width: `${(satisfiedCount / 6) * 100}%` }}
        />
      </div>

      {error && (
        <div className="p-3 rounded bg-rose-500/10 border border-rose-500/20 text-rose-300 text-xs">
          {error}
        </div>
      )}

      {/* Checklist */}
      <div className="space-y-2 pt-1">
        {checks.map((check) => (
          <div
            key={check.id}
            className={`flex items-start gap-2.5 p-2 rounded border text-xs transition-colors ${
              check.isSatisfied
                ? "bg-emerald-950/10 border-emerald-900/30 text-slate-300"
                : "bg-amber-950/15 border-amber-900/30 text-slate-300"
            }`}
          >
            {check.isSatisfied ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            ) : (
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            )}
            <div className="flex-1">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-200">{check.label}</span>
                <span
                  className={`font-mono text-[10px] ${
                    check.isSatisfied ? "text-emerald-400" : "text-amber-400"
                  }`}
                >
                  {check.isSatisfied ? "PASS" : "ACTION REQUIRED"}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 mt-0.5">{check.description}</p>
              {!check.isSatisfied && check.issueDetail && (
                <p className="text-[11px] font-mono text-amber-300 mt-1">
                  Issue: {check.issueDetail}
                </p>
              )}
            </div>
          </div>
        ))}
      </div>

      {/* Mandatory Safety Notice */}
      <div className="flex items-start gap-2 p-3 rounded bg-slate-950/80 border border-slate-800 text-[11px] text-slate-400">
        <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
        <div>
          <span className="font-semibold text-slate-300 block">Security Boundary Notice</span>
          <span>
            Discovery readiness verifies target and policy prerequisites passively without network traffic.
            It is <strong>not</strong> authorization to execute active penetration tests, attacks, or intrusive scans.
            Scope execution safety is independently validated during workflow discovery and active testing.
          </span>
        </div>
      </div>
    </div>
  );
};
