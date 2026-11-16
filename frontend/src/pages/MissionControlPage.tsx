import React, { useState, useEffect } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Radar,
  Rocket,
  ShieldAlert,
  ShieldCheck,
  Bug,
  Activity,
  Plus,
  Play,
  FileText,
  Clock,
  ExternalLink,
  ChevronRight,
  Globe,
  Radio,
  Lock,
  Layers,
  Sparkles,
  RefreshCw,
} from "lucide-react";
import { StatusBadge, SeverityBadge } from "../components/common/Badge";
import { LoadingSpinner } from "../components/common/LoadingSpinner";
import { api } from "../services/api";
import { ScanResponse, VulnerabilityResponse, ApplicationResponse } from "../types";

export const MissionControlPage: React.FC = () => {
  const navigate = useNavigate();

  // Data states
  const [scans, setScans] = useState<ScanResponse[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityResponse[]>([]);
  const [applications, setApplications] = useState<ApplicationResponse[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  const fetchData = async () => {
    try {
      setIsLoading(true);
      const [scansData, vulnsData, appsData] = await Promise.all([
        api.scans.list().catch(() => []),
        api.vulnerabilities.list().catch(() => []),
        api.applications.list().catch(() => []),
      ]);
      setScans(scansData);
      setVulnerabilities(vulnsData);
      setApplications(appsData);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  const criticalCount = vulnerabilities.filter((v) => v.severity === "CRITICAL").length;
  const highCount = vulnerabilities.filter((v) => v.severity === "HIGH").length;
  const activeScans = scans.filter((s) => s.status === "RUNNING" || s.status === "QUEUED");

  return (
    <div className="space-y-6 pb-12">
      {/* Hero Command Banner */}
      <div className="relative overflow-hidden rounded-xl bg-gradient-to-r from-phantom-950 via-phantom-900 to-phantom-950 border border-slate-800/80 p-6 md:p-8 shadow-2xl">
        <div className="relative z-10 flex flex-wrap items-center justify-between gap-6">
          <div className="max-w-2xl">
            <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs font-mono mb-3">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
              <span>DAST OPERATIONAL RUNTIME ONLINE</span>
            </div>
            <h1 className="text-2xl md:text-3xl font-bold font-mono tracking-wide text-slate-100">
              PHANTOM-X Autonomous Security Command
            </h1>
            <p className="mt-2 text-xs md:text-sm text-slate-400 font-mono leading-relaxed">
              Give PHANTOM-X an authorized application. Watch it investigate. Understand the security risks. Get a complete, evidence-backed security report.
            </p>
          </div>

          <div className="flex items-center gap-3">
            <Link
              to="/missions/new"
              className="inline-flex items-center gap-2 px-5 py-3 rounded bg-gradient-to-r from-emerald-500 to-teal-500 hover:from-emerald-400 hover:to-teal-400 text-slate-950 font-mono font-semibold text-xs tracking-wider uppercase transition-all shadow-xl shadow-emerald-950/60 border border-emerald-300/40 glow-emerald"
            >
              <Rocket className="w-4 h-4" />
              <span>START SECURITY ASSESSMENT</span>
            </Link>
          </div>
        </div>
        <div className="absolute top-0 right-0 w-80 h-80 bg-emerald-500/5 rounded-full blur-3xl pointer-events-none" />
      </div>

      {/* High-level Operational Telemetry Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 font-mono text-xs">
        <div className="cyber-card rounded-lg p-4">
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span>ACTIVE MISSIONS</span>
            <Activity className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold text-slate-100">{activeScans.length}</div>
          <span className="text-[10px] text-cyan-400 mt-1 block">Live Swarm Execution</span>
        </div>

        <div className="cyber-card rounded-lg p-4">
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span>MONITORED TARGETS</span>
            <Globe className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold text-slate-100">{applications.length}</div>
          <span className="text-[10px] text-emerald-400 mt-1 block">Authorized App Targets</span>
        </div>

        <div className="cyber-card rounded-lg p-4">
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span>VERIFIED VULNERABILITIES</span>
            <Bug className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-bold text-rose-400">{vulnerabilities.length}</div>
          <span className="text-[10px] text-rose-400/80 mt-1 block">
            {criticalCount} Critical | {highCount} High
          </span>
        </div>

        <div className="cyber-card rounded-lg p-4">
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span>SAFETY GUARDIAN</span>
            <Lock className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold text-emerald-400">100%</div>
          <span className="text-[10px] text-emerald-400/80 mt-1 block">Scope Enforced</span>
        </div>
      </div>

      {/* Three Core Workflows Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 font-mono">
        <Link
          to="/missions/new"
          className="cyber-card rounded-lg p-5 hover:border-emerald-500/50 transition-all group"
        >
          <div className="flex items-center justify-between mb-3">
            <div className="p-2 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
              <Rocket className="w-5 h-5 group-hover:scale-110 transition-transform" />
            </div>
            <span className="text-[10px] text-emerald-400 font-semibold uppercase">Experience 1</span>
          </div>
          <h3 className="text-sm font-bold text-slate-100 mb-1">1. Launch Security Mission</h3>
          <p className="text-xs text-slate-400 leading-relaxed">
            Provide a target URL, configure authorized scope boundaries, supply test identities, and initiate testing.
          </p>
          <div className="mt-3 text-xs text-emerald-400 flex items-center gap-1 group-hover:underline">
            <span>Launch assessment</span>
            <ChevronRight className="w-3.5 h-3.5" />
          </div>
        </Link>

        <Link
          to={scans.length > 0 ? `/scans/${scans[0].id}` : "/scans"}
          className="cyber-card rounded-lg p-5 hover:border-cyan-500/50 transition-all group"
        >
          <div className="flex items-center justify-between mb-3">
            <div className="p-2 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
              <Radar className="w-5 h-5 group-hover:scale-110 transition-transform" />
            </div>
            <span className="text-[10px] text-cyan-400 font-semibold uppercase">Experience 2</span>
          </div>
          <h3 className="text-sm font-bold text-slate-100 mb-1">2. Live Autonomous Investigation</h3>
          <p className="text-xs text-slate-400 leading-relaxed">
            Observe the autonomous agent swarm investigate, model digital twins, formulate hypotheses, and execute tests.
          </p>
          <div className="mt-3 text-xs text-cyan-400 flex items-center gap-1 group-hover:underline">
            <span>Open live telemetry</span>
            <ChevronRight className="w-3.5 h-3.5" />
          </div>
        </Link>

        <Link
          to="/reports"
          className="cyber-card rounded-lg p-5 hover:border-amber-500/50 transition-all group"
        >
          <div className="flex items-center justify-between mb-3">
            <div className="p-2 rounded bg-amber-500/10 text-amber-400 border border-amber-500/30">
              <FileText className="w-5 h-5 group-hover:scale-110 transition-transform" />
            </div>
            <span className="text-[10px] text-amber-400 font-semibold uppercase">Experience 3</span>
          </div>
          <h3 className="text-sm font-bold text-slate-100 mb-1">3. Complete Security Report</h3>
          <p className="text-xs text-slate-400 leading-relaxed">
            Review executive summaries, verified proof trees, attack chains, and remediation guidance with PDF export.
          </p>
          <div className="mt-3 text-xs text-amber-400 flex items-center gap-1 group-hover:underline">
            <span>View assessment deliverable</span>
            <ChevronRight className="w-3.5 h-3.5" />
          </div>
        </Link>
      </div>

      {/* Active & Recent Missions Table */}
      <div className="cyber-card rounded-lg p-5 font-mono">
        <div className="flex items-center justify-between border-b border-slate-800/80 pb-3 mb-4">
          <div className="flex items-center gap-2">
            <Radar className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-bold text-slate-200 uppercase tracking-wide">
              Security Assessment Missions
            </h2>
          </div>
          <button
            onClick={fetchData}
            className="p-1 rounded text-slate-500 hover:text-slate-300 transition-colors"
            title="Refresh Missions"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>

        {isLoading ? (
          <LoadingSpinner />
        ) : scans.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500 border border-dashed border-slate-800 rounded">
            <p className="mb-3">No active security missions found in this workspace.</p>
            <Link
              to="/missions/new"
              className="inline-flex items-center gap-2 px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-semibold text-xs"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Initialize First Mission</span>
            </Link>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-phantom-950 text-slate-500 border-b border-slate-800">
                <tr>
                  <th className="p-3">MISSION ID</th>
                  <th className="p-3">STATUS</th>
                  <th className="p-3">PROGRESS</th>
                  <th className="p-3">FINDINGS</th>
                  <th className="p-3">TIMESTAMP</th>
                  <th className="p-3 text-right">TELEMETRY / REPORT</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {scans.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-900/40 transition-colors">
                    <td className="p-3 text-slate-200 font-semibold">
                      {s.id.slice(0, 12)}...
                    </td>
                    <td className="p-3">
                      <StatusBadge status={s.status} />
                    </td>
                    <td className="p-3">
                      <div className="flex items-center gap-2">
                        <div className="w-20 bg-slate-800 rounded-full h-1.5 overflow-hidden">
                          <div
                            className="bg-cyan-400 h-1.5 rounded-full"
                            style={{ width: `${s.progress}%` }}
                          />
                        </div>
                        <span className="text-slate-400 text-[10px]">{s.progress}%</span>
                      </div>
                    </td>
                    <td className="p-3 font-bold text-amber-400">{s.findings_count}</td>
                    <td className="p-3 text-slate-500">
                      {new Date(s.created_at).toLocaleString()}
                    </td>
                    <td className="p-3 text-right">
                      <div className="flex items-center justify-end gap-2">
                        <Link
                          to={`/scans/${s.id}`}
                          className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-400 text-[11px] transition-colors"
                        >
                          Live Telemetry
                        </Link>
                        <Link
                          to={`/reports`}
                          className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] transition-colors"
                        >
                          Report
                        </Link>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default MissionControlPage;
