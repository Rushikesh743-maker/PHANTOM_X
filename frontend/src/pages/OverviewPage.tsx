import React, { useState, useEffect } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Shield,
  ArrowRight,
  ExternalLink,
  ChevronRight,
  RefreshCw,
  Search,
  Filter,
  Activity,
  Layers,
  Terminal,
  Cpu,
  Lock,
  GitBranch,
  Split,
  Binary,
  CheckCircle2,
  AlertTriangle,
  Play,
  Database,
  KeyRound,
  FileCheck,
} from "lucide-react";
import { api } from "../services/api";
import { ScanResponse, ApplicationResponse } from "../types";
import { PhantomIntelligenceCore } from "../components/common/PhantomIntelligenceCore";

const STATUS_CONFIG: Record<
  string,
  { label: string; textClass: string; bgClass: string; borderClass: string; dotClass: string }
> = {
  RUNNING: {
    label: "EXECUTING",
    textClass: "text-[#00E6A0]",
    bgClass: "bg-[#00E6A0]/10",
    borderClass: "border-[#00E6A0]/30",
    dotClass: "bg-[#00E6A0] animate-pulse",
  },
  QUEUED: {
    label: "DISPATCHED",
    textClass: "text-[#28C7F0]",
    bgClass: "bg-[#28C7F0]/10",
    borderClass: "border-[#28C7F0]/30",
    dotClass: "bg-[#28C7F0]",
  },
  COMPLETED: {
    label: "CONCLUDED",
    textClass: "text-[#91A1B4]",
    bgClass: "bg-[#111D2B]",
    borderClass: "border-[#1D2B3A]",
    dotClass: "bg-[#91A1B4]",
  },
  FAILED: {
    label: "ABORTED",
    textClass: "text-[#FF4558]",
    bgClass: "bg-[#FF4558]/10",
    borderClass: "border-[#FF4558]/30",
    dotClass: "bg-[#FF4558]",
  },
  PAUSED: {
    label: "STANDBY",
    textClass: "text-[#E9BA55]",
    bgClass: "bg-[#E9BA55]/10",
    borderClass: "border-[#E9BA55]/30",
    dotClass: "bg-[#E9BA55]",
  },
};

export const OverviewPage: React.FC = () => {
  const navigate = useNavigate();

  // Real backend investigation data
  const [scans, setScans] = useState<ScanResponse[]>([]);
  const [applications, setApplications] = useState<ApplicationResponse[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState<"ALL" | "RUNNING" | "COMPLETED">("ALL");
  const [searchQuery, setSearchQuery] = useState("");

  const fetchData = async () => {
    setIsLoading(true);
    try {
      const [scansData, appsData] = await Promise.all([
        api.scans.list().catch(() => [] as ScanResponse[]),
        api.applications.list().catch(() => [] as ApplicationResponse[]),
      ]);
      setScans(scansData || []);
      setApplications(appsData || []);
    } catch {
      // Keep robust
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  const getAppName = (appId: string): string => {
    const found = applications.find((a) => a.id === appId);
    return found ? found.name : "Target System";
  };

  const getAppUrl = (appId: string): string => {
    const found = applications.find((a) => a.id === appId);
    return found ? found.target_url : "—";
  };

  const filteredScans = scans
    .filter((s) => {
      if (statusFilter === "RUNNING") return s.status === "RUNNING";
      if (statusFilter === "COMPLETED") return s.status === "COMPLETED";
      return true;
    })
    .filter((s) => {
      if (!searchQuery) return true;
      const appName = getAppName(s.application_id).toLowerCase();
      const idMatch = s.id.toLowerCase().includes(searchQuery.toLowerCase());
      return appName.includes(searchQuery.toLowerCase()) || idMatch;
    });

  return (
    <div className="bg-[#060910] text-[#F0F5F9] min-h-screen cyber-grid selection:bg-[#00E6A0]/20 selection:text-[#00E6A0]">
      {/* 2.B HERO COMPOSITION WITH PHANTOM INTELLIGENCE CORE */}
      <section className="relative pt-12 pb-20 px-4 sm:px-6 max-w-7xl mx-auto overflow-hidden border-b border-[#1D2B3A]">
        {/* Subtle grid coordinate decorations */}
        <div className="absolute top-4 left-6 font-mono text-[9px] text-[#607186] flex items-center gap-3">
          <span>// ZONE: SEC_OPS_NORTH</span>
          <span>LAT: 37.7749 LON: -122.4194</span>
          <span className="text-[#00E6A0]">[STATUS: NOMINAL]</span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
          {/* Left Column: Hero Typography & CTAs */}
          <div className="lg:col-span-7 space-y-6 z-10">
            {/* Eyebrow */}
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-[#00E6A0]/10 border border-[#00E6A0]/30 font-mono text-[10px] text-[#00E6A0] tracking-widest uppercase">
              <span className="w-1.5 h-1.5 rounded-full bg-[#00E6A0] animate-pulse" />
              AUTONOMOUS APPLICATION SECURITY INTELLIGENCE
            </div>

            {/* Main Headline */}
            <div className="space-y-1">
              <h1 className="text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight text-[#F0F5F9] leading-none">
                SEE BEYOND THE
                <br />
                ATTACK SURFACE.
              </h1>
              <h2 className="text-3xl sm:text-4xl lg:text-5xl font-extrabold tracking-tight text-[#00E6A0] leading-none">
                THINK LIKE AN ATTACKER.
              </h2>
            </div>

            {/* Description */}
            <p className="text-base sm:text-lg text-[#91A1B4] leading-relaxed max-w-2xl font-light">
              Autonomous security intelligence that discovers application behavior, reasons about vulnerabilities, and validates security weaknesses through controlled AI-driven investigations.
            </p>

            {/* Primary & Secondary Action CTAs */}
            <div className="pt-2 flex flex-wrap items-center gap-4">
              <Link
                to="/app/new-assessment"
                className="px-6 py-3.5 rounded-lg bg-[#00E6A0] hover:bg-[#00C78A] text-[#060910] font-mono font-bold text-xs tracking-wider uppercase transition-all shadow-[0_0_20px_rgba(0,230,160,0.35)] flex items-center gap-2 group"
              >
                <span>INITIATE SECURITY ASSESSMENT</span>
                <ArrowRight className="w-4 h-4 group-hover:translate-x-1 transition-transform" />
              </Link>

              <Link
                to="/app/investigations"
                className="px-6 py-3.5 rounded-lg bg-[#0E1723] hover:bg-[#111D2B] text-[#F0F5F9] border border-[#1D2B3A] hover:border-[#28C7F0]/50 font-mono text-xs tracking-wider uppercase transition-all flex items-center gap-2"
              >
                <span>EXPLORE INVESTIGATIONS</span>
                <ChevronRight className="w-4 h-4 text-[#28C7F0]" />
              </Link>
            </div>

            {/* Telemetry Metrics */}
            <div className="pt-6 grid grid-cols-3 gap-4 border-t border-[#1D2B3A]/80 max-w-lg font-mono">
              <div>
                <span className="text-[10px] text-[#607186] block">VERIFIED EXPLOITS</span>
                <span className="text-xl font-bold text-[#F0F5F9]">100%</span>
                <span className="text-[9px] text-[#00E6A0] block">Zero Hallucinations</span>
              </div>
              <div>
                <span className="text-[10px] text-[#607186] block">EXECUTION FENCE</span>
                <span className="text-xl font-bold text-[#28C7F0]">ACTIVE</span>
                <span className="text-[9px] text-[#91A1B4] block">Deterministic CAS</span>
              </div>
              <div>
                <span className="text-[10px] text-[#607186] block">ANALYSIS AGENTS</span>
                <span className="text-xl font-bold text-[#F0F5F9]">6 ENGINE</span>
                <span className="text-[9px] text-[#00E6A0] block">Collaborative</span>
              </div>
            </div>
          </div>

          {/* Right Column: 2.C Hero Centerpiece — PHANTOM INTELLIGENCE CORE */}
          <div className="lg:col-span-5 relative flex items-center justify-center">
            <PhantomIntelligenceCore />
          </div>
        </div>
      </section>

      {/* 2.D TECHNICAL INTELLIGENCE STRIP */}
      <section className="border-b border-[#1D2B3A] bg-[#090F18]/80 py-6 px-4 sm:px-6">
        <div className="max-w-7xl mx-auto grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6 font-mono">
          <div className="flex items-start gap-3 p-3 rounded-lg border border-[#1D2B3A]/60 bg-[#0E1723]/60">
            <span className="text-xs font-bold text-[#00E6A0] px-1.5 py-0.5 rounded bg-[#00E6A0]/10 border border-[#00E6A0]/30">01</span>
            <div>
              <h3 className="text-xs font-bold text-[#F0F5F9] tracking-wider">DISCOVER</h3>
              <p className="text-[11px] text-[#91A1B4] font-sans mt-0.5">Passive & active crawler scans endpoints, auth schemes, and schemas.</p>
            </div>
          </div>

          <div className="flex items-start gap-3 p-3 rounded-lg border border-[#1D2B3A]/60 bg-[#0E1723]/60">
            <span className="text-xs font-bold text-[#28C7F0] px-1.5 py-0.5 rounded bg-[#28C7F0]/10 border border-[#28C7F0]/30">02</span>
            <div>
              <h3 className="text-xs font-bold text-[#F0F5F9] tracking-wider">REASON</h3>
              <p className="text-[11px] text-[#91A1B4] font-sans mt-0.5">Neural multi-agent engine models identity graphs & vulnerability hypotheses.</p>
            </div>
          </div>

          <div className="flex items-start gap-3 p-3 rounded-lg border border-[#1D2B3A]/60 bg-[#0E1723]/60">
            <span className="text-xs font-bold text-[#E9BA55] px-1.5 py-0.5 rounded bg-[#E9BA55]/10 border border-[#E9BA55]/30">03</span>
            <div>
              <h3 className="text-xs font-bold text-[#F0F5F9] tracking-wider">VALIDATE</h3>
              <p className="text-[11px] text-[#91A1B4] font-sans mt-0.5">Counterfactual lab runs differential paired exploits under strict isolation.</p>
            </div>
          </div>

          <div className="flex items-start gap-3 p-3 rounded-lg border border-[#1D2B3A]/60 bg-[#0E1723]/60">
            <span className="text-xs font-bold text-[#00E6A0] px-1.5 py-0.5 rounded bg-[#00E6A0]/10 border border-[#00E6A0]/30">04</span>
            <div>
              <h3 className="text-xs font-bold text-[#F0F5F9] tracking-wider">VERIFY</h3>
              <p className="text-[11px] text-[#91A1B4] font-sans mt-0.5">Independent verifier confirms exact curl reproducers before final report.</p>
            </div>
          </div>
        </div>
      </section>

      {/* 2.E INTELLIGENCE SHOWCASE — 6 CORE CAPABILITIES (ASYMMETRIC LAYOUTS) */}
      <section className="py-20 px-4 sm:px-6 max-w-7xl mx-auto space-y-16 border-b border-[#1D2B3A]">
        <div className="text-center max-w-3xl mx-auto space-y-3">
          <div className="inline-flex items-center gap-1.5 text-[10px] font-mono text-[#00E6A0] tracking-widest uppercase">
            <span>[ SYSTEM CAPABILITIES ]</span>
          </div>
          <h2 className="text-3xl sm:text-4xl font-extrabold text-[#F0F5F9] tracking-tight">
            AUTONOMOUS SECURITY ENGINES
          </h2>
          <p className="text-sm text-[#91A1B4]">
            Each engine is purpose-built to eliminate guesswork, discover deep architectural flaws, and prove every assertion with cryptographic rigor.
          </p>
        </div>

        {/* Feature 1: Autonomous Test Planning (Visual Decision Tree) */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-center bg-[#0E1723] border border-[#1D2B3A] rounded-2xl p-6 sm:p-8">
          <div className="lg:col-span-5 space-y-4">
            <div className="inline-flex items-center gap-2 font-mono text-xs text-[#00E6A0]">
              <GitBranch className="w-4 h-4" />
              <span>CAPABILITY 01</span>
            </div>
            <h3 className="text-2xl font-bold text-[#F0F5F9]">Autonomous Test Planning</h3>
            <p className="text-sm text-[#91A1B4] leading-relaxed">
              Generates goal-oriented hypothesis trees based on discovered application behavior. Dynamically evaluates risk priority, eliminates unfeasible branches, and enforces safety boundaries before generating execution payloads.
            </p>
            <ul className="space-y-2 text-xs font-mono text-[#91A1B4] pt-2">
              <li className="flex items-center gap-2 text-[#F0F5F9]">
                <CheckCircle2 className="w-3.5 h-3.5 text-[#00E6A0]" /> Probabilistic target ranking with heuristic pruning
              </li>
              <li className="flex items-center gap-2 text-[#F0F5F9]">
                <CheckCircle2 className="w-3.5 h-3.5 text-[#00E6A0]" /> Automatic parameter mutation constraints
              </li>
            </ul>
          </div>
          <div className="lg:col-span-7 bg-[#111D2B] border border-[#1D2B3A] rounded-xl p-5 font-mono text-xs">
            <div className="flex items-center justify-between pb-3 border-b border-[#1D2B3A] text-[10px] text-[#607186]">
              <span>DECISION_TREE_HEURISTIC_v2</span>
              <span className="text-[#00E6A0]">EVALUATION: PASS</span>
            </div>
            <div className="py-4 space-y-3">
              <div className="p-2.5 rounded bg-[#0E1723] border border-[#1D2B3A] flex items-center justify-between">
                <span className="text-[#F0F5F9]">ROOT // Endpoint: /api/v1/workspaces/:id</span>
                <span className="text-[#00E6A0] text-[10px]">Confidence: 0.94</span>
              </div>
              <div className="ml-6 pl-4 border-l-2 border-[#1D2B3A] space-y-2">
                <div className="p-2 rounded bg-[#0E1723] border border-[#00E6A0]/40 flex items-center justify-between">
                  <span className="text-[#00E6A0]">├── Branch A: BOLA Invariant Check (Alice &rarr; Bob Workspace)</span>
                  <span className="text-xs text-[#00E6A0]">ACTIVE_TEST</span>
                </div>
                <div className="p-2 rounded bg-[#0E1723] border border-[#1D2B3A] flex items-center justify-between text-[#607186]">
                  <span>└── Branch B: Mass Assignment Mutation (/role=admin)</span>
                  <span className="text-[10px]">QUEUED</span>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Feature 2: Counterfactual Attack Laboratory (Paired Differential Comparison) */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-center bg-[#0E1723] border border-[#1D2B3A] rounded-2xl p-6 sm:p-8">
          <div className="lg:col-span-7 order-2 lg:order-1 bg-[#111D2B] border border-[#1D2B3A] rounded-xl p-5 font-mono text-xs">
            <div className="flex items-center justify-between pb-3 border-b border-[#1D2B3A] text-[10px]">
              <span className="text-[#607186]">COUNTERFACTUAL_EXPERIMENT: BOLA-049</span>
              <span className="text-[#FF4558] font-bold">DELTA DIVERGENCE DETECTED</span>
            </div>
            <div className="grid grid-cols-2 gap-3 pt-3">
              {/* Baseline Path */}
              <div className="p-3 rounded bg-[#0E1723] border border-[#1D2B3A] space-y-1.5">
                <div className="text-[10px] text-[#28C7F0] font-bold">CONTROL (ALICE)</div>
                <div className="text-[11px] text-[#91A1B4]">GET /api/documents/alice_99</div>
                <div className="text-[10px] text-[#00E6A0]">HTTP 200 OK (Owner Token)</div>
                <div className="text-[9px] text-[#607186] truncate">Bytes: 428 // Res: Valid</div>
              </div>
              {/* Treatment Attack Path */}
              <div className="p-3 rounded bg-[#0E1723] border border-[#FF4558]/40 space-y-1.5 shadow-[0_0_12px_rgba(255,69,88,0.2)]">
                <div className="text-[10px] text-[#FF4558] font-bold">ATTACK PATH (BOB TOKEN)</div>
                <div className="text-[11px] text-[#F0F5F9]">GET /api/documents/alice_99</div>
                <div className="text-[10px] text-[#FF4558] font-bold">HTTP 200 OK (LEAKED DATA)</div>
                <div className="text-[9px] text-[#FF4558] truncate">Broken Object Level Auth</div>
              </div>
            </div>
          </div>
          <div className="lg:col-span-5 order-1 lg:order-2 space-y-4">
            <div className="inline-flex items-center gap-2 font-mono text-xs text-[#28C7F0]">
              <Split className="w-4 h-4" />
              <span>CAPABILITY 02</span>
            </div>
            <h3 className="text-2xl font-bold text-[#F0F5F9]">Counterfactual Attack Laboratory</h3>
            <p className="text-sm text-[#91A1B4] leading-relaxed">
              Executes dual-identity experiments under identical environment conditions. Compares control and treatment responses side-by-side to mathematically isolate authorization leaks without false positives.
            </p>
          </div>
        </div>

        {/* Feature 3: Attack Chain Intelligence (Interconnected Attack Path Graph) */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-center bg-[#0E1723] border border-[#1D2B3A] rounded-2xl p-6 sm:p-8">
          <div className="lg:col-span-5 space-y-4">
            <div className="inline-flex items-center gap-2 font-mono text-xs text-[#FF914D]">
              <Layers className="w-4 h-4" />
              <span>CAPABILITY 03</span>
            </div>
            <h3 className="text-2xl font-bold text-[#F0F5F9]">Attack Chain Intelligence</h3>
            <p className="text-sm text-[#91A1B4] leading-relaxed">
              Connects isolated low-severity vulnerabilities into compound exploitation chains. Discovers how an unauthenticated user metadata leak enables privilege escalation and eventual full tenant compromise.
            </p>
          </div>
          <div className="lg:col-span-7 bg-[#111D2B] border border-[#1D2B3A] rounded-xl p-5 font-mono text-xs">
            <div className="flex items-center justify-between pb-3 border-b border-[#1D2B3A] text-[10px] text-[#607186]">
              <span>ATTACK_PATH_RECONSTRUCTION</span>
              <span className="text-[#FF914D]">COMPOUND_CHAIN: 3 HOPS</span>
            </div>
            <div className="py-4 space-y-2">
              <div className="flex items-center gap-3">
                <span className="w-6 h-6 rounded bg-[#28C7F0]/10 border border-[#28C7F0]/40 flex items-center justify-center text-[10px] text-[#28C7F0]">01</span>
                <span className="text-[#F0F5F9]">IDOR in /api/v1/users/metadata &rarr; Leaks Internal Tenant ID</span>
              </div>
              <div className="ml-3 pl-3 border-l-2 border-[#1D2B3A] py-1">
                <ChevronRight className="w-4 h-4 text-[#FF914D]" />
              </div>
              <div className="flex items-center gap-3">
                <span className="w-6 h-6 rounded bg-[#E9BA55]/10 border border-[#E9BA55]/40 flex items-center justify-center text-[10px] text-[#E9BA55]">02</span>
                <span className="text-[#F0F5F9]">Session Re-use with Leaked Tenant ID &rarr; Org Read Access</span>
              </div>
              <div className="ml-3 pl-3 border-l-2 border-[#1D2B3A] py-1">
                <ChevronRight className="w-4 h-4 text-[#FF4558]" />
              </div>
              <div className="flex items-center gap-3">
                <span className="w-6 h-6 rounded bg-[#FF4558]/10 border border-[#FF4558]/40 flex items-center justify-center text-[10px] text-[#FF4558]">03</span>
                <span className="text-[#FF4558] font-bold">Unchecked Role Mutation &rarr; Administrative Privilege Escalation</span>
              </div>
            </div>
          </div>
        </div>

        {/* Feature 4: Authentication & Authorization Matrix */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-center bg-[#0E1723] border border-[#1D2B3A] rounded-2xl p-6 sm:p-8">
          <div className="lg:col-span-7 order-2 lg:order-1 bg-[#111D2B] border border-[#1D2B3A] rounded-xl p-5 font-mono text-xs overflow-x-auto">
            <table className="w-full text-left">
              <thead>
                <tr className="border-b border-[#1D2B3A] text-[10px] text-[#607186]">
                  <th className="pb-2">RESOURCE ENDPOINT</th>
                  <th className="pb-2">ANON</th>
                  <th className="pb-2">OPERATOR</th>
                  <th className="pb-2">ADMIN</th>
                  <th className="pb-2">STATUS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1D2B3A]/40 text-[11px]">
                <tr>
                  <td className="py-2 text-[#F0F5F9]">/api/v1/auth/login</td>
                  <td className="text-[#00E6A0]">ALLOW</td>
                  <td className="text-[#00E6A0]">ALLOW</td>
                  <td className="text-[#00E6A0]">ALLOW</td>
                  <td className="text-[#00E6A0]">POLICY_OK</td>
                </tr>
                <tr>
                  <td className="py-2 text-[#F0F5F9]">/api/v1/orders/export</td>
                  <td className="text-[#607186]">DENY</td>
                  <td className="text-[#00E6A0]">ALLOW</td>
                  <td className="text-[#00E6A0]">ALLOW</td>
                  <td className="text-[#00E6A0]">POLICY_OK</td>
                </tr>
                <tr className="bg-[#FF4558]/5">
                  <td className="py-2 text-[#FF4558] font-bold">/api/v1/admin/keys</td>
                  <td className="text-[#607186]">DENY</td>
                  <td className="text-[#FF4558] font-bold">ALLOW ⚠️</td>
                  <td className="text-[#00E6A0]">ALLOW</td>
                  <td className="text-[#FF4558] font-bold">BOLA_VIOLATION</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div className="lg:col-span-5 order-1 lg:order-2 space-y-4">
            <div className="inline-flex items-center gap-2 font-mono text-xs text-[#E9BA55]">
              <KeyRound className="w-4 h-4" />
              <span>CAPABILITY 04</span>
            </div>
            <h3 className="text-2xl font-bold text-[#F0F5F9]">Role-Permission Matrix</h3>
            <p className="text-sm text-[#91A1B4] leading-relaxed">
              Systematically evaluates identity cross-matrix permissions. Confirms multi-tenant boundaries and catches horizontal privilege leaks before shipping to production.
            </p>
          </div>
        </div>

        {/* Feature 5: Behavioral Digital Twin */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-center bg-[#0E1723] border border-[#1D2B3A] rounded-2xl p-6 sm:p-8">
          <div className="lg:col-span-5 space-y-4">
            <div className="inline-flex items-center gap-2 font-mono text-xs text-[#28C7F0]">
              <Cpu className="w-4 h-4" />
              <span>CAPABILITY 05</span>
            </div>
            <h3 className="text-2xl font-bold text-[#F0F5F9]">Behavioral Digital Twin</h3>
            <p className="text-sm text-[#91A1B4] leading-relaxed">
              Builds an active in-memory representation of your application's state machines, parameter dependencies, and microservice relationships to simulate complex multi-step exploits.
            </p>
          </div>
          <div className="lg:col-span-7 bg-[#111D2B] border border-[#1D2B3A] rounded-xl p-5 font-mono text-xs">
            <div className="flex items-center justify-between pb-3 border-b border-[#1D2B3A] text-[10px] text-[#607186]">
              <span>ACTIVE_STATE_TRANSITION_GRAPH</span>
              <span className="text-[#00E6A0]">NODES: 14 // EDGES: 29</span>
            </div>
            <div className="py-4 grid grid-cols-3 gap-3 text-center">
              <div className="p-3 rounded bg-[#0E1723] border border-[#1D2B3A]">
                <span className="text-[10px] text-[#607186] block">INGRESS</span>
                <span className="text-xs font-bold text-[#F0F5F9] mt-1 block">API_GATEWAY</span>
              </div>
              <div className="p-3 rounded bg-[#0E1723] border border-[#00E6A0]/40">
                <span className="text-[10px] text-[#00E6A0] block">STATEFUL SERVICE</span>
                <span className="text-xs font-bold text-[#00E6A0] mt-1 block">CART_SESSION</span>
              </div>
              <div className="p-3 rounded bg-[#0E1723] border border-[#1D2B3A]">
                <span className="text-[10px] text-[#607186] block">PERSISTENCE</span>
                <span className="text-xs font-bold text-[#F0F5F9] mt-1 block">PG_PRIMARY</span>
              </div>
            </div>
          </div>
        </div>

        {/* Feature 6: Independent Verification */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-center bg-[#0E1723] border border-[#1D2B3A] rounded-2xl p-6 sm:p-8">
          <div className="lg:col-span-7 order-2 lg:order-1 bg-[#111D2B] border border-[#1D2B3A] rounded-xl p-5 font-mono text-xs">
            <div className="flex items-center justify-between pb-3 border-b border-[#1D2B3A] text-[10px] text-[#607186]">
              <span>PROOF_REPRODUCER_VERIFICATION</span>
              <span className="text-[#00E6A0]">HASH: 0x98f2...4a8b [VERIFIED]</span>
            </div>
            <div className="mt-3 p-3 rounded bg-[#060910] border border-[#1D2B3A] text-[11px] text-[#00E6A0] overflow-x-auto">
              curl -s -X GET "https://api.target.com/api/v1/workspaces/892" \<br />
              &nbsp;&nbsp;-H "Authorization: Bearer eyJhbGciOi..." \<br />
              &nbsp;&nbsp;| jq '.tenant_secret'<br />
              <span className="text-[#607186] text-[10px] block mt-1"># Verified reproducible: 3 runs, identical hash match</span>
            </div>
          </div>
          <div className="lg:col-span-5 order-1 lg:order-2 space-y-4">
            <div className="inline-flex items-center gap-2 font-mono text-xs text-[#00E6A0]">
              <FileCheck className="w-4 h-4" />
              <span>CAPABILITY 06</span>
            </div>
            <h3 className="text-2xl font-bold text-[#F0F5F9]">Independent Verification</h3>
            <p className="text-sm text-[#91A1B4] leading-relaxed">
              Every flagged weakness must pass a dedicated, adversarial verification agent before entering the report. Only cryptographically validated, reproducible proof-of-concepts make the cut.
            </p>
          </div>
        </div>
      </section>

      {/* 2.F ARCHITECTURE VISUALIZATION — EXECUTION PIPELINE */}
      <section className="py-20 px-4 sm:px-6 max-w-7xl mx-auto border-b border-[#1D2B3A]">
        <div className="text-center max-w-3xl mx-auto space-y-3 mb-12">
          <div className="inline-flex items-center gap-1.5 text-[10px] font-mono text-[#28C7F0] tracking-widest uppercase">
            <span>[ SAFETY GUARANTEE & ARCHITECTURE ]</span>
          </div>
          <h2 className="text-3xl sm:text-4xl font-extrabold text-[#F0F5F9] tracking-tight">
            THE DETERMINISTIC EXECUTION PIPELINE
          </h2>
          <p className="text-sm text-[#91A1B4]">
            AI reasoning proposes attack scenarios, but hardcoded deterministic fences authorize, constrain, execute, and verify every packet.
          </p>
        </div>

        {/* Pipeline Horizontal Flow */}
        <div className="grid grid-cols-1 md:grid-cols-5 gap-3 font-mono text-xs relative">
          {/* Step 1 */}
          <div className="p-4 rounded-xl bg-[#0E1723] border border-[#1D2B3A] space-y-2 relative">
            <div className="text-[10px] text-[#28C7F0] font-bold">STAGE 01</div>
            <div className="font-bold text-[#F0F5F9]">LLM PROPOSES</div>
            <p className="text-[11px] text-[#91A1B4] font-sans">Multi-agent intelligence hypothesizes target weaknesses.</p>
          </div>

          {/* FENCE BOUNDARY HIGHLIGHT */}
          <div className="p-4 rounded-xl bg-[#0E1723] border-2 border-[#00E6A0] shadow-[0_0_15px_rgba(0,230,160,0.2)] space-y-2 relative">
            <div className="text-[10px] text-[#00E6A0] font-bold">STAGE 02 · CRITICAL</div>
            <div className="font-bold text-[#00E6A0]">POLICY ENGINE AUTHORIZES</div>
            <p className="text-[11px] text-[#91A1B4] font-sans">Strict scope, rate-limit, and domain whitelist gatekeeper.</p>
            <span className="absolute -top-2.5 right-3 px-1.5 py-0.2 rounded bg-[#00E6A0] text-[#060910] text-[9px] font-bold">SAFETY FENCE</span>
          </div>

          {/* Step 3 */}
          <div className="p-4 rounded-xl bg-[#0E1723] border border-[#1D2B3A] space-y-2">
            <div className="text-[10px] text-[#28C7F0] font-bold">STAGE 03</div>
            <div className="font-bold text-[#F0F5F9]">CONSTRAINED EXECUTION</div>
            <p className="text-[11px] text-[#91A1B4] font-sans">Fenced HTTP runner executes with timeout & CAS leases.</p>
          </div>

          {/* Step 4 */}
          <div className="p-4 rounded-xl bg-[#0E1723] border border-[#1D2B3A] space-y-2">
            <div className="text-[10px] text-[#28C7F0] font-bold">STAGE 04</div>
            <div className="font-bold text-[#F0F5F9]">EVIDENCE RECORDS</div>
            <p className="text-[11px] text-[#91A1B4] font-sans">Immutable packet telemetry and response hashes persisted.</p>
          </div>

          {/* Step 5 */}
          <div className="p-4 rounded-xl bg-[#0E1723] border border-[#00E6A0]/40 space-y-2">
            <div className="text-[10px] text-[#00E6A0] font-bold">STAGE 05</div>
            <div className="font-bold text-[#00E6A0]">INDEPENDENT VERIFICATION</div>
            <p className="text-[11px] text-[#91A1B4] font-sans">Reproducer validates flaw before issue publication.</p>
          </div>
        </div>
      </section>

      {/* 2.G RECENT INVESTIGATIONS (REAL BACKEND DATA) */}
      <section className="py-20 px-4 sm:px-6 max-w-7xl mx-auto space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#1D2B3A]">
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-xl font-bold font-mono text-[#F0F5F9]">ACTIVE MISSIONS & INVESTIGATIONS</h2>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#0E1723] border border-[#1D2B3A] text-[#91A1B4]">
                {scans.length} Total
              </span>
            </div>
            <p className="text-xs text-[#91A1B4] mt-0.5 font-sans">
              Live telemetric feed from backend execution coordinators and workers.
            </p>
          </div>

          {/* Controls: Search, Filter, Refresh */}
          <div className="flex items-center gap-3">
            <div className="relative">
              <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-[#607186]" />
              <input
                type="text"
                placeholder="Search target or scan ID..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-8 pr-3 py-1.5 rounded-lg bg-[#0E1723] border border-[#1D2B3A] text-xs text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0] font-mono"
              />
            </div>

            <div className="flex items-center rounded-lg bg-[#0E1723] border border-[#1D2B3A] p-0.5 text-xs font-mono">
              <button
                onClick={() => setStatusFilter("ALL")}
                className={`px-2.5 py-1 rounded ${statusFilter === "ALL" ? "bg-[#111D2B] text-[#F0F5F9]" : "text-[#91A1B4]"}`}
              >
                ALL
              </button>
              <button
                onClick={() => setStatusFilter("RUNNING")}
                className={`px-2.5 py-1 rounded ${statusFilter === "RUNNING" ? "bg-[#111D2B] text-[#00E6A0]" : "text-[#91A1B4]"}`}
              >
                ACTIVE
              </button>
              <button
                onClick={() => setStatusFilter("COMPLETED")}
                className={`px-2.5 py-1 rounded ${statusFilter === "COMPLETED" ? "bg-[#111D2B] text-[#F0F5F9]" : "text-[#91A1B4]"}`}
              >
                DONE
              </button>
            </div>

            <button
              onClick={fetchData}
              className="p-1.5 rounded-lg bg-[#0E1723] border border-[#1D2B3A] text-[#91A1B4] hover:text-[#F0F5F9] transition-colors"
              title="Refresh telemetry"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? "animate-spin" : ""}`} />
            </button>
          </div>
        </div>

        {/* Real Data Table / List */}
        {isLoading && scans.length === 0 ? (
          <div className="p-12 text-center border border-[#1D2B3A] rounded-xl bg-[#0E1723]">
            <RefreshCw className="w-6 h-6 text-[#00E6A0] animate-spin mx-auto mb-2" />
            <span className="text-xs font-mono text-[#91A1B4]">POLLING TELEMETRY ENGINE...</span>
          </div>
        ) : filteredScans.length === 0 ? (
          /* Elegant Empty State */
          <div className="p-12 text-center border border-dashed border-[#1D2B3A] rounded-xl bg-[#0E1723]/60 space-y-4">
            <div className="w-12 h-12 rounded-full bg-[#111D2B] border border-[#1D2B3A] flex items-center justify-center text-[#91A1B4] mx-auto">
              <Terminal className="w-5 h-5" />
            </div>
            <div className="space-y-1">
              <h3 className="text-sm font-bold font-mono text-[#F0F5F9]">NO RECORDED INVESTIGATIONS DETECTED</h3>
              <p className="text-xs text-[#91A1B4] max-w-md mx-auto">
                No active or historical security missions found for this filter. Launch a new investigation against an authorized target to begin.
              </p>
            </div>
            <Link
              to="/app/new-assessment"
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#00E6A0] text-[#060910] text-xs font-mono font-bold tracking-wider hover:bg-[#00C78A] transition-colors"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              INITIATE ASSESSMENT
            </Link>
          </div>
        ) : (
          <div className="border border-[#1D2B3A] rounded-xl overflow-hidden bg-[#0E1723]">
            <table className="w-full text-left font-mono text-xs">
              <thead>
                <tr className="bg-[#090F18] border-b border-[#1D2B3A] text-[10px] text-[#607186]">
                  <th className="py-3 px-4">MISSION ID</th>
                  <th className="py-3 px-4">TARGET APPLICATION</th>
                  <th className="py-3 px-4">EXECUTION STATUS</th>
                  <th className="py-3 px-4">DISCOVERED WEAKNESSES</th>
                  <th className="py-3 px-4 text-right">ACTION</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1D2B3A]">
                {filteredScans.map((scan) => {
                  const cfg = STATUS_CONFIG[scan.status] || STATUS_CONFIG.COMPLETED;
                  const appName = getAppName(scan.application_id);
                  const appUrl = getAppUrl(scan.application_id);

                  return (
                    <tr key={scan.id} className="hover:bg-[#111D2B]/60 transition-colors">
                      <td className="py-3 px-4 font-bold text-[#F0F5F9]">
                        <Link to={`/app/investigations/${scan.id}`} className="hover:text-[#00E6A0] flex items-center gap-1.5">
                          <span>{scan.id.slice(0, 12)}...</span>
                        </Link>
                      </td>
                      <td className="py-3 px-4">
                        <div className="font-bold text-[#F0F5F9]">{appName}</div>
                        <div className="text-[10px] text-[#607186] truncate max-w-xs">{appUrl}</div>
                      </td>
                      <td className="py-3 px-4">
                        <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-semibold border ${cfg.bgClass} ${cfg.borderClass} ${cfg.textClass}`}>
                          <span className={`w-1.5 h-1.5 rounded-full ${cfg.dotClass}`} />
                          {cfg.label}
                        </span>
                      </td>
                      <td className="py-3 px-4">
                        <div className="flex items-center gap-2">
                          <span className="px-2 py-0.5 rounded bg-[#111D2B] border border-[#1D2B3A] text-[11px] text-[#F0F5F9]">
                            {scan.findings_count ?? 0} Findings
                          </span>
                          {(scan.findings_count ?? 0) > 0 && (
                            <span className="text-[10px] text-[#FF4558] font-bold">EVIDENCE ATTACHED</span>
                          )}
                        </div>
                      </td>
                      <td className="py-3 px-4 text-right">
                        <Link
                          to={`/app/investigations/${scan.id}`}
                          className="inline-flex items-center gap-1 px-3 py-1 rounded bg-[#111D2B] hover:bg-[#00E6A0] text-[#91A1B4] hover:text-[#060910] border border-[#1D2B3A] hover:border-transparent text-xs transition-colors"
                        >
                          <span>INSPECT</span>
                          <ChevronRight className="w-3.5 h-3.5" />
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 2.H FINAL CALL TO ACTION */}
      <section className="py-20 px-4 sm:px-6 max-w-7xl mx-auto">
        <div className="p-8 sm:p-12 rounded-2xl bg-gradient-to-b from-[#0E1723] to-[#090F18] border border-[#1D2B3A] text-center space-y-6 relative overflow-hidden">
          <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-[#00E6A0]/10 via-transparent to-transparent pointer-events-none" />
          
          <div className="relative z-10 space-y-3 max-w-2xl mx-auto">
            <span className="font-mono text-[10px] text-[#00E6A0] tracking-widest uppercase">
              [ SECURE APPLICATION BOUNDARY ]
            </span>
            <h2 className="text-3xl sm:text-4xl font-extrabold text-[#F0F5F9] tracking-tight">
              THE NEXT WEAKNESS IS WAITING TO BE DISCOVERED.
            </h2>
            <p className="text-sm text-[#91A1B4] font-light">
              Understand your application's attack surface with autonomous, evidence-driven security intelligence.
            </p>
          </div>

          <div className="relative z-10 pt-2">
            <Link
              to="/app/new-assessment"
              className="inline-flex items-center gap-2 px-8 py-3.5 rounded-lg bg-[#00E6A0] hover:bg-[#00C78A] text-[#060910] font-mono font-bold text-xs tracking-wider uppercase transition-all shadow-[0_0_25px_rgba(0,230,160,0.35)]"
            >
              <span>INITIATE SECURITY ASSESSMENT</span>
              <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </div>
      </section>
    </div>
  );
};

export default OverviewPage;
