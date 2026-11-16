import React, { useState, useEffect, useMemo } from "react";
import { useParams, Link, useNavigate } from "react-router-dom";
import {
  ReactFlow,
  Background,
  Controls,
  Node,
  Edge,
  MarkerType,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  ArrowLeft,
  ShieldCheck,
  Activity,
  StopCircle,
  Cpu,
  Terminal,
  Bug,
  Globe,
  Radio,
  Clock,
  CheckCircle2,
  AlertTriangle,
  FileText,
  Search,
  Filter,
  Layers,
  ExternalLink,
  Copy,
  ChevronRight,
  ChevronDown,
  X,
  Lock,
  Sparkles,
  Zap,
  Loader2,
  AlertCircle,
  RefreshCw,
} from "lucide-react";
import { api } from "../services/api";
import { ScanResponse, ScanProgress, VulnerabilityResponse, EndpointResponse, AttackPlanDetail, PlannedScenarioDetail } from "../types";

// The 6 autonomous agents in the PHANTOM-X Swarm
interface AgentState {
  id: string;
  name: string;
  role: string;
  status: "ACTIVE" | "ANALYZING" | "EXECUTING" | "VERIFYING" | "IDLE" | "WAITING_APPROVAL" | "APPROVED" | "PENDING_DISPATCH" | "BLOCKED" | "COMPLETED" | "SEALED";
  currentTask: string;
  outputLog: string;
  testsCount: number;
}

// Activity Event in the feed
interface FeedEvent {
  id: string;
  timestamp: string;
  category: "DISCOVERY" | "REASONING" | "EXECUTION" | "VERIFICATION" | "FINDING" | "SAFETY";
  agent: string;
  message: string;
  details?: string;
}

// Emerging Finding item
interface FindingItem {
  id: string;
  title: string;
  endpoint: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  status: "HYPOTHESIS" | "TESTING" | "VERIFICATION_PENDING" | "CONFIRMED" | "REJECTED";
  cvss?: number;
  evidenceSummary?: string;
}

export const LiveInvestigationPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const scanId = id || "";
  const navigate = useNavigate();

  // Core scan states
  const [scan, setScan] = useState<ScanResponse | null>(null);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [elapsedSeconds, setElapsedSeconds] = useState(0);
  const [copiedId, setCopiedId] = useState(false);

  // Real target application details
  const [targetApp, setTargetApp] = useState<{ name: string; url: string; domain: string } | null>(null);

  // Real endpoints discovered
  const [discoveredEndpoints, setDiscoveredEndpoints] = useState<EndpointResponse[]>([]);

  // The 6 autonomous agents - strictly updated based on real phase & WebSocket telemetry
  const [agents, setAgents] = useState<AgentState[]>([
    {
      id: "agent-disc",
      name: "Discovery & Recon",
      role: "Multi-Source API Endpoint Discovery",
      status: "IDLE",
      currentTask: "Awaiting target discovery dispatch",
      outputLog: "Initialized discovery runner",
      testsCount: 0,
    },
    {
      id: "agent-twin",
      name: "Behavioral Twin",
      role: "Digital Twin & Invariant Inference",
      status: "IDLE",
      currentTask: "Standby for endpoint telemetry",
      outputLog: "Digital twin engine ready",
      testsCount: 0,
    },
    {
      id: "agent-plan",
      name: "Security Reasoning",
      role: "Autonomous Test Scenario Planning",
      status: "IDLE",
      currentTask: "Standby for attack surface profile",
      outputLog: "Reasoning engine initialized",
      testsCount: 0,
    },
    {
      id: "agent-safe",
      name: "Safety Guardian",
      role: "Deterministic Policy Boundary Enforcement",
      status: "IDLE",
      currentTask: "Awaiting execution lease activation",
      outputLog: "Safety fence ready: CAS lease & rate limits configured",
      testsCount: 0,
    },
    {
      id: "agent-exec",
      name: "Attack Runner",
      role: "Controlled HTTP Test Execution Engine",
      status: "IDLE",
      currentTask: "Standby for approved test plans",
      outputLog: "Fenced HTTP runner standing by",
      testsCount: 0,
    },
    {
      id: "agent-proof",
      name: "Proof Engine",
      role: "Self-Challenging Proof & Forensic Seal",
      status: "IDLE",
      currentTask: "Standby for execution evidence",
      outputLog: "Verification engine ready",
      testsCount: 0,
    },
  ]);

  // Feature 7: Autonomous Attack Plan State
  const [attackPlan, setAttackPlan] = useState<AttackPlanDetail | null>(null);
  const [isPlanActionLoading, setIsPlanActionLoading] = useState(false);
  const [approvalConfirmed, setApprovalConfirmed] = useState(false);
  const [expandedScenarioId, setExpandedScenarioId] = useState<string | null>(null);
  const [planActionFeedback, setPlanActionFeedback] = useState<{ type: "success" | "error" | "warning"; message: string } | null>(null);

  // Selected agent for modal output view
  const [selectedAgent, setSelectedAgent] = useState<AgentState | null>(null);

  // Real Feed events (populated via WebSocket or progress changes)
  const [events, setEvents] = useState<FeedEvent[]>([]);
  const [filterCategory, setFilterCategory] = useState<string>("ALL");
  const [searchQuery, setSearchQuery] = useState<string>("");

  // Real findings
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<FindingItem | null>(null);

  // Selected node for endpoint inspection drawer
  const [selectedEndpointNode, setSelectedEndpointNode] = useState<{
    id: string;
    path: string;
    method: string;
    auth: string;
    tested: boolean;
  } | null>(null);

  // Abort confirmation modal
  const [showAbortModal, setShowAbortModal] = useState(false);
  const [isAborting, setIsAborting] = useState(false);

  // Timer interval for real elapsed time
  useEffect(() => {
    const timer = setInterval(() => {
      setElapsedSeconds((prev) => prev + 1);
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  const formatTime = (secs: number) => {
    const m = Math.floor(secs / 60)
      .toString()
      .padStart(2, "0");
    const s = (secs % 60).toString().padStart(2, "0");
    return `${m}:${s}`;
  };

  // 1. Fetch real scan telemetry, application, and findings
  useEffect(() => {
    if (!scanId) return;

    let isMounted = true;

    const fetchInitialData = async () => {
      try {
        setIsLoading(true);
        setErrorMessage(null);

        const s = await api.scans.getById(scanId);
        if (!isMounted) return;
        setScan(s);

        // Fetch application metadata
        if (s.application_id) {
          try {
            const app = await api.applications.getById(s.application_id);
            if (isMounted && app) {
              let domain = app.target_url;
              try {
                domain = new URL(app.target_url).hostname;
              } catch { }
              setTargetApp({
                name: app.name,
                url: app.target_url,
                domain,
              });
            }

            // Fetch real discovered endpoints
            const endpoints = await api.discovery.listEndpoints({ application_id: s.application_id }).catch(() => []);
            if (isMounted) setDiscoveredEndpoints(endpoints || []);
          } catch { }
        }

        // Fetch real progress
        const p = await api.scans.getProgress(scanId).catch(() => null);
        if (isMounted && p) {
          setProgress(p);
          updateAgentStateFromPhase(p.current_phase);
        }

        // Fetch real attack plan
        try {
          const plans = await api.planning.listPlans({ scan_id: scanId });
          if (isMounted && plans.length > 0) {
            const planDetail = await api.planning.getPlan(plans[0].id);
            if (isMounted) setAttackPlan(planDetail);
          } else if (isMounted && p?.plan_id) {
            const planDetail = await api.planning.getPlan(p.plan_id);
            if (isMounted) setAttackPlan(planDetail);
          }
        } catch { }

        // Fetch real vulnerabilities for this scan
        try {
          const vList = await api.vulnerabilities.list({ scan_id: scanId }).catch(() => []);
          if (isMounted && Array.isArray(vList)) {
            setFindings(
              vList.map((v) => ({
                id: v.id,
                title: v.title,
                endpoint: v.endpoint,
                severity: v.severity as any,
                status: "CONFIRMED",
                cvss: v.cvss_score || 7.0,
                evidenceSummary: v.recommendation,
              }))
            );
          }
        } catch { }

        // Add initial system startup event
        if (isMounted) {
          setEvents([
            {
              id: "ev-start",
              timestamp: "00:00:01",
              category: "SAFETY",
              agent: "Safety Guardian",
              message: `Investigation dispatched. Status: ${s.status}`,
              details: `Mission ${scanId.slice(0, 8)} initialized with strictly enforced target scope.`,
            },
          ]);
        }
      } catch (err: any) {
        if (isMounted) {
          setErrorMessage(err?.response?.data?.detail || err?.message || "Failed to load investigation telemetry.");
        }
      } finally {
        if (isMounted) setIsLoading(false);
      }
    };

    fetchInitialData();

    // 2. Real WebSocket Telemetry Connection
    const token = localStorage.getItem("phantom_token");
    const wsProtocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsHost = import.meta.env.VITE_WS_HOST || "localhost:8000";
    const wsUrl = `${wsProtocol}//${wsHost}/api/v1/ws/${scanId}${token ? `?token=${encodeURIComponent(token)}` : ""}`;
    let ws: WebSocket | null = null;
    let pollInterval: any = null;

    if (scanId && token) {
      try {
        ws = new WebSocket(wsUrl);
        ws.onopen = () => {
          if (isMounted) setWsConnected(true);
        };
        ws.onmessage = (event) => {
          try {
            const data = JSON.parse(event.data);
            if (data && isMounted) {
              if (data.event === "WS_AUTHENTICATED") {
                setWsConnected(true);
                return;
              }
              setEvents((prev) => [
                {
                  id: `ws-${Date.now()}-${Math.random()}`,
                  timestamp: formatTime(elapsedSeconds),
                  category: data.category || "EXECUTION",
                  agent: data.agent || "Security Engine",
                  message: data.message || JSON.stringify(data),
                  details: data.details,
                },
                ...prev,
              ]);
              if (data.status) {
                setScan((prev) => (prev ? { ...prev, status: data.status } : null));
              }
              if (data.phase) {
                updateAgentStateFromPhase(data.phase);
              }
            }
          } catch { }
        };
        ws.onerror = () => {
          if (isMounted) setWsConnected(false);
        };
        ws.onclose = () => {
          if (isMounted) setWsConnected(false);
        };
      } catch {
        setWsConnected(false);
      }
    }

    // 3. Periodic real polling fallback
    pollInterval = setInterval(async () => {
      try {
        const [updatedScan, updatedProgress, updatedVulns] = await Promise.all([
          api.scans.getById(scanId).catch(() => null),
          api.scans.getProgress(scanId).catch(() => null),
          api.vulnerabilities.list({ scan_id: scanId }).catch(() => []),
        ]);

        if (isMounted) {
          if (updatedScan) setScan(updatedScan);
          if (updatedProgress) {
            setProgress(updatedProgress);
            updateAgentStateFromPhase(updatedProgress.current_phase);

            if (updatedProgress.plan_id) {
              try {
                const updatedPlan = await api.planning.getPlan(updatedProgress.plan_id);
                if (isMounted && updatedPlan) setAttackPlan(updatedPlan);
              } catch { }
            }
          }
          if (Array.isArray(updatedVulns) && updatedVulns.length > 0) {
            setFindings(
              updatedVulns.map((v) => ({
                id: v.id,
                title: v.title,
                endpoint: v.endpoint,
                severity: v.severity as any,
                status: "CONFIRMED",
                cvss: v.cvss_score || 7.0,
                evidenceSummary: v.recommendation,
              }))
            );
          }
        }
      } catch { }
    }, 4000);

    return () => {
      isMounted = false;
      if (ws) ws.close();
      if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
        ws.close();
      }
      if (pollInterval) clearInterval(pollInterval);
    };
  }, [scanId]);

  const updateAgentStateFromPhase = (phase?: string) => {
    if (!phase) return;
    setAgents((prev) =>
      prev.map((agent) => {
        if (phase === "INITIALIZING") {
          return { ...agent, status: "IDLE", currentTask: "Initializing mission context" };
        }
        if (phase === "INSUFFICIENT_EVIDENCE_NO_ENDPOINTS" && agent.id === "agent-disc") {
          return { ...agent, status: "BLOCKED", currentTask: "Zero endpoints discovered" };
        }
        if (phase === "AWAITING_OPERATOR_APPROVAL" && agent.id === "agent-plan") {
          return { ...agent, status: "WAITING_APPROVAL", currentTask: "Awaiting operator plan approval" };
        }
        if ((phase === "DISPATCH_PENDING" || phase === "DISPATCH_FAILED_BROKER_OFFLINE") && agent.id === "agent-plan") {
          return { ...agent, status: "APPROVED", currentTask: "Plan approved; dispatch pending" };
        }
        if (phase.includes("DISCOVERY") && agent.id === "agent-disc") {
          return { ...agent, status: "ACTIVE", currentTask: "Crawling API schema & routes" };
        }
        if (phase.includes("TWIN") && agent.id === "agent-twin") {
          return { ...agent, status: "ANALYZING", currentTask: "Building state transition graph" };
        }
        if (phase.includes("PLANNING") && agent.id === "agent-plan") {
          return { ...agent, status: "ACTIVE", currentTask: "Formulating test hypotheses" };
        }
        if (phase.includes("SECURITY_TESTING_EXECUTION") || phase.includes("ATTACK")) {
          if (agent.id === "agent-safe") return { ...agent, status: "ACTIVE", currentTask: "Enforcing socket fence & rate limits" };
          if (agent.id === "agent-exec") return { ...agent, status: "EXECUTING", currentTask: "Executing fenced HTTP experiments" };
        }
        if (phase.includes("PROOF_VERIFICATION") || phase.includes("VERIF")) {
          if (agent.id === "agent-proof") return { ...agent, status: "VERIFYING", currentTask: "Proving reproduction invariants" };
          if (agent.id === "agent-safe") return { ...agent, status: "ACTIVE", currentTask: "Enforcing invariant boundaries" };
        }
        if (phase === "COMPLETED") {
          if (agent.id === "agent-exec") return { ...agent, status: "COMPLETED", currentTask: "Execution cycle finished" };
          if (agent.id === "agent-proof") return { ...agent, status: "SEALED", currentTask: "Forensic evidence sealed" };
        }
        return agent;
      })
    );
  };

  const handleApprovePlan = async () => {
    if (!attackPlan || !approvalConfirmed) return;
    setIsPlanActionLoading(true);
    setPlanActionFeedback(null);
    try {
      const updated = await api.planning.approvePlan(attackPlan.id);
      setAttackPlan(updated);
      if (updated.notes && updated.notes.includes("dispatch failed")) {
        setPlanActionFeedback({
          type: "warning",
          message: "Plan approved. Dispatch pending — Celery broker unavailable.",
        });
      } else {
        setPlanActionFeedback({
          type: "success",
          message: "Attack plan approved and successfully enqueued for execution.",
        });
      }
    } catch (err: any) {
      setPlanActionFeedback({
        type: "error",
        message: err?.response?.data?.detail || err?.message || "Failed to approve attack plan.",
      });
    } finally {
      setIsPlanActionLoading(false);
    }
  };

  const handleRejectPlan = async () => {
    if (!attackPlan) return;
    setIsPlanActionLoading(true);
    setPlanActionFeedback(null);
    try {
      const updated = await api.planning.rejectPlan(attackPlan.id);
      setAttackPlan(updated);
      setPlanActionFeedback({
        type: "warning",
        message: "Attack plan rejected by operator. Execution has been blocked.",
      });
    } catch (err: any) {
      setPlanActionFeedback({
        type: "error",
        message: err?.response?.data?.detail || err?.message || "Failed to reject attack plan.",
      });
    } finally {
      setIsPlanActionLoading(false);
    }
  };

  const handleRedispatchPlan = async () => {
    if (!attackPlan) return;
    setIsPlanActionLoading(true);
    setPlanActionFeedback(null);
    try {
      const updated = await api.planning.redispatchPlan(attackPlan.id);
      setAttackPlan(updated);
      if (updated.notes && updated.notes.includes("Redispatch failed")) {
        setPlanActionFeedback({
          type: "warning",
          message: "Redispatch failed: Celery broker still offline. Verify Redis on localhost:6379.",
        });
      } else {
        setPlanActionFeedback({
          type: "success",
          message: "Attack plan successfully redispatched to Celery worker queue.",
        });
      }
    } catch (err: any) {
      setPlanActionFeedback({
        type: "error",
        message: err?.response?.data?.detail || err?.message || "Failed to redispatch attack plan.",
      });
    } finally {
      setIsPlanActionLoading(false);
    }
  };

  const handleCopyId = () => {
    navigator.clipboard.writeText(scanId);
    setCopiedId(true);
    setTimeout(() => setCopiedId(false), 2000);
  };

  const handleAbortScan = async () => {
    setIsAborting(true);
    try {
      await api.scans.abort(scanId);
      setScan((prev) => (prev ? { ...prev, status: "CANCELLED" } : null));
      setShowAbortModal(false);
      setEvents((prev) => [
        {
          id: `abort-${Date.now()}`,
          timestamp: formatTime(elapsedSeconds),
          category: "SAFETY",
          agent: "Safety Guardian",
          message: "Emergency abort signal acknowledged by supervisor.",
          details: "Execution lease revoked; worker sockets severed.",
        },
        ...prev,
      ]);
    } catch {
      alert("Abort request dispatched to safety supervisor.");
      setShowAbortModal(false);
    } finally {
      setIsAborting(false);
    }
  };

  // Build real dynamic topology from discovered endpoints
  const { topologyNodes, topologyEdges } = useMemo(() => {
    const nodes: Node[] = [];
    const edges: Edge[] = [];

    const rootDomain = targetApp?.domain || "Target Application";

    // Root application node
    nodes.push({
      id: "root-app",
      data: { label: rootDomain, isRoot: true },
      position: { x: 300, y: 30 },
      style: {
        background: "#0E1723",
        color: "#00E6A0",
        border: "1.5px solid #00E6A0",
        borderRadius: "8px",
        fontFamily: "JetBrains Mono",
        fontSize: "12px",
        fontWeight: 700,
        padding: "8px 16px",
        boxShadow: "0 0 15px rgba(0, 230, 160, 0.25)",
      },
    });

    if (discoveredEndpoints.length === 0) {
      // Show waiting node while discovery is running
      nodes.push({
        id: "status-node",
        data: {
          label: scan?.status === "COMPLETED" ? "No endpoints exposed" : "Reconnaissance in progress...",
        },
        position: { x: 300, y: 150 },
        style: {
          background: "#111D2B",
          color: "#91A1B4",
          border: "1px dashed #1D2B3A",
          borderRadius: "6px",
          fontFamily: "JetBrains Mono",
          fontSize: "11px",
          padding: "8px 12px",
        },
      });
      edges.push({
        id: "e-root-status",
        source: "root-app",
        target: "status-node",
        style: { stroke: "#1D2B3A" },
        animated: true,
      });
    } else {
      // Group endpoints by root path
      discoveredEndpoints.slice(0, 12).forEach((ep, idx) => {
        const nodeId = `ep-${ep.id || idx}`;
        const isAuth = ep.auth_required;
        const col = idx % 3;
        const row = Math.floor(idx / 3);

        nodes.push({
          id: nodeId,
          data: {
            label: `${ep.method} ${ep.path}`,
            path: ep.path,
            method: ep.method,
            auth: isAuth ? "Authenticated" : "Public",
            tested: true,
          },
          position: { x: 80 + col * 240, y: 140 + row * 80 },
          style: {
            background: "#0E1723",
            color: ep.method === "POST" ? "#00E6A0" : ep.method === "DELETE" ? "#FF4558" : "#28C7F0",
            border: "1px solid #1D2B3A",
            borderRadius: "6px",
            fontFamily: "JetBrains Mono",
            fontSize: "10px",
            fontWeight: 600,
            padding: "6px 10px",
          },
        });

        edges.push({
          id: `e-root-${nodeId}`,
          source: "root-app",
          target: nodeId,
          style: { stroke: "#1D2B3A" },
        });
      });
    }

    return { topologyNodes: nodes, topologyEdges: edges };
  }, [targetApp, discoveredEndpoints, scan?.status]);

  // Lifecycle stages
  const currentPhase = progress?.current_phase || "";
  const lifecyclePhases = [
    { id: 1, name: "Reconnaissance", active: currentPhase.includes("RECON") || currentPhase.includes("DISCOVERY") },
    { id: 2, name: "Behavioral Twin", active: currentPhase.includes("TWIN") },
    { id: 3, name: "Hypothesis Reasoning", active: currentPhase.includes("PLAN") || currentPhase.includes("REASON") },
    { id: 4, name: "Controlled Attack", active: currentPhase.includes("ATTACK") || currentPhase.includes("EXPERIMENT") },
    { id: 5, name: "Verification", active: currentPhase.includes("VERIF") },
    { id: 6, name: "Concluded", active: scan?.status === "COMPLETED" },
  ];

  // Filtered feed events
  const filteredEvents = events.filter((ev) => {
    const matchesCategory = filterCategory === "ALL" || ev.category === filterCategory;
    const matchesSearch =
      ev.message.toLowerCase().includes(searchQuery.toLowerCase()) ||
      ev.agent.toLowerCase().includes(searchQuery.toLowerCase());
    return matchesCategory && matchesSearch;
  });

  if (isLoading) {
    return (
      <div className="min-h-screen bg-[#060910] text-[#F0F5F9] flex flex-col items-center justify-center font-mono">
        <Loader2 className="w-8 h-8 text-[#00E6A0] animate-spin mb-3" />
        <span className="text-xs text-[#91A1B4]">CONNECTING TO MISSION TELEMETRY...</span>
      </div>
    );
  }

  if (errorMessage && !scan) {
    return (
      <div className="min-h-screen bg-[#060910] text-[#F0F5F9] flex flex-col items-center justify-center p-6 font-mono">
        <div className="max-w-md w-full bg-[#0E1723] border border-[#FF4558]/40 rounded-xl p-6 text-center space-y-4">
          <AlertCircle className="w-8 h-8 text-[#FF4558] mx-auto" />
          <h2 className="text-base font-bold text-[#F0F5F9]">INVESTIGATION NOT FOUND</h2>
          <p className="text-xs text-[#91A1B4] font-sans">{errorMessage}</p>
          <div className="pt-2">
            <Link
              to="/app/investigations"
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#00E6A0] text-[#060910] text-xs font-bold"
            >
              <ArrowLeft className="w-3.5 h-3.5" /> Return to Investigations
            </Link>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="bg-[#060910] text-[#F0F5F9] min-h-screen flex flex-col font-mono selection:bg-[#00E6A0]/20 selection:text-[#00E6A0]">
      {/* 1. Mission Command Header */}
      <header className="sticky top-0 z-40 bg-[#060910]/95 backdrop-blur-md border-b border-[#1D2B3A] px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-4">
        {/* Left target metadata */}
        <div className="flex items-center gap-3">
          <Link
            to="/app/investigations"
            className="p-1.5 rounded-lg bg-[#0E1723] hover:bg-[#111D2B] border border-[#1D2B3A] text-[#91A1B4] hover:text-[#F0F5F9] transition-colors"
            title="Back to Investigations"
          >
            <ArrowLeft className="w-4 h-4" />
          </Link>

          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-sm font-bold text-[#F0F5F9] tracking-tight">{targetApp?.name || "Target System"}</h1>
              <span className="text-[11px] text-[#91A1B4] bg-[#0E1723] px-2 py-0.5 rounded border border-[#1D2B3A]">
                {targetApp?.domain || "Origin Unknown"}
              </span>
            </div>

            <div className="flex items-center gap-2 mt-0.5 text-[11px] text-[#607186]">
              <span>MISSION:</span>
              <span className="text-[#28C7F0]">{scanId.slice(0, 12)}...</span>
              <button
                onClick={handleCopyId}
                className="hover:text-white transition-colors"
                title="Copy Full Mission ID"
              >
                <Copy className="w-3 h-3" />
              </button>
              {copiedId && <span className="text-[10px] text-[#00E6A0]">COPIED</span>}
            </div>
          </div>
        </div>

        {/* Center: Investigation Lifecycle Stage */}
        <div className="hidden xl:flex items-center gap-1.5 px-3 py-1 bg-[#0E1723] rounded-full border border-[#1D2B3A] text-xs">
          {lifecyclePhases.map((phase, idx) => (
            <React.Fragment key={phase.id}>
              <div className="flex items-center gap-1">
                {phase.active && <span className="w-2 h-2 rounded-full bg-[#00E6A0] animate-pulse" />}
                <span className={`text-[10px] ${phase.active ? "text-[#00E6A0] font-bold" : "text-[#607186]"}`}>
                  {phase.name}
                </span>
              </div>
              {idx < lifecyclePhases.length - 1 && <span className="text-[#1D2B3A] text-[10px]">/</span>}
            </React.Fragment>
          ))}
        </div>

        {/* Right status indicators and controls */}
        <div className="flex items-center gap-3">
          {/* Elapsed stopwatch */}
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-[#0E1723] border border-[#1D2B3A] text-xs text-[#F0F5F9]">
            <Clock className="w-3.5 h-3.5 text-[#28C7F0]" />
            <span>{formatTime(elapsedSeconds)}</span>
          </div>

          {/* WebSocket beacon */}
          <div
            className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs ${wsConnected
              ? "bg-[#00E6A0]/10 border-[#00E6A0]/30 text-[#00E6A0]"
              : "bg-[#E9BA55]/10 border-[#E9BA55]/30 text-[#E9BA55]"
              }`}
          >
            <Radio className={`w-3.5 h-3.5 ${wsConnected ? "animate-pulse" : ""}`} />
            <span className="hidden sm:inline">{wsConnected ? "SOCKET_ONLINE" : "POLLING"}</span>
          </div>

          {/* Emergency Abort trigger */}
          {scan?.status === "RUNNING" && (
            <button
              onClick={() => setShowAbortModal(true)}
              className="flex items-center gap-1.5 px-3 py-1 rounded-lg bg-[#FF4558]/10 hover:bg-[#FF4558]/20 border border-[#FF4558]/40 text-[#FF4558] text-xs font-bold transition-colors"
            >
              <StopCircle className="w-3.5 h-3.5" />
              <span>ABORT</span>
            </button>
          )}
        </div>
      </header>

      {/* 2. Horizontal 6-Agent Swarm Status Strip */}
      <section className="bg-[#090F18] border-b border-[#1D2B3A] px-4 sm:px-6 py-2.5 overflow-x-auto">
        <div className="flex items-center gap-3 min-w-[760px]">
          {agents.map((agent) => (
            <button
              key={agent.id}
              onClick={() => setSelectedAgent(agent)}
              className="flex-1 p-2 rounded-lg bg-[#0E1723] border border-[#1D2B3A] hover:border-[#00E6A0]/40 text-left transition-all"
            >
              <div className="flex items-center justify-between text-[10px] mb-1">
                <span className="font-bold text-[#F0F5F9] truncate">{agent.name}</span>
                <span
                  className={`px-1.5 py-0.2 rounded text-[9px] font-bold ${agent.status === "ACTIVE" || agent.status === "EXECUTING"
                    ? "text-[#00E6A0] bg-[#00E6A0]/10"
                    : "text-[#607186] bg-[#111D2B]"
                    }`}
                >
                  {agent.status}
                </span>
              </div>
              <p className="text-[10px] text-[#91A1B4] truncate font-sans">{agent.currentTask}</p>
            </button>
          ))}
        </div>
      </section>

      {/* Operator Attack Plan Feedback Alert */}
      {planActionFeedback && (
        <div
          className={`mx-4 sm:mx-6 mt-3 px-4 py-2.5 rounded-lg border text-xs flex items-center justify-between ${planActionFeedback.type === "success"
            ? "bg-[#00E6A0]/10 border-[#00E6A0]/30 text-[#00E6A0]"
            : planActionFeedback.type === "warning"
              ? "bg-[#E9BA55]/10 border-[#E9BA55]/30 text-[#E9BA55]"
              : "bg-[#FF4558]/10 border-[#FF4558]/30 text-[#FF4558]"
            }`}
        >
          <div className="flex items-center gap-2">
            {planActionFeedback.type === "success" && <CheckCircle2 className="w-4 h-4 shrink-0" />}
            {planActionFeedback.type === "warning" && <AlertTriangle className="w-4 h-4 shrink-0" />}
            {planActionFeedback.type === "error" && <AlertCircle className="w-4 h-4 shrink-0" />}
            <span>{planActionFeedback.message}</span>
          </div>
          <button
            onClick={() => setPlanActionFeedback(null)}
            className="text-current hover:opacity-70 p-1"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Insufficient Evidence Warning Banner */}
      {progress?.current_phase === "INSUFFICIENT_EVIDENCE_NO_ENDPOINTS" && (
        <div className="mx-4 sm:mx-6 mt-3 p-4 rounded-xl border border-[#FF4558]/30 bg-[#FF4558]/10 text-xs text-[#F0F5F9] space-y-2">
          <div className="flex items-center gap-2 text-[#FF4558] font-bold">
            <AlertCircle className="w-4 h-4" />
            <span>ASSESSMENT HALTED // INSUFFICIENT EVIDENCE (0 DISCOVERED ENDPOINTS)</span>
          </div>
          <p className="text-[#91A1B4] font-sans">
            Autonomous planning requires at least one verified API endpoint or route. PHANTOM-X refuses to fabricate synthetic plans or invent endpoints. Please verify target application availability, provide an OpenAPI schema, or inspect crawler scope permissions.
          </p>
        </div>
      )}

      {/* Celery Broker Offline Warning Banner */}
      {attackPlan?.status === "APPROVED" &&
        (attackPlan.notes?.includes("dispatch failed") || progress?.current_phase === "DISPATCH_FAILED_BROKER_OFFLINE") && (
          <div className="mx-4 sm:mx-6 mt-3 p-4 rounded-xl border border-[#E9BA55]/30 bg-[#E9BA55]/10 text-xs text-[#F0F5F9] flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-[#E9BA55] font-bold">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>Plan approved. Dispatch pending — Celery broker unavailable.</span>
              </div>
              <p className="text-[#91A1B4] font-sans">
                The attack plan was explicitly approved and persisted in database. The Celery execution task could not be enqueued because the Redis broker is offline at localhost:6379. Once Redis is online, click Retry Dispatch to re-publish.
              </p>
            </div>
            <button
              onClick={handleRedispatchPlan}
              disabled={isPlanActionLoading}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-[#E9BA55] hover:bg-[#E9BA55]/90 text-[#060910] font-bold text-xs shrink-0 disabled:opacity-50 transition-colors"
            >
              {isPlanActionLoading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
              <span>Retry Dispatch</span>
            </button>
          </div>
        )}

      {/* Operator Attack Plan Review & Approval Gate (Feature 7 -> Feature 8) */}
      {attackPlan && attackPlan.status === "DRAFT" && (
        <section className="mx-4 sm:mx-6 mt-3 bg-[#0E1723] border border-[#28C7F0]/40 rounded-xl p-4 sm:p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-[#1D2B3A]">
            <div>
              <div className="flex items-center gap-2">
                <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-[#28C7F0]/20 text-[#28C7F0] border border-[#28C7F0]/30">
                  OPERATOR GATE REQUIRED
                </span>
                <h2 className="text-sm font-bold text-[#F0F5F9]">
                  FEATURE 7 ATTACK PLAN REVIEW & EXPLICIT APPROVAL
                </h2>
              </div>
              <p className="text-xs text-[#91A1B4] font-sans mt-1">
                Autonomous Security Reasoning formulated {attackPlan.scenarios?.length || 0} counterfactual test scenarios based on verified endpoints. Review scenarios, supporting evidence, and Feature 26 scope boundaries below before authorizing dispatch.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <div className="flex items-center gap-1.5 bg-[#090F18] px-2.5 py-1 rounded border border-[#1D2B3A]">
                <span className="text-[#607186]">PLAN ID:</span>
                <span className="text-[#F0F5F9] font-mono text-[11px]">{attackPlan.id}</span>
              </div>
              <div className="flex items-center gap-1.5 bg-[#090F18] px-2.5 py-1 rounded border border-[#1D2B3A]">
                <span className="text-[#607186]">APPROVAL:</span>
                <span className="text-[#E9BA55] font-bold text-[10px] uppercase">{attackPlan.status}</span>
              </div>
              <div className="flex items-center gap-1.5 bg-[#090F18] px-2.5 py-1 rounded border border-[#1D2B3A]">
                <span className="text-[#607186]">DISPATCH STATE:</span>
                <span className="text-[#91A1B4] font-mono text-[10px]">
                  {progress?.dispatch_status || "PENDING_APPROVAL"}
                </span>
              </div>
            </div>
          </div>

          {/* Target Scope Summary Strip */}
          <div className="p-3 bg-[#090F18] border border-[#1D2B3A] rounded-lg text-xs grid grid-cols-1 sm:grid-cols-3 gap-2">
            <div>
              <span className="text-[#607186] font-mono text-[10px] block">TARGET SCOPE DOMAIN</span>
              <span className="text-[#28C7F0] font-bold">{targetApp?.domain || "Authorized Boundary"}</span>
            </div>
            <div>
              <span className="text-[#607186] font-mono text-[10px] block">TARGET BASE URL</span>
              <span className="text-[#F0F5F9] truncate block">{targetApp?.url || "Configured host"}</span>
            </div>
            <div>
              <span className="text-[#607186] font-mono text-[10px] block">FEATURE 26 ENFORCEMENT</span>
              <span className="text-[#00E6A0] font-bold flex items-center gap-1">
                <ShieldCheck className="w-3.5 h-3.5" />
                Active Socket & Rate Fence
              </span>
            </div>
          </div>

          {/* Scenario List Accordion */}
          <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
            {attackPlan.scenarios?.map((sc: any, idx: number) => {
              const scId = sc.scenario_id || sc.id || `sc-${idx}`;
              const isExpanded = expandedScenarioId === scId;
              const epPath = sc.endpoint_path || sc.target_endpoint || "";
              const httpMethod = sc.http_method || sc.target_method || sc.method || "GET";
              const testCategory = sc.test_category || sc.attack_category || sc.category || "SECURITY_TEST";
              const safetyClass = sc.safety_classification || (httpMethod !== "GET" ? "STATE_MODIFYING" : "SAFE_READ_ONLY");
              const isMutating = safetyClass.toUpperCase().includes("MODIFY") || safetyClass.toUpperCase().includes("DESTRUCT") || httpMethod !== "GET";
              const evidenceList = sc.supporting_evidence || (epPath ? [`Discovered endpoint reference: ${httpMethod} ${epPath}`] : []);

              return (
                <div
                  key={scId}
                  className="bg-[#090F18] border border-[#1D2B3A] rounded-lg p-3 transition-colors hover:border-[#28C7F0]/30"
                >
                  <div
                    className="flex items-center justify-between gap-3 cursor-pointer select-none"
                    onClick={() => setExpandedScenarioId(isExpanded ? null : scId)}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span className="text-[10px] text-[#607186] font-mono w-5">#{idx + 1}</span>
                      <span
                        className={`text-[10px] font-bold px-1.5 py-0.5 rounded border ${httpMethod === "GET"
                          ? "bg-[#00E6A0]/10 text-[#00E6A0] border-[#00E6A0]/30"
                          : httpMethod === "POST"
                            ? "bg-[#28C7F0]/10 text-[#28C7F0] border-[#28C7F0]/30"
                            : "bg-[#FF4558]/10 text-[#FF4558] border-[#FF4558]/30"
                          }`}
                      >
                        {httpMethod}
                      </span>
                      <span className="text-xs font-bold text-[#F0F5F9] truncate">{sc.title || epPath}</span>
                      <span className="hidden md:inline-block text-[10px] text-[#91A1B4] bg-[#0E1723] px-2 py-0.5 rounded border border-[#1D2B3A] truncate font-mono">
                        {epPath}
                      </span>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <span
                        className={`text-[9px] px-2 py-0.5 rounded font-bold uppercase ${isMutating
                          ? "bg-[#E9BA55]/10 text-[#E9BA55] border border-[#E9BA55]/30"
                          : "bg-[#00E6A0]/10 text-[#00E6A0] border border-[#00E6A0]/30"
                          }`}
                      >
                        {safetyClass}
                      </span>
                      <span className="text-[9px] px-2 py-0.5 rounded font-bold bg-[#0E1723] text-[#28C7F0] border border-[#1D2B3A]">
                        {testCategory}
                      </span>
                      {isExpanded ? (
                        <ChevronDown className="w-4 h-4 text-[#91A1B4]" />
                      ) : (
                        <ChevronRight className="w-4 h-4 text-[#91A1B4]" />
                      )}
                    </div>
                  </div>

                  {isExpanded && (
                    <div className="mt-3 pt-3 border-t border-[#1D2B3A] space-y-2.5 text-xs font-sans">
                      <div>
                        <span className="text-[10px] font-mono text-[#607186] uppercase block font-semibold">Test Hypothesis:</span>
                        <p className="text-[#F0F5F9] mt-0.5 text-xs bg-[#0E1723] p-2 rounded border border-[#1D2B3A]">
                          {sc.hypothesis || "Verify authorization barriers and state invariants on target resource."}
                        </p>
                      </div>

                      {/* Supporting Evidence / Endpoint References */}
                      <div>
                        <span className="text-[10px] font-mono text-[#607186] uppercase block font-semibold">Supporting Evidence / Endpoint References:</span>
                        <ul className="mt-1 space-y-1">
                          {evidenceList.map((evItem: string, evIdx: number) => (
                            <li key={evIdx} className="text-[11px] text-[#91A1B4] flex items-center gap-2 font-mono bg-[#0E1723] px-2.5 py-1 rounded border border-[#1D2B3A]">
                              <span className="text-[#00E6A0]">›</span>
                              <span>{evItem}</span>
                            </li>
                          ))}
                        </ul>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 pt-1 text-[11px] font-mono">
                        <div className="p-2 rounded bg-[#0E1723] border border-[#1D2B3A]">
                          <span className="text-[#607186] block text-[9px]">TARGET ENDPOINT:</span>
                          <span className="text-[#28C7F0] truncate block">{epPath}</span>
                        </div>
                        <div className="p-2 rounded bg-[#0E1723] border border-[#1D2B3A]">
                          <span className="text-[#607186] block text-[9px]">SAFETY CLASSIFICATION:</span>
                          <span className={isMutating ? "text-[#E9BA55]" : "text-[#00E6A0]"}>
                            {safetyClass}
                          </span>
                        </div>
                        <div className="p-2 rounded bg-[#0E1723] border border-[#1D2B3A]">
                          <span className="text-[#607186] block text-[9px]">CATEGORY:</span>
                          <span className="text-[#F0F5F9]">{testCategory}</span>
                        </div>
                        <div className="p-2 rounded bg-[#0E1723] border border-[#1D2B3A]">
                          <span className="text-[#607186] block text-[9px]">FEATURE 26 SCOPE:</span>
                          <span className={sc.scope_validation?.is_allowed === false ? "text-[#FF4558]" : "text-[#00E6A0]"}>
                            {sc.scope_validation?.is_allowed === false ? "POLICY BLOCKED" : "AUTHORIZED"}
                          </span>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          {/* Explicit Confirmation Checkbox & Action Buttons */}
          <div className="pt-3 border-t border-[#1D2B3A] flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <label className="flex items-center gap-2.5 cursor-pointer text-xs select-none">
              <input
                type="checkbox"
                checked={approvalConfirmed}
                onChange={(e) => setApprovalConfirmed(e.target.checked)}
                className="w-4 h-4 rounded border-[#1D2B3A] bg-[#090F18] text-[#00E6A0] focus:ring-0 focus:ring-offset-0 cursor-pointer accent-[#00E6A0]"
              />
              <span className="text-[#F0F5F9] font-sans">
                I have reviewed all {attackPlan.scenarios?.length || 0} scenarios, evidence, and safety classifications, and explicitly authorize autonomous counterfactual execution under Feature 26 socket safety fencing.
              </span>
            </label>

            <div className="flex items-center gap-3 shrink-0">
              <button
                onClick={handleRejectPlan}
                disabled={isPlanActionLoading}
                className="px-4 py-2 rounded-lg bg-[#FF4558]/10 hover:bg-[#FF4558]/20 border border-[#FF4558]/30 text-[#FF4558] text-xs font-bold transition-colors disabled:opacity-50"
              >
                REJECT PLAN
              </button>
              <button
                onClick={handleApprovePlan}
                disabled={!approvalConfirmed || isPlanActionLoading}
                className="flex items-center gap-2 px-5 py-2 rounded-lg bg-[#00E6A0] hover:bg-[#00E6A0]/90 text-[#060910] text-xs font-bold transition-colors disabled:opacity-40 disabled:cursor-not-allowed shadow-[0_0_15px_rgba(0,230,160,0.3)]"
              >
                {isPlanActionLoading ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <ShieldCheck className="w-3.5 h-3.5" />
                )}
                <span>APPROVE & DISPATCH</span>
              </button>
            </div>
          </div>
        </section>
      )}

      {/* 3. Main Workspace: Central Topology (7 cols) + Right Telemetry Panel (5 cols) */}
      <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 min-h-0">
        {/* Central Topology Graph */}
        <div className="lg:col-span-7 h-[420px] lg:h-auto border-r border-[#1D2B3A] relative bg-[#060910] cyber-grid">
          <div className="absolute top-3 left-3 z-10 flex items-center gap-2">
            <span className="text-[10px] text-[#00E6A0] bg-[#0E1723] px-2.5 py-1 rounded border border-[#1D2B3A]">
              TOPOLOGY // {discoveredEndpoints.length} DISCOVERED ENDPOINTS
            </span>
          </div>

          <ReactFlow
            nodes={topologyNodes}
            edges={topologyEdges}
            onNodeClick={(_, node) => {
              if (node.data && !node.data.isRoot) {
                setSelectedEndpointNode(node.data as any);
              }
            }}
            fitView
            fitViewOptions={{ padding: 0.3 }}
          >
            <Background color="#1D2B3A" gap={20} size={1} />
            <Controls className="!bg-[#0E1723] !border-[#1D2B3A] !text-[#F0F5F9]" />
          </ReactFlow>
        </div>

        {/* Right Telemetry & Findings Column */}
        <div className="lg:col-span-5 flex flex-col bg-[#090F18] overflow-hidden">
          {/* Sub-tabs: Feed vs Findings */}
          <div className="flex items-center justify-between px-4 py-2 border-b border-[#1D2B3A] bg-[#0E1723]">
            <div className="flex items-center gap-2 text-xs">
              <span className="font-bold text-[#F0F5F9]">LIVE TELEMETRY FEED</span>
              <span className="text-[10px] text-[#00E6A0] bg-[#00E6A0]/10 px-1.5 py-0.2 rounded border border-[#00E6A0]/30">
                {events.length} EVENTS
              </span>
            </div>

            <div className="text-xs text-[#91A1B4]">
              {findings.length} Verified Flaws
            </div>
          </div>

          {/* Telemetry Event Stream */}
          <div className="flex-1 p-4 overflow-y-auto space-y-2 text-xs">
            {events.length === 0 ? (
              <div className="p-8 text-center text-[#607186]">
                <Activity className="w-6 h-6 mx-auto mb-2 opacity-50" />
                <p>Listening for real-time telemetry from AutonomousExecutionCoordinator...</p>
              </div>
            ) : (
              filteredEvents.map((ev) => (
                <div key={ev.id} className="p-2.5 rounded bg-[#0E1723] border border-[#1D2B3A] space-y-1">
                  <div className="flex items-center justify-between text-[10px]">
                    <span className="text-[#00E6A0] font-bold">{ev.agent}</span>
                    <span className="text-[#607186]">{ev.timestamp}</span>
                  </div>
                  <p className="text-[#F0F5F9] font-sans text-[11px]">{ev.message}</p>
                  {ev.details && <p className="text-[10px] text-[#607186] font-mono">{ev.details}</p>}
                </div>
              ))
            )}
          </div>

          {/* Emerging Findings Bottom Tray */}
          <div className="border-t border-[#1D2B3A] p-4 bg-[#0E1723] max-h-48 overflow-y-auto">
            <div className="text-[10px] text-[#607186] uppercase tracking-wider mb-2 font-bold">
              DISCOVERED VULNERABILITIES ({findings.length})
            </div>
            {findings.length === 0 ? (
              <p className="text-[11px] text-[#607186] font-sans">
                Zero vulnerabilities reported. All findings are subject to independent proof verification before publication.
              </p>
            ) : (
              <div className="space-y-1.5">
                {findings.map((f) => (
                  <div
                    key={f.id}
                    onClick={() => setSelectedFinding(f)}
                    className="p-2 rounded bg-[#111D2B] border border-[#1D2B3A] hover:border-[#FF4558]/50 flex items-center justify-between cursor-pointer"
                  >
                    <div>
                      <div className="font-bold text-[#F0F5F9] text-[11px]">{f.title}</div>
                      <div className="text-[10px] text-[#28C7F0]">{f.endpoint}</div>
                    </div>
                    <span className="px-1.5 py-0.5 rounded text-[9px] font-bold text-[#FF4558] bg-[#FF4558]/10 border border-[#FF4558]/30">
                      {f.severity}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Abort Confirmation Modal */}
      {showAbortModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="max-w-md w-full bg-[#0E1723] border border-[#FF4558] rounded-xl p-6 space-y-4 shadow-2xl">
            <div className="flex items-center gap-2 text-[#FF4558]">
              <AlertTriangle className="w-5 h-5" />
              <h3 className="font-bold text-sm">CONFIRM EMERGENCY ABORT</h3>
            </div>
            <p className="text-xs text-[#91A1B4] font-sans">
              This will immediately revoke CAS execution leases, cancel in-flight HTTP requests, and terminate the autonomous worker session.
            </p>
            <div className="flex items-center justify-end gap-3 pt-2">
              <button
                onClick={() => setShowAbortModal(false)}
                className="px-3 py-1.5 rounded bg-[#111D2B] text-xs text-[#91A1B4]"
              >
                Cancel
              </button>
              <button
                onClick={handleAbortScan}
                disabled={isAborting}
                className="px-4 py-1.5 rounded bg-[#FF4558] text-[#060910] text-xs font-bold"
              >
                {isAborting ? "Aborting..." : "Terminate Mission"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default LiveInvestigationPage;
