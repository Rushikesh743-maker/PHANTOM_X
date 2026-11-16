import React, { useState, useEffect } from "react";
import {
  Cpu,
  ShieldCheck,
  ShieldAlert,
  Activity,
  Terminal,
  Layers,
  Search,
  Filter,
  RefreshCw,
  Lock,
  Zap,
  CheckCircle2,
  AlertTriangle,
} from "lucide-react";
import { PageHeader } from "../components/common/PageHeader";
import { api } from "../services/api";

interface SwarmAgent {
  id: string;
  name: string;
  role: string;
  features: string;
  status: "ACTIVE" | "ANALYZING" | "EXECUTING" | "VERIFYING" | "IDLE" | "POLICY_BLOCKED";
  currentObjective: string;
  activityHistory: string[];
  metrics: {
    tasksCompleted: number;
    hypothesesGenerated: number;
    testsExecuted: number;
    policyChecks: number;
  };
}

export const AgentCommandCenterPage: React.FC = () => {
  const [agents, setAgents] = useState<SwarmAgent[]>([
    {
      id: "agent-1",
      name: "Reconnaissance & Endpoint Discovery Agent",
      role: "Multi-Source API Discovery & Topology Mapping",
      features: "Features 1, 2, 3",
      status: "ACTIVE",
      currentObjective: "Scanning inferred OpenAPI schemas and runtime traffic routes",
      activityHistory: [
        "Inferred 14 API endpoints from target application metadata.",
        "Categorized endpoints under Authentication, Bookings, and Users controllers.",
        "Identified missing route documentation on /api/v1/metrics/internal.",
      ],
      metrics: {
        tasksCompleted: 14,
        hypothesesGenerated: 0,
        testsExecuted: 0,
        policyChecks: 14,
      },
    },
    {
      id: "agent-2",
      name: "Behavioral Digital Twin & Baselines Agent",
      role: "Digital Twin Modeling & Invariant Inference",
      features: "Features 4, 5, 6",
      status: "ANALYZING",
      currentObjective: "Establishing baseline state machine and role privilege graphs",
      activityHistory: [
        "Modeled user transition states: Anonymous -> Authenticated -> Booking Confirmed.",
        "Constructed resource ownership invariant mapping user_id to booking_id.",
        "Detected state anomaly: PUT /users/{id}/role accessible without role guard.",
      ],
      metrics: {
        tasksCompleted: 8,
        hypothesesGenerated: 3,
        testsExecuted: 0,
        policyChecks: 8,
      },
    },
    {
      id: "agent-3",
      name: "Security Reasoning & Planning Agent",
      role: "Autonomous Test Scenario Planning",
      features: "Features 7, 10, 11",
      status: "ACTIVE",
      currentObjective: "Formulating counterfactual BOLA and auth bypass test plans",
      activityHistory: [
        "Formulated Attack Plan AP-1: Cross-tenant IDOR attack on /api/v1/bookings/{id}.",
        "Formulated Attack Plan AP-2: Privilege escalation attack via role parameter mutation.",
        "Formulated Attack Plan AP-3: Unauthenticated disclosure check on internal metrics.",
      ],
      metrics: {
        tasksCompleted: 6,
        hypothesesGenerated: 6,
        testsExecuted: 0,
        policyChecks: 6,
      },
    },
    {
      id: "agent-4",
      name: "Deterministic Safety Guardian Agent",
      role: "Central Safety Policy & Scope Enforcement",
      features: "Feature 26",
      status: "VERIFYING",
      currentObjective: "Validating outbound request envelopes against authorized scope allowlist",
      activityHistory: [
        "Scope policy SP-1 verified: Target api.staging.example.com in-scope.",
        "Checked rate limit boundary: 4 req/sec within 10 req/sec maximum threshold.",
        "Enforced excluded paths: Bypassed /logout and /billing routes unconditionally.",
      ],
      metrics: {
        tasksCompleted: 28,
        hypothesesGenerated: 0,
        testsExecuted: 0,
        policyChecks: 28,
      },
    },
    {
      id: "agent-5",
      name: "Counterfactual Attack Runner Agent",
      role: "Controlled HTTP Test Execution Engine",
      features: "Features 8, 13–17",
      status: "EXECUTING",
      currentObjective: "Executing mutated token requests with rollback state guards",
      activityHistory: [
        "Executed controlled test on /api/v1/bookings/tenant-b-res with Tenant A token.",
        "Target returned HTTP 200 OK with cross-tenant payload exposure.",
        "Executed controlled test on /api/v1/users/admin-01/role with member token.",
      ],
      metrics: {
        tasksCompleted: 12,
        hypothesesGenerated: 0,
        testsExecuted: 12,
        policyChecks: 12,
      },
    },
    {
      id: "agent-6",
      name: "Self-Challenging Proof & Verification Agent",
      role: "Forensic Evidence & Falsification Engine",
      features: "Features 18, 19",
      status: "ANALYZING",
      currentObjective: "Executing differential falsification tests to rule out false positives",
      activityHistory: [
        "Falsification test 1: Validated that legitimate unowned object returns HTTP 404/403.",
        "Falsification test 2: Repeatability verified at 100% across 3 distinct attempts.",
        "Forensic evidence sanitized and sealed with hash sha256:7f3a88c2...e901.",
      ],
      metrics: {
        tasksCompleted: 6,
        hypothesesGenerated: 0,
        testsExecuted: 6,
        policyChecks: 6,
      },
    },
  ]);

  const [selectedAgent, setSelectedAgent] = useState<SwarmAgent>(agents[0]);

  return (
    <div className="space-y-6 pb-12 font-mono">
      <PageHeader
        title="Autonomous Agent Command Swarm"
        description="Inspect the multi-agent cybersecurity swarm: real-time reasoning, state invariants, controlled execution, and deterministic safety enforcement."
        badge={
          <span className="px-2.5 py-1 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 text-xs font-mono">
            6 AGENTS COLLABORATING
          </span>
        }
      />

      {/* Swarm Architecture Banner */}
      <div className="cyber-card rounded-lg p-4 bg-phantom-950/90 border border-slate-800">
        <div className="flex flex-wrap items-center justify-between gap-4 text-xs">
          <div className="flex items-center gap-3">
            <Cpu className="w-5 h-5 text-emerald-400" />
            <div>
              <span className="text-slate-100 font-bold block">Autonomous Agent Architecture</span>
              <span className="text-slate-400">
                LLM Proposes &rarr; Deterministic Safety Guardian Authorizes &rarr; Controlled Engine Executes &rarr; Proof Engine Verifies
              </span>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-cyan-400 text-[11px]">
              FENCING & LEASES ACTIVE
            </span>
          </div>
        </div>
      </div>

      {/* Agent Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {agents.map((agent) => {
          const isSelected = selectedAgent.id === agent.id;
          return (
            <div
              key={agent.id}
              onClick={() => setSelectedAgent(agent)}
              className={`cyber-card rounded-lg p-5 cursor-pointer transition-all ${
                isSelected
                  ? "border-cyan-400 glow-cyan bg-slate-900/60"
                  : "hover:border-slate-700 bg-phantom-950"
              }`}
            >
              <div className="flex items-start justify-between gap-2 mb-2">
                <span className="text-[10px] text-slate-500 uppercase">{agent.features}</span>
                <span
                  className={`text-[9px] px-1.5 py-0.5 rounded font-semibold ${
                    agent.status === "ACTIVE"
                      ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 animate-pulse"
                      : agent.status === "EXECUTING"
                      ? "bg-cyan-500/10 text-cyan-400 border border-cyan-500/30"
                      : agent.status === "ANALYZING"
                      ? "bg-amber-500/10 text-amber-400 border border-amber-500/30"
                      : "bg-slate-800 text-slate-400"
                  }`}
                >
                  {agent.status}
                </span>
              </div>

              <h3 className="text-sm font-bold text-slate-100 mb-1">{agent.name}</h3>
              <p className="text-[11px] text-slate-400 mb-3">{agent.role}</p>

              <div className="bg-phantom-900/80 p-2.5 rounded border border-slate-800/80 text-[10px] text-slate-300">
                <span className="text-cyan-400 block mb-0.5">CURRENT TASK:</span>
                <p className="line-clamp-2">{agent.currentObjective}</p>
              </div>

              <div className="grid grid-cols-3 gap-2 mt-3 pt-3 border-t border-slate-800/80 text-[10px] text-center">
                <div>
                  <span className="text-slate-500 block">COMPLETED</span>
                  <span className="text-slate-200 font-bold">{agent.metrics.tasksCompleted}</span>
                </div>
                <div>
                  <span className="text-slate-500 block">TESTS</span>
                  <span className="text-cyan-400 font-bold">{agent.metrics.testsExecuted}</span>
                </div>
                <div>
                  <span className="text-slate-500 block">POLICY CHECKS</span>
                  <span className="text-emerald-400 font-bold">{agent.metrics.policyChecks}</span>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Selected Agent Detailed Telemetry Drawer */}
      <div className="cyber-card rounded-lg p-6 bg-phantom-950">
        <div className="flex items-center justify-between border-b border-slate-800 pb-3 mb-4">
          <div className="flex items-center gap-2">
            <Terminal className="w-5 h-5 text-emerald-400" />
            <div>
              <h3 className="text-sm font-bold text-slate-100 uppercase">
                {selectedAgent.name} // Telemetry & Activity Stream
              </h3>
              <span className="text-xs text-slate-500">{selectedAgent.role}</span>
            </div>
          </div>
          <span className="text-xs text-cyan-400">STATUS: {selectedAgent.status}</span>
        </div>

        <div className="space-y-4 text-xs">
          <div>
            <span className="text-slate-400 block mb-1">RECENT AUTONOMOUS ACTIONS & LOGS:</span>
            <div className="bg-phantom-900 p-4 rounded border border-slate-800 space-y-2">
              {selectedAgent.activityHistory.map((act, i) => (
                <div key={i} className="flex items-start gap-2">
                  <span className="text-emerald-400">&gt;</span>
                  <span className="text-slate-200 leading-relaxed">{act}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="flex items-center justify-between text-[11px] text-slate-500 pt-2 border-t border-slate-800">
            <span>Deterministic Safety: Verified by Safety Guardian (Feature 26)</span>
            <span className="text-emerald-400">Zero Unbounded LLM Execution</span>
          </div>
        </div>
      </div>
    </div>
  );
};

export default AgentCommandCenterPage;
