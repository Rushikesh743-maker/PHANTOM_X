import React from "react";
import { Link } from "react-router-dom";
import {
  ShieldAlert,
  Rocket,
  Radar,
  Lock,
  Cpu,
  Layers,
  CheckCircle2,
  Bug,
  Terminal,
  ArrowRight,
  GitFork,
  Activity,
  FileCheck,
  Server,
  Zap,
} from "lucide-react";
import { SEOHead } from "../../components/common/SEOHead";

export const HomePage: React.FC = () => {
  return (
    <>
      <SEOHead
        title="PHANTOM-X | Autonomous Application Security Testing"
        description="Discover, investigate, and verify application security vulnerabilities with PHANTOM-X, an autonomous security testing platform built for evidence-backed results."
        canonicalPath="/"
      />

      <div className="space-y-20 pb-20">
        {/* Hero Section */}
        <section className="relative overflow-hidden pt-12 md:pt-20 pb-16 px-6 cyber-grid border-b border-slate-800/80">
          <div className="max-w-5xl mx-auto text-center space-y-6">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs font-mono">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
              <span>NEXT-GENERATION DAST // THE APPLICATION THAT INVESTIGATES ITSELF</span>
            </div>

            {/* Exactly ONE primary H1 */}
            <h1 className="text-3xl sm:text-5xl lg:text-6xl font-extrabold text-slate-100 tracking-tight leading-tight">
              Autonomous Security Intelligence for Modern Applications
            </h1>

            <p className="max-w-2xl mx-auto text-sm sm:text-base text-slate-400 leading-relaxed font-mono">
              Discover hidden APIs, understand application behavior, formulate security hypotheses,
              and verify vulnerabilities through controlled, deterministic testing.
            </p>

            <div className="flex flex-wrap items-center justify-center gap-4 pt-4">
              <Link
                to="/missions/new"
                className="inline-flex items-center gap-2 px-6 py-3.5 rounded bg-gradient-to-r from-emerald-500 to-teal-500 hover:from-emerald-400 hover:to-teal-400 text-slate-950 font-bold text-xs tracking-wider uppercase transition-all shadow-xl shadow-emerald-950/60 glow-emerald"
              >
                <Rocket className="w-4 h-4" />
                <span>Initialize Security Mission</span>
              </Link>
              <Link
                to="/platform"
                className="inline-flex items-center gap-2 px-6 py-3.5 rounded bg-phantom-900 hover:bg-slate-800 text-slate-200 border border-slate-700/80 text-xs font-semibold tracking-wider uppercase transition-all"
              >
                <span>Explore Architecture</span>
                <ArrowRight className="w-4 h-4 text-cyan-400" />
              </Link>
            </div>

            {/* Verified Capabilities Strip */}
            <div className="pt-10 grid grid-cols-2 sm:grid-cols-4 gap-4 max-w-4xl mx-auto text-xs text-slate-400 font-mono">
              <div className="p-3 rounded bg-phantom-900/60 border border-slate-800">
                <span className="text-emerald-400 font-bold block mb-0.5">BOLA / IDOR</span>
                <span>Cross-tenant proof</span>
              </div>
              <div className="p-3 rounded bg-phantom-900/60 border border-slate-800">
                <span className="text-cyan-400 font-bold block mb-0.5">SWARM INTEL</span>
                <span>6 Cooperating agents</span>
              </div>
              <div className="p-3 rounded bg-phantom-900/60 border border-slate-800">
                <span className="text-amber-400 font-bold block mb-0.5">SAFETY GUARDIAN</span>
                <span>Deterministic scope bounds</span>
              </div>
              <div className="p-3 rounded bg-phantom-900/60 border border-slate-800">
                <span className="text-rose-400 font-bold block mb-0.5">FORENSIC PROOF</span>
                <span>Zero false positives</span>
              </div>
            </div>
          </div>
        </section>

        {/* Section 2: Core Three Experiences */}
        <section className="max-w-7xl mx-auto px-6 space-y-12">
          <div className="text-center max-w-3xl mx-auto space-y-3">
            <h2 className="text-2xl sm:text-3xl font-bold text-slate-100 tracking-tight">
              A Continuous Three-Stage Security Journey
            </h2>
            <p className="text-xs sm:text-sm text-slate-400 font-mono">
              From authorized target declaration to live swarm investigation and executive deliverables.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div className="cyber-card rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <div className="p-2.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
                  <Rocket className="w-5 h-5" />
                </div>
                <span className="text-[10px] font-mono text-emerald-400 uppercase font-semibold">Stage 01</span>
              </div>
              <h3 className="text-lg font-bold text-slate-100">1. Create a Security Mission</h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Provide a website or API URL, configure authorized scope bounds, supply multi-role test identities,
                and declare explicit testing permissions under strict safety rules.
              </p>
              <Link to="/missions/new" className="inline-flex items-center gap-1.5 text-xs text-emerald-400 font-semibold hover:underline pt-2">
                <span>Start assessment setup</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>

            <div className="cyber-card rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <div className="p-2.5 rounded bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
                  <Radar className="w-5 h-5" />
                </div>
                <span className="text-[10px] font-mono text-cyan-400 uppercase font-semibold">Stage 02</span>
              </div>
              <h3 className="text-lg font-bold text-slate-100">2. Live Autonomous Investigation</h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Watch the autonomous multi-agent swarm map hidden endpoints, model behavioral digital twins,
                generate targeted hypotheses, and execute counterfactual tests.
              </p>
              <Link to="/how-it-works" className="inline-flex items-center gap-1.5 text-xs text-cyan-400 font-semibold hover:underline pt-2">
                <span>See investigation lifecycle</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>

            <div className="cyber-card rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <div className="p-2.5 rounded bg-amber-500/10 border border-amber-500/30 text-amber-400">
                  <FileCheck className="w-5 h-5" />
                </div>
                <span className="text-[10px] font-mono text-amber-400 uppercase font-semibold">Stage 03</span>
              </div>
              <h3 className="text-lg font-bold text-slate-100">3. Complete Security Report</h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Receive an executive assessment deliverable with cryptographic proof trees, attack chain correlations,
                reproduction steps, and code remediation patches.
              </p>
              <Link to="/features" className="inline-flex items-center gap-1.5 text-xs text-amber-400 font-semibold hover:underline pt-2">
                <span>View report structure</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </div>
          </div>
        </section>

        {/* Section 3: The Multi-Agent Swarm Intelligence */}
        <section className="bg-phantom-900/60 border-y border-slate-800/80 py-16 px-6">
          <div className="max-w-7xl mx-auto space-y-12">
            <div className="max-w-3xl mx-auto text-center space-y-3">
              <div className="inline-flex items-center gap-2 px-2.5 py-0.5 rounded bg-cyan-500/10 text-cyan-400 text-xs font-mono">
                <Cpu className="w-3.5 h-3.5" />
                <span>COOPERATIVE SECURITY SPECIALISTS</span>
              </div>
              <h2 className="text-2xl sm:text-3xl font-bold text-slate-100 tracking-tight">
                An Autonomous Multi-Agent Swarm
              </h2>
              <p className="text-xs sm:text-sm text-slate-400 font-mono">
                PHANTOM-X delegates assessment tasks to specialized, collaborative autonomous agents governed by deterministic policy.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
              {[
                {
                  title: "Discovery & Reconnaissance Agent",
                  desc: "Crawls runtime traffic, parses OpenAPI definitions, and reconstructs undocumented API routes.",
                  features: "Features 1, 2, 3",
                },
                {
                  title: "Behavioral Digital Twin Agent",
                  desc: "Constructs state machines, tracks role boundaries, and infers resource ownership invariants.",
                  features: "Features 4, 5, 6",
                },
                {
                  title: "Security Reasoning & Planning Agent",
                  desc: "Formulates target attack scenarios (BOLA/IDOR, privilege escalation, business logic flaws).",
                  features: "Features 7, 10, 11",
                },
                {
                  title: "Deterministic Safety Guardian Agent",
                  desc: "Gatekeeper enforcing strict domain allowlists, rate limits, and rollback state protection.",
                  features: "Feature 26",
                },
                {
                  title: "Counterfactual Attack Runner Agent",
                  desc: "Executes controlled HTTP test perturbations under leased execution boundaries.",
                  features: "Features 8, 13–17",
                },
                {
                  title: "Self-Challenging Proof Engine",
                  desc: "Executes falsification tests to eliminate false positives and seal cryptographic evidence.",
                  features: "Features 18, 19",
                },
              ].map((agent, i) => (
                <div key={i} className="p-5 rounded-lg bg-phantom-950 border border-slate-800 space-y-2 font-mono">
                  <div className="flex items-center justify-between text-[10px] text-cyan-400">
                    <span>AGENT #{i + 1}</span>
                    <span className="text-slate-500">{agent.features}</span>
                  </div>
                  <h3 className="text-sm font-bold text-slate-100">{agent.title}</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">{agent.desc}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Section 4: Deterministic Guardrails Guarantee */}
        <section className="max-w-5xl mx-auto px-6">
          <div className="cyber-card rounded-xl p-8 space-y-6 border-emerald-500/30">
            <div className="flex items-center gap-3">
              <div className="p-2 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                <Lock className="w-6 h-6" />
              </div>
              <div>
                <h2 className="text-xl font-bold text-slate-100 font-mono">
                  Deterministic Safety Guarantee: Zero Unbounded LLM Payloads
                </h2>
                <span className="text-xs text-emerald-400 font-mono">
                  Enforced at the network boundary before every outbound request
                </span>
              </div>
            </div>

            <p className="text-xs sm:text-sm text-slate-300 leading-relaxed font-mono">
              Unlike generic AI tools that send unconstrained generated text to endpoints, PHANTOM-X enforces a strict
              mathematical principle: <strong className="text-slate-100">LLM proposes &rarr; deterministic policy authorizes &rarr; constrained runner executes &rarr; evidence engine records</strong>.
              Stale worker leases, out-of-scope targets, and unapproved state mutations are revoked automatically.
            </p>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-2 font-mono text-xs">
              <div className="p-3 rounded bg-phantom-950 border border-slate-800">
                <span className="text-slate-200 font-semibold block mb-1">Strict In-Scope Fencing</span>
                <span className="text-slate-400">Out-of-scope requests blocked unconditionally at the runner level.</span>
              </div>
              <div className="p-3 rounded bg-phantom-950 border border-slate-800">
                <span className="text-slate-200 font-semibold block mb-1">Worker Lease Fencing</span>
                <span className="text-slate-400">Expired or revoked workers cannot issue further HTTP requests.</span>
              </div>
              <div className="p-3 rounded bg-phantom-950 border border-slate-800">
                <span className="text-slate-200 font-semibold block mb-1">Automatic Rollback Guards</span>
                <span className="text-slate-400">Restores baseline application state following mutation tests.</span>
              </div>
            </div>
          </div>
        </section>

        {/* Section 5: Call to Action */}
        <section className="max-w-4xl mx-auto px-6 text-center space-y-6">
          <div className="p-8 rounded-xl bg-gradient-to-b from-phantom-900 to-phantom-950 border border-slate-800 space-y-4">
            <h2 className="text-2xl sm:text-3xl font-bold text-slate-100 tracking-tight">
              Ready to Investigate Your Application?
            </h2>
            <p className="text-xs sm:text-sm text-slate-400 font-mono max-w-xl mx-auto">
              Launch an authorized assessment in minutes. Watch the autonomous swarm uncover real vulnerabilities backed by repeatable proof.
            </p>
            <div className="pt-2">
              <Link
                to="/missions/new"
                className="inline-flex items-center gap-2 px-6 py-3 rounded bg-gradient-to-r from-emerald-500 to-teal-500 hover:from-emerald-400 hover:to-teal-400 text-slate-950 font-bold text-xs tracking-wider uppercase transition-all glow-emerald"
              >
                <Rocket className="w-4 h-4" />
                <span>Initialize Security Mission</span>
              </Link>
            </div>
          </div>
        </section>
      </div>
    </>
  );
};

export default HomePage;
