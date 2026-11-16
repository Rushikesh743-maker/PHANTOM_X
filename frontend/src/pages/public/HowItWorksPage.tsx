import React from "react";
import { Link } from "react-router-dom";
import {
  Rocket,
  Radar,
  Workflow,
  Lock,
  Terminal,
  FileCheck,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Layers,
} from "lucide-react";
import { SEOHead } from "../../components/common/SEOHead";

export const HowItWorksPage: React.FC = () => {
  const lifecycleStages = [
    {
      step: "01",
      title: "Scope Declaration & Permission Certification",
      subtitle: "Experience 1 // Target Onboarding",
      desc: "The operator defines the target root URL, permitted path boundaries, excluded routes (e.g. billing, logout), and test identity roles. Testing begins only after explicit authorization certification.",
      enforcement: "Safety Guardian registers allowed domain boundary before any packet is dispatched.",
      icon: Rocket,
      color: "emerald",
    },
    {
      step: "02",
      title: "Multi-Source Discovery & Digital Twin Modeling",
      subtitle: "Features 1 through 6 // Reconnaissance",
      desc: "Autonomous discovery agents map the target surface using runtime crawlers, OpenAPI imports, and traffic observation. A Behavioral Digital Twin models state machines and resource ownership invariants.",
      enforcement: "Reconstructs undocumented endpoints, parameters, and role-to-resource ownership matrices.",
      icon: Radar,
      color: "cyan",
    },
    {
      step: "03",
      title: "Security Reasoning & Attack Plan Generation",
      subtitle: "Features 7 through 12 // Intelligence",
      desc: "Specialized planning agents analyze the digital twin to formulate testable vulnerability hypotheses: cross-tenant IDOR swaps, vertical privilege escalation, and business logic state bypasses.",
      enforcement: "Produces concrete, testable hypotheses rather than sending blind fuzzing payloads.",
      icon: Workflow,
      color: "amber",
    },
    {
      step: "04",
      title: "Deterministic Safety Guardian Authorization",
      subtitle: "Feature 26 // Gatekeeper",
      desc: "Every proposed test scenario is evaluated against central security policy: domain allowlist check, rate limit envelope, and rollback guard availability. Stale leases and unapproved requests are blocked.",
      enforcement: "Zero unbounded LLM output can bypass this deterministic network policy boundary.",
      icon: Lock,
      color: "emerald",
    },
    {
      step: "05",
      title: "Fenced Controlled HTTP Test Execution",
      subtitle: "Features 8, 13–17 // Controlled Execution",
      desc: "The Counterfactual Attack Runner issues targeted HTTP requests with mutated headers or swapped IDs under strict worker ownership leases. If a worker lease expires, request dispatch is revoked instantly.",
      enforcement: "Worker lease fencing guarantees duplicate executions and rogue workers cannot issue requests.",
      icon: Terminal,
      color: "rose",
    },
    {
      step: "06",
      title: "Self-Challenging Proof & Evidence Sealing",
      subtitle: "Features 18, 19, 21 // Independent Proof",
      desc: "The Self-Challenging Proof Engine runs independent differential falsification tests. When exploit repeatability is verified at 100%, sanitized HTTP evidence is captured and sealed with SHA-256 hashes.",
      enforcement: "Eliminates false positives by mathematically proving exploit repeatability before reporting.",
      icon: FileCheck,
      color: "emerald",
    },
  ];

  return (
    <>
      <SEOHead
        title="How PHANTOM-X Works | The Autonomous DAST Methodology"
        description="Learn how PHANTOM-X shifts dynamic application security testing from manual penetration scripts to an autonomous, evidence-backed security investigation."
        canonicalPath="/how-it-works"
        structuredData={{
          "@context": "https://schema.org",
          "@type": "BreadcrumbList",
          "itemListElement": [
            { "@type": "ListItem", "position": 1, "name": "Home", "item": "https://phantom-x.security/" },
            { "@type": "ListItem", "position": 2, "name": "How It Works", "item": "https://phantom-x.security/how-it-works" }
          ]
        }}
      />

      <div className="max-w-6xl mx-auto px-6 py-12 space-y-16 font-mono">
        {/* Breadcrumb */}
        <nav aria-label="Breadcrumb" className="text-xs text-slate-500 flex items-center gap-2">
          <Link to="/" className="hover:text-slate-300">Home</Link>
          <span>/</span>
          <span className="text-emerald-400">How It Works</span>
        </nav>

        {/* Header with single H1 */}
        <div className="space-y-4 max-w-3xl">
          <div className="inline-flex items-center gap-2 px-2.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 text-xs">
            <Workflow className="w-3.5 h-3.5" />
            <span>METHODOLOGY // 6-STAGE AUTONOMOUS PIPELINE</span>
          </div>
          <h1 className="text-3xl sm:text-4xl lg:text-5xl font-extrabold text-slate-100 tracking-tight">
            From Application Discovery to Verified Security Findings
          </h1>
          <p className="text-sm text-slate-400 leading-relaxed">
            PHANTOM-X operates as a disciplined autonomous security team: discovering application structure,
            modeling invariants, reasoning about weaknesses, and proving vulnerabilities under deterministic guardrails.
          </p>
        </div>

        {/* 6 Stages Timeline */}
        <div className="space-y-8 relative before:absolute before:inset-0 before:left-7 before:w-0.5 before:bg-slate-800 before:hidden md:before:block">
          {lifecycleStages.map((stage) => {
            const Icon = stage.icon;
            return (
              <div
                key={stage.step}
                className="relative flex flex-col md:flex-row items-start gap-6 cyber-card rounded-xl p-6 md:p-8"
              >
                <div className="p-3 rounded-lg bg-phantom-950 border border-slate-700 text-cyan-400 shrink-0">
                  <Icon className="w-6 h-6" />
                </div>

                <div className="flex-1 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-bold text-emerald-400">STAGE {stage.step}</span>
                      <span className="text-slate-600">//</span>
                      <span className="text-xs text-slate-400">{stage.subtitle}</span>
                    </div>
                  </div>

                  <h2 className="text-lg sm:text-xl font-bold text-slate-100">{stage.title}</h2>
                  <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">{stage.desc}</p>

                  <div className="p-3 rounded bg-phantom-950 border border-slate-800 text-xs text-slate-400 flex items-start gap-2">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                    <span>
                      <strong className="text-slate-200">Safety & Verification Standard:</strong> {stage.enforcement}
                    </span>
                  </div>
                </div>
              </div>
            );
          })}
        </div>

        {/* Bottom CTA */}
        <div className="p-8 rounded-xl bg-phantom-950 border border-slate-800 text-center space-y-4">
          <h2 className="text-xl font-bold text-slate-100">Observe This Pipeline in Action</h2>
          <p className="text-xs text-slate-400 max-w-xl mx-auto">
            Initialize an authorized mission and watch the multi-agent swarm execute discovery, reasoning, and proof in real time.
          </p>
          <div className="pt-2 flex justify-center gap-4">
            <Link
              to="/missions/new"
              className="inline-flex items-center gap-2 px-6 py-3 rounded bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-bold uppercase transition-colors glow-emerald"
            >
              <Rocket className="w-4 h-4" />
              <span>Initialize Security Mission</span>
            </Link>
          </div>
        </div>
      </div>
    </>
  );
};

export default HowItWorksPage;
