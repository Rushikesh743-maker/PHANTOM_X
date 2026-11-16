import React from "react";
import { Link } from "react-router-dom";
import {
  Cpu,
  Layers,
  Lock,
  Radar,
  Bug,
  Terminal,
  ShieldCheck,
  ArrowRight,
  GitFork,
  Radio,
  Workflow,
  CheckCircle2,
} from "lucide-react";
import { SEOHead } from "../../components/common/SEOHead";

export const PlatformPage: React.FC = () => {
  return (
    <>
      <SEOHead
        title="PHANTOM-X Platform | Autonomous Security Intelligence"
        description="Explore how PHANTOM-X discovers APIs, analyzes application behavior, generates security hypotheses, and verifies vulnerabilities through controlled testing."
        canonicalPath="/platform"
        structuredData={{
          "@context": "https://schema.org",
          "@type": "BreadcrumbList",
          "itemListElement": [
            { "@type": "ListItem", "position": 1, "name": "Home", "item": "https://phantom-x.security/" },
            { "@type": "ListItem", "position": 2, "name": "Platform", "item": "https://phantom-x.security/platform" }
          ]
        }}
      />

      <div className="max-w-6xl mx-auto px-6 py-12 space-y-16 font-mono">
        {/* Breadcrumbs */}
        <nav aria-label="Breadcrumb" className="text-xs text-slate-500 flex items-center gap-2">
          <Link to="/" className="hover:text-slate-300">Home</Link>
          <span>/</span>
          <span className="text-emerald-400">Platform</span>
        </nav>

        {/* Header with single H1 */}
        <div className="space-y-4 max-w-3xl">
          <div className="inline-flex items-center gap-2 px-2.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 text-xs">
            <Cpu className="w-3.5 h-3.5" />
            <span>ARCHITECTURE // PLATFORM SPECIFICATION</span>
          </div>
          <h1 className="text-3xl sm:text-4xl lg:text-5xl font-extrabold text-slate-100 tracking-tight">
            One Platform for Autonomous Application Security Testing
          </h1>
          <p className="text-sm text-slate-400 leading-relaxed">
            PHANTOM-X replaces static rules and disconnected vulnerability scanners with an integrated
            autonomous reasoning and controlled execution engine.
          </p>
        </div>

        {/* Architectural Pillars Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
          {/* Pillar 1: Discovery & Behavioral Modeling */}
          <div className="cyber-card rounded-xl p-6 space-y-4">
            <div className="flex items-center gap-3 border-b border-slate-800 pb-3">
              <div className="p-2 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
                <Radar className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-100">1. Discovery & Digital Twin Modeling</h2>
                <span className="text-[11px] text-slate-500">Features 1 through 6</span>
              </div>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              Traditional DAST tools require manual OpenAPI schemas or crawl blindly. PHANTOM-X continuously
              reconstructs the target application's attack surface using multi-source telemetry: OpenAPI definitions,
              traffic crawl inferences, and sequence diagrams.
            </p>
            <ul className="space-y-2 text-xs text-slate-400">
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>Automated parameter schema & route inference</span>
              </li>
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>Behavioral state machine invariant extraction</span>
              </li>
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>Role and resource ownership relationship mapping</span>
              </li>
            </ul>
          </div>

          {/* Pillar 2: Security Reasoning & Planning */}
          <div className="cyber-card rounded-xl p-6 space-y-4">
            <div className="flex items-center gap-3 border-b border-slate-800 pb-3">
              <div className="p-2 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                <Workflow className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-100">2. Autonomous Security Reasoning</h2>
                <span className="text-[11px] text-slate-500">Features 7 through 12</span>
              </div>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              Rather than spraying thousands of generic payloads, specialized agents formulate targeted security
              hypotheses. Agents analyze business logic flows, state dependencies, and role definitions to identify
              plausible privilege escalation paths and BOLA object swaps.
            </p>
            <ul className="space-y-2 text-xs text-slate-400">
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>Autonomous counterfactual scenario generation</span>
              </li>
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>Multi-step attack chain correlation & choke point discovery</span>
              </li>
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>Context-aware risk scoring based on CVSS & business impact</span>
              </li>
            </ul>
          </div>

          {/* Pillar 3: Deterministic Safety Guardian */}
          <div className="cyber-card rounded-xl p-6 space-y-4">
            <div className="flex items-center gap-3 border-b border-slate-800 pb-3">
              <div className="p-2 rounded bg-amber-500/10 text-amber-400 border border-amber-500/30">
                <Lock className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-100">3. Deterministic Safety Guardian</h2>
                <span className="text-[11px] text-slate-500">Feature 26 Central Safety Authority</span>
              </div>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              AI hallucinations never hit the network. The Central Safety Guardian sits between agent proposals and
              outbound test dispatch. Every request is verified against strict allowlists: in-scope domain, permitted
              paths, rate limit limits, and rollback state guarantees.
            </p>
            <ul className="space-y-2 text-xs text-slate-400">
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>Out-of-scope requests blocked unconditionally</span>
              </li>
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>Worker lease fencing prevents stale execution</span>
              </li>
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>Automatic rollback restoration for test mutations</span>
              </li>
            </ul>
          </div>

          {/* Pillar 4: Proof Engine & Forensic Evidence */}
          <div className="cyber-card rounded-xl p-6 space-y-4">
            <div className="flex items-center gap-3 border-b border-slate-800 pb-3">
              <div className="p-2 rounded bg-rose-500/10 text-rose-400 border border-rose-500/30">
                <Terminal className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-100">4. Self-Challenging Proof Engine</h2>
                <span className="text-[11px] text-slate-500">Features 18 through 21</span>
              </div>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              Every vulnerability reported by PHANTOM-X is independently verified by a dedicated proof engine.
              Falsification tests ensure that findings represent real, repeatable security weaknesses rather than
              network timeouts or standard server errors.
            </p>
            <ul className="space-y-2 text-xs text-slate-400">
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>Independent falsification testing for 0% false positives</span>
              </li>
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>Cryptographically sealed forensic evidence (SHA-256)</span>
              </li>
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                <span>Automatic redaction of passwords, tokens, and cookies</span>
              </li>
            </ul>
          </div>
        </div>

        {/* Bottom CTA */}
        <div className="p-8 rounded-xl bg-phantom-950 border border-slate-800 text-center space-y-4">
          <h2 className="text-xl font-bold text-slate-100">Explore the 27 Platform Capabilities</h2>
          <p className="text-xs text-slate-400 max-w-xl mx-auto">
            Discover how PHANTOM-X integrates application understanding, security reasoning, controlled execution,
            and regression testing into one platform.
          </p>
          <div className="pt-2 flex justify-center gap-4">
            <Link
              to="/features"
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded bg-cyan-600 hover:bg-cyan-500 text-slate-950 text-xs font-bold uppercase transition-colors"
            >
              <span>View 27 Features Matrix</span>
              <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </div>
      </div>
    </>
  );
};

export default PlatformPage;
