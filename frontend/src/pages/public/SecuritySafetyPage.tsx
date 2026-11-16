import React from "react";
import { Link } from "react-router-dom";
import {
  Lock,
  ShieldCheck,
  ShieldAlert,
  Terminal,
  CheckCircle2,
  AlertTriangle,
  ArrowRight,
  Cpu,
  Key,
  Layers,
} from "lucide-react";
import { SEOHead } from "../../components/common/SEOHead";

export const SecuritySafetyPage: React.FC = () => {
  return (
    <>
      <SEOHead
        title="Security & Safety Architecture | PHANTOM-X"
        description="Learn how the Central Safety Guardian, worker lease fencing, rollback guards, and multi-tenant isolation protect your production systems."
        canonicalPath="/security"
        structuredData={{
          "@context": "https://schema.org",
          "@type": "BreadcrumbList",
          "itemListElement": [
            { "@type": "ListItem", "position": 1, "name": "Home", "item": "https://phantom-x.security/" },
            { "@type": "ListItem", "position": 2, "name": "Security & Safety", "item": "https://phantom-x.security/security" }
          ]
        }}
      />

      <div className="max-w-6xl mx-auto px-6 py-12 space-y-16 font-mono">
        {/* Breadcrumb */}
        <nav aria-label="Breadcrumb" className="text-xs text-slate-500 flex items-center gap-2">
          <Link to="/" className="hover:text-slate-300">Home</Link>
          <span>/</span>
          <span className="text-emerald-400">Security & Safety</span>
        </nav>

        {/* Header with single H1 */}
        <div className="space-y-4 max-w-3xl">
          <div className="inline-flex items-center gap-2 px-2.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 text-xs">
            <Lock className="w-3.5 h-3.5" />
            <span>GOVERNANCE // SAFETY GUARDIAN SPECIFICATION</span>
          </div>
          <h1 className="text-3xl sm:text-4xl lg:text-5xl font-extrabold text-slate-100 tracking-tight">
            Deterministic Safety, Scope Fencing, and Data Governance
          </h1>
          <p className="text-sm text-slate-400 leading-relaxed">
            Autonomous cybersecurity requires uncompromising safety controls. PHANTOM-X enforces deterministic
            mathematical boundaries that prevent unbounded LLM execution, rogue test loops, and system degradation.
          </p>
        </div>

        {/* Core Pillars Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
          <div className="cyber-card rounded-xl p-6 space-y-4 border-emerald-500/30">
            <div className="flex items-center gap-3 border-b border-slate-800 pb-3">
              <div className="p-2 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-100">Deterministic Policy Interceptor</h2>
                <span className="text-[11px] text-slate-500">Feature 26 Central Safety Guardian</span>
              </div>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              Every operation proposed by planning agents must pass through the deterministic Central Safety Guardian.
              If an operation targets a non-allowlisted domain, accesses an excluded path (e.g. checkout, logout),
              or exceeds rate limit limits, it is rejected immediately before hitting the network stack.
            </p>
            <div className="p-3 rounded bg-phantom-950 border border-slate-800 text-xs text-slate-400">
              <strong className="text-emerald-400">Policy Principle:</strong> LLM proposes &rarr; deterministic policy authorizes &rarr; constrained runner executes.
            </div>
          </div>

          <div className="cyber-card rounded-xl p-6 space-y-4 border-cyan-500/30">
            <div className="flex items-center gap-3 border-b border-slate-800 pb-3">
              <div className="p-2 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
                <Lock className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-100">Worker Ownership Leases & Fencing</h2>
                <span className="text-[11px] text-slate-500">Atomic Execution Fencing</span>
              </div>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              Celery workers acquire atomic database leases with monotonic fencing tokens before executing attack plans.
              Heartbeat checks enforce that slow, stalled, or recovered workers cannot issue outbound HTTP requests once
              their lease expires or ownership has been reassigned.
            </p>
            <div className="p-3 rounded bg-phantom-950 border border-slate-800 text-xs text-slate-400">
              <strong className="text-cyan-400">Fencing Principle:</strong> Outbound requests check worker lease validity at the narrowest network boundary.
            </div>
          </div>

          <div className="cyber-card rounded-xl p-6 space-y-4 border-amber-500/30">
            <div className="flex items-center gap-3 border-b border-slate-800 pb-3">
              <div className="p-2 rounded bg-amber-500/10 text-amber-400 border border-amber-500/30">
                <Terminal className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-100">Rollback State Guards</h2>
                <span className="text-[11px] text-slate-500">Counterfactual Testing Isolation</span>
              </div>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              When tests require mutating state (e.g. creating test records or testing PUT endpoints), rollback state
              guards capture pre-test baselines and dispatch compensatory operations immediately after proof verification
              to ensure no residual test data remains in target databases.
            </p>
            <div className="p-3 rounded bg-phantom-950 border border-slate-800 text-xs text-slate-400">
              <strong className="text-amber-400">State Guard:</strong> Compensatory cleanup requests issued automatically upon test completion.
            </div>
          </div>

          <div className="cyber-card rounded-xl p-6 space-y-4 border-rose-500/30">
            <div className="flex items-center gap-3 border-b border-slate-800 pb-3">
              <div className="p-2 rounded bg-rose-500/10 text-rose-400 border border-rose-500/30">
                <Key className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-base font-bold text-slate-100">Automated Secret & PII Redaction</h2>
                <span className="text-[11px] text-slate-500">Forensic Evidence Sanitization</span>
              </div>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              Forensic evidence collection automatically scrubs authentication headers, passwords, cookies, credit card
              numbers, and sensitive tokens. Sealed evidence exhibits contain only sanitized cryptographic proof trees
              suitable for developer sharing and regulatory audits.
            </p>
            <div className="p-3 rounded bg-phantom-950 border border-slate-800 text-xs text-slate-400">
              <strong className="text-rose-400">Privacy Standard:</strong> Zero live secrets or unredacted tokens persisted in report artifacts.
            </div>
          </div>
        </div>

        {/* Compliance and Responsible Disclosure Statement */}
        <div className="p-6 rounded-xl bg-phantom-950 border border-slate-800 space-y-3 text-xs text-slate-400">
          <h2 className="text-sm font-bold text-slate-200 uppercase">Responsible Testing & Legal Standards</h2>
          <p className="leading-relaxed">
            PHANTOM-X is engineered strictly for authorized security assessments. Assessments cannot be initiated without
            explicit owner certification. All autonomous tests respect HTTP standards, safe concurrency limits, and operator-defined
            rate envelopes to ensure application availability and zero service degradation.
          </p>
        </div>
      </div>
    </>
  );
};

export default SecuritySafetyPage;
