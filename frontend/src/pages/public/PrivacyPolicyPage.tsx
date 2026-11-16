import React from "react";
import { Link } from "react-router-dom";
import { Lock, ShieldCheck } from "lucide-react";
import { SEOHead } from "../../components/common/SEOHead";
import { SITE_CONFIG } from "../../config/site";

export const PrivacyPolicyPage: React.FC = () => {
  return (
    <>
      <SEOHead
        title="Privacy Policy | PHANTOM-X"
        description="Learn how PHANTOM-X handles telemetry, sanitizes sensitive tokens, and ensures zero persistent secret retention."
        canonicalPath="/privacy-policy"
      />

      <div className="max-w-4xl mx-auto px-6 py-12 space-y-12 font-mono text-xs">
        {/* Breadcrumb */}
        <nav aria-label="Breadcrumb" className="text-xs text-slate-500 flex items-center gap-2">
          <Link to="/" className="hover:text-slate-300">Home</Link>
          <span>/</span>
          <span className="text-emerald-400">Privacy Policy</span>
        </nav>

        {/* Header with single H1 */}
        <div className="space-y-4">
          <div className="inline-flex items-center gap-2 px-2.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 text-xs">
            <Lock className="w-3.5 h-3.5" />
            <span>LEGAL // DATA GOVERNANCE</span>
          </div>
          <h1 className="text-3xl sm:text-4xl font-extrabold text-slate-100 tracking-tight">
            PHANTOM-X Privacy and Data Handling Policy
          </h1>
          <p className="text-xs text-slate-500">
            Last Updated: {new Date().toLocaleDateString("en-US", { month: "long", year: "numeric" })}
          </p>
        </div>

        <div className="space-y-8 text-slate-300 leading-relaxed cyber-card p-6 md:p-8 rounded-xl">
          <section className="space-y-2">
            <h2 className="text-sm font-bold text-slate-100 uppercase">1. Core Philosophy: Zero Secret Retention</h2>
            <p>
              PHANTOM-X operates on the fundamental cybersecurity principle of minimal data exposure. We do not store,
              harvest, or sell sensitive customer payloads, user credentials, or unredacted token material.
            </p>
          </section>

          <section className="space-y-2">
            <h2 className="text-sm font-bold text-slate-100 uppercase">2. Automated Secret Redaction</h2>
            <p>
              During autonomous dynamic security assessments, forensic evidence collection routines automatically
              scrub Authorization headers, Bearer tokens, API keys, session cookies, passwords, and sensitive PII.
              Redacted tokens are replaced with standardized sanitized representations (e.g. &lt;REDACTED_BEARER_TOKEN&gt;).
            </p>
          </section>

          <section className="space-y-2">
            <h2 className="text-sm font-bold text-slate-100 uppercase">3. Telemetry and Test Metadata</h2>
            <p>
              The platform records technical telemetry necessary to provide verification proof: HTTP status codes,
              response timings, endpoint paths, and differential falsification results. This data is strictly scoped
              to your designated organization and is never shared across tenants.
            </p>
          </section>

          <section className="space-y-2">
            <h2 className="text-sm font-bold text-slate-100 uppercase">4. Data Erasure and Purging</h2>
            <p>
              Authorized operators can decommission and purge application records, scan telemetry, and forensic proof
              artifacts at any time via the API or Operator Console.
            </p>
          </section>

          <section className="space-y-2">
            <h2 className="text-sm font-bold text-slate-100 uppercase">5. Contact</h2>
            <p>
              For privacy-related questions or data deletion requests, contact our security office at:{" "}
              <a href={`mailto:${SITE_CONFIG.contactEmail}`} className="text-cyan-400 hover:underline">
                {SITE_CONFIG.contactEmail}
              </a>.
            </p>
          </section>
        </div>
      </div>
    </>
  );
};

export default PrivacyPolicyPage;
