import React from "react";
import { Link } from "react-router-dom";
import { ShieldCheck, AlertTriangle } from "lucide-react";
import { SEOHead } from "../../components/common/SEOHead";
import { SITE_CONFIG } from "../../config/site";

export const TermsOfServicePage: React.FC = () => {
  return (
    <>
      <SEOHead
        title="Terms of Service & Authorized Use | PHANTOM-X"
        description="Terms and conditions governing the authorized deployment and autonomous testing execution of PHANTOM-X."
        canonicalPath="/terms-of-service"
      />

      <div className="max-w-4xl mx-auto px-6 py-12 space-y-12 font-mono text-xs">
        {/* Breadcrumb */}
        <nav aria-label="Breadcrumb" className="text-xs text-slate-500 flex items-center gap-2">
          <Link to="/" className="hover:text-slate-300">Home</Link>
          <span>/</span>
          <span className="text-emerald-400">Terms of Service</span>
        </nav>

        {/* Header with single H1 */}
        <div className="space-y-4">
          <div className="inline-flex items-center gap-2 px-2.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 text-xs">
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>LEGAL // AUTHORIZED USE POLICY</span>
          </div>
          <h1 className="text-3xl sm:text-4xl font-extrabold text-slate-100 tracking-tight">
            PHANTOM-X Terms of Service and Authorized Use Policy
          </h1>
          <p className="text-xs text-slate-500">
            Last Updated: {new Date().toLocaleDateString("en-US", { month: "long", year: "numeric" })}
          </p>
        </div>

        <div className="space-y-8 text-slate-300 leading-relaxed cyber-card p-6 md:p-8 rounded-xl">
          <section className="space-y-2">
            <h2 className="text-sm font-bold text-slate-100 uppercase">1. Strict Requirement of Explicit Authorization</h2>
            <p>
              PHANTOM-X is an autonomous security intelligence tool intended strictly for defensive cybersecurity testing.
              You represent and warrant that you are the lawful owner of, or have obtained explicit, verifiable written
              permission from the lawful owner to conduct security testing against any target domain, host, or IP address
              submitted to the platform.
            </p>
          </section>

          <section className="space-y-2">
            <h2 className="text-sm font-bold text-slate-100 uppercase">2. Prohibited Uses</h2>
            <p>
              You agree not to use PHANTOM-X to:
            </p>
            <ul className="space-y-1 list-disc list-inside text-slate-400">
              <li>Conduct unauthorized attacks or reconnaissance against third-party systems.</li>
              <li>Attempt to cause denial of service or disrupt production infrastructure availability.</li>
              <li>Bypass or tamper with the deterministic Safety Guardian or scope allowlist enforcement.</li>
              <li>Exfiltrate or misappropriate confidential data belonging to unauthorized entities.</li>
            </ul>
          </section>

          <section className="space-y-2">
            <h2 className="text-sm font-bold text-slate-100 uppercase">3. Deterministic Safety Boundaries</h2>
            <p>
              While PHANTOM-X includes automated rate limiting, worker lease fencing, and rollback state protection,
              the operator remains responsible for defining appropriate scope boundaries and scheduling assessments during
              suitable testing windows.
            </p>
          </section>

          <section className="space-y-2">
            <h2 className="text-sm font-bold text-slate-100 uppercase">4. Limitation of Liability</h2>
            <p>
              To the maximum extent permitted by applicable law, PHANTOM-X and its contributors shall not be liable for
              any indirect, incidental, special, consequential, or punitive damages arising from the use or inability to use
              the security testing platform.
            </p>
          </section>

          <section className="space-y-2">
            <h2 className="text-sm font-bold text-slate-100 uppercase">5. Contact and Governance</h2>
            <p>
              For legal inquiries regarding licensing and authorized testing terms, contact:{" "}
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

export default TermsOfServicePage;
