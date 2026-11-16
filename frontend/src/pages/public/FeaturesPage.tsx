import React, { useState } from "react";
import { Link } from "react-router-dom";
import {
  Compass,
  Layers,
  Bug,
  History,
  Lock,
  Wrench,
  Cpu,
  ArrowRight,
  ShieldCheck,
  CheckCircle2,
  Terminal,
  Filter,
} from "lucide-react";
import { SEOHead } from "../../components/common/SEOHead";

export const FeaturesPage: React.FC = () => {
  const [activeGroup, setActiveGroup] = useState<string>("ALL");

  const featureGroups = [
    {
      group: "Application Understanding",
      badge: "Features 1–6",
      desc: "Multi-source reconnaissance, dynamic schema inference, digital twin modeling, and role mapping.",
      items: [
        { id: "F01", name: "Application Registration & Profiling", desc: "Automated fingerprinting, environment tagging, and architectural metadata cataloging." },
        { id: "F02", name: "Multi-Source API Discovery", desc: "Passive traffic crawlers, OpenAPI/Swagger imports, and dynamic schema inference." },
        { id: "F03", name: "API Inventory & Topology Mapping", desc: "Interactive node-and-edge visualization connecting controllers, resources, and endpoints." },
        { id: "F04", name: "Behavioral Digital Twin & Baselines", desc: "Infers normative state machines and baseline data expectations to detect deviations." },
        { id: "F05", name: "Workflow Discovery & Sequence Graphs", desc: "Maps multi-step transactional sequences and state-dependent route workflows." },
        { id: "F06", name: "Role & Resource Relationship Mapping", desc: "Extracts authorization matrices linking tenant scopes, roles, and resource IDs." },
      ],
    },
    {
      group: "Security Reasoning",
      badge: "Features 7–12",
      desc: "Hypothesis generation, counterfactual scenarios, attack chains, and context-aware risk scoring.",
      items: [
        { id: "F07", name: "Autonomous Test Planning", desc: "Generates structured test plans targeted at vulnerable architectural invariants." },
        { id: "F08", name: "Counterfactual Attack Laboratory", desc: "Formulates 'what-if' token mutations and boundary swaps in isolated test contexts." },
        { id: "F09", name: "Attack Chain Intelligence", desc: "Correlates multi-step vulnerability sequences and identifies architectural choke points." },
        { id: "F10", name: "Auth & Access Scenario Generation", desc: "Designs complex cross-role authentication bypass and token replay attack scenarios." },
        { id: "F11", name: "Business Logic Scenario Generation", desc: "Identifies workflow state bypasses (e.g. checkout manipulation, skip verification)." },
        { id: "F12", name: "Risk Scoring & Prioritization", desc: "Calculates CVSS v3.1 and contextual business impact to eliminate notification noise." },
      ],
    },
    {
      group: "Testing, Proof & Evidence",
      badge: "Features 13–19",
      desc: "Controlled HTTP test execution, core security checks, falsification proofs, and sanitized evidence.",
      items: [
        { id: "F13", name: "BOLA / IDOR Testing", desc: "Autonomous object-level authorization testing across tenants and resource IDs." },
        { id: "F14", name: "Tenant Isolation & Data Exposure", desc: "Verifies cross-tenant data boundaries in multi-tenant SaaS environments." },
        { id: "F15", name: "Role Privilege Escalation", desc: "Tests vertical and horizontal permission elevation on protected administrative APIs." },
        { id: "F16", name: "Controlled HTTP Test Execution Engine", desc: "Fenced runner enforcing strict worker leases, rate limits, and rollback state guards." },
        { id: "F17", name: "Core API Security Checks", desc: "Analyzes CORS policies, HTTP methods, parameter tampering, and security headers." },
        { id: "F18", name: "Self-Challenging Proof Engine", desc: "Differential falsification testing guaranteeing zero false-positive exploit verification." },
        { id: "F19", name: "Forensic Evidence Collection & Redaction", desc: "Captures sanitized request/response dumps sealed under SHA-256 verification hashes." },
      ],
    },
    {
      group: "Memory, Governance & Remediation",
      badge: "Features 20–27",
      desc: "Regression time-travel diffing, executive PDF reports, interactive playground, and remediation.",
      items: [
        { id: "F20", name: "Time-Travel Regression Testing", desc: "Diffs current findings against historical baselines to verify fixes and regressions." },
        { id: "F21", name: "Vulnerability Reports & PDF Exports", desc: "Generates executive summaries and technical PDFs with complete reproduction steps." },
        { id: "F22", name: "Security Dashboard & Analytics", desc: "Fleet-wide posture metrics, vulnerability distributions, and trend analytics." },
        { id: "F23", name: "Scan History & Diff Comparison", desc: "Granular comparison of security posture across deployment cycles and Git commits." },
        { id: "F24", name: "Interactive PHANTOM Playground", desc: "Sandboxed terminal environment for manual exploit verification and payload testing." },
        { id: "F25", name: "Audit Logs & Execution History", desc: "Cryptographically verifiable audit log tracking every agent decision and test dispatch." },
        { id: "F26", name: "Central Scope & Safety Guardian", desc: "Deterministic policy engine enforcing allowed domains, paths, and lease boundaries." },
        { id: "F27", name: "Risk-Based Remediation Guidance", desc: "Provides developer-friendly code patches, framework guidance, and PR templates." },
      ],
    },
  ];

  const filteredGroups = activeGroup === "ALL"
    ? featureGroups
    : featureGroups.filter((g) => g.group.toLowerCase().includes(activeGroup.toLowerCase()));

  return (
    <>
      <SEOHead
        title="PHANTOM-X Features | Intelligent API Security Testing"
        description="Explore autonomous API discovery, behavioral analysis, attack chain intelligence, controlled security testing, vulnerability verification, and remediation."
        canonicalPath="/features"
        structuredData={{
          "@context": "https://schema.org",
          "@type": "BreadcrumbList",
          "itemListElement": [
            { "@type": "ListItem", "position": 1, "name": "Home", "item": "https://phantom-x.security/" },
            { "@type": "ListItem", "position": 2, "name": "Features", "item": "https://phantom-x.security/features" }
          ]
        }}
      />

      <div className="max-w-6xl mx-auto px-6 py-12 space-y-16 font-mono">
        {/* Breadcrumb */}
        <nav aria-label="Breadcrumb" className="text-xs text-slate-500 flex items-center gap-2">
          <Link to="/" className="hover:text-slate-300">Home</Link>
          <span>/</span>
          <span className="text-emerald-400">Features</span>
        </nav>

        {/* Header with single H1 */}
        <div className="space-y-4 max-w-3xl">
          <div className="inline-flex items-center gap-2 px-2.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 text-xs">
            <Layers className="w-3.5 h-3.5" />
            <span>CAPABILITIES // 27 INTEGRATED DAST MODULES</span>
          </div>
          <h1 className="text-3xl sm:text-4xl lg:text-5xl font-extrabold text-slate-100 tracking-tight">
            Discover, Test, Verify, and Secure Your APIs
          </h1>
          <p className="text-sm text-slate-400 leading-relaxed">
            Every feature in PHANTOM-X operates as part of an integrated autonomous security testing pipeline.
            Explore all 27 integrated capabilities across discovery, reasoning, testing, and memory.
          </p>
        </div>

        {/* Category Filter Pills */}
        <div className="flex flex-wrap gap-2 text-xs">
          {["ALL", "Understanding", "Reasoning", "Testing", "Remediation"].map((cat) => (
            <button
              key={cat}
              onClick={() => setActiveGroup(cat)}
              className={`px-3 py-1.5 rounded transition-colors ${
                activeGroup === cat
                  ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 glow-cyan font-bold"
                  : "bg-phantom-950 text-slate-400 hover:text-slate-200 border border-slate-800"
              }`}
            >
              {cat === "ALL" ? "All 27 Features" : cat}
            </button>
          ))}
        </div>

        {/* Feature Groups */}
        <div className="space-y-12">
          {filteredGroups.map((group, idx) => (
            <section key={idx} className="space-y-6">
              <div className="border-b border-slate-800 pb-3 flex items-center justify-between">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-emerald-400">{group.badge}</span>
                    <span className="text-slate-600">//</span>
                    <h2 className="text-xl font-bold text-slate-100">{group.group}</h2>
                  </div>
                  <p className="text-xs text-slate-400 mt-1">{group.desc}</p>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {group.items.map((item) => (
                  <div
                    key={item.id}
                    className="cyber-card rounded-lg p-5 space-y-2 hover:border-slate-700 transition-colors"
                  >
                    <div className="flex items-center justify-between text-[10px] text-cyan-400 font-bold">
                      <span>FEATURE {item.id}</span>
                      <span className="text-emerald-400/80">INTEGRATED</span>
                    </div>
                    <h3 className="text-sm font-bold text-slate-200">{item.name}</h3>
                    <p className="text-xs text-slate-400 leading-relaxed">{item.desc}</p>
                  </div>
                ))}
              </div>
            </section>
          ))}
        </div>

        {/* Bottom CTA */}
        <div className="p-8 rounded-xl bg-phantom-950 border border-slate-800 text-center space-y-4">
          <h2 className="text-xl font-bold text-slate-100">See How These Features Work Together</h2>
          <p className="text-xs text-slate-400 max-w-xl mx-auto">
            Experience how application discovery, autonomous reasoning, and proof verification connect in the live command center.
          </p>
          <div className="pt-2 flex justify-center gap-4">
            <Link
              to="/how-it-works"
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-bold uppercase transition-colors glow-emerald"
            >
              <span>View The 6-Stage Lifecycle</span>
              <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </div>
      </div>
    </>
  );
};

export default FeaturesPage;
