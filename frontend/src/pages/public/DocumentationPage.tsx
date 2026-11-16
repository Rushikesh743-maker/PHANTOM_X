import React from "react";
import { Link } from "react-router-dom";
import {
  FileText,
  Terminal,
  ExternalLink,
  Code2,
  BookOpen,
  Cpu,
  Layers,
  Lock,
  ArrowRight,
} from "lucide-react";
import { SEOHead } from "../../components/common/SEOHead";

export const DocumentationPage: React.FC = () => {
  return (
    <>
      <SEOHead
        title="Documentation & API Reference | PHANTOM-X"
        description="Technical documentation for the PHANTOM-X platform, REST API endpoints, Celery workers, and autonomous security agents."
        canonicalPath="/documentation"
        structuredData={{
          "@context": "https://schema.org",
          "@type": "BreadcrumbList",
          "itemListElement": [
            { "@type": "ListItem", "position": 1, "name": "Home", "item": "https://phantom-x.security/" },
            { "@type": "ListItem", "position": 2, "name": "Documentation", "item": "https://phantom-x.security/documentation" }
          ]
        }}
      />

      <div className="max-w-6xl mx-auto px-6 py-12 space-y-16 font-mono">
        {/* Breadcrumb */}
        <nav aria-label="Breadcrumb" className="text-xs text-slate-500 flex items-center gap-2">
          <Link to="/" className="hover:text-slate-300">Home</Link>
          <span>/</span>
          <span className="text-emerald-400">Documentation</span>
        </nav>

        {/* Header with single H1 */}
        <div className="space-y-4 max-w-3xl">
          <div className="inline-flex items-center gap-2 px-2.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 text-xs">
            <BookOpen className="w-3.5 h-3.5" />
            <span>DEVELOPER GUIDE // TECHNICAL REFERENCE</span>
          </div>
          <h1 className="text-3xl sm:text-4xl lg:text-5xl font-extrabold text-slate-100 tracking-tight">
            PHANTOM-X Technical Documentation & Architecture Reference
          </h1>
          <p className="text-sm text-slate-400 leading-relaxed">
            Everything you need to configure target applications, execute autonomous security assessments,
            integrate CI/CD pipelines, and inspect forensic evidence.
          </p>
        </div>

        {/* Documentation Sections */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <div className="cyber-card rounded-xl p-6 space-y-3">
            <Terminal className="w-5 h-5 text-cyan-400" />
            <h2 className="text-base font-bold text-slate-100">API Documentation</h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Explore the interactive Swagger and OpenAPI v3 schemas powering target registration, telemetry, and reporting.
            </p>
            <a
              href="http://localhost:8000/docs"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 text-xs text-cyan-400 hover:underline pt-2 font-semibold"
            >
              <span>Open Swagger API UI</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          </div>

          <div className="cyber-card rounded-xl p-6 space-y-3">
            <Cpu className="w-5 h-5 text-emerald-400" />
            <h2 className="text-base font-bold text-slate-100">Agent Swarm Architecture</h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Understand the multi-agent orchestration model: Discovery, Behavioral Twin, Planning, Safety, and Proof engines.
            </p>
            <Link
              to="/platform"
              className="inline-flex items-center gap-1.5 text-xs text-emerald-400 hover:underline pt-2 font-semibold"
            >
              <span>Read Architecture Guide</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          <div className="cyber-card rounded-xl p-6 space-y-3">
            <Lock className="w-5 h-5 text-amber-400" />
            <h2 className="text-base font-bold text-slate-100">Safety & Fencing Rules</h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Inspect Central Safety Guardian policies, atomic worker leases, monotonic fencing tokens, and rollback guards.
            </p>
            <Link
              to="/security"
              className="inline-flex items-center gap-1.5 text-xs text-amber-400 hover:underline pt-2 font-semibold"
            >
              <span>Review Safety Specs</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>
        </div>

        {/* Quickstart Code Block */}
        <div className="cyber-card rounded-xl p-6 md:p-8 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h2 className="text-sm font-bold text-slate-100 uppercase tracking-wider">
              Quickstart: Launch Assessment via CLI / REST API
            </h2>
            <span className="text-[10px] text-cyan-400">cURL / HTTP</span>
          </div>

          <div className="bg-phantom-950 p-4 rounded-lg border border-slate-800 text-xs text-slate-300 overflow-x-auto space-y-2">
            <pre className="text-slate-500"># 1. Register target application</pre>
            <pre className="text-cyan-400">curl -X POST http://localhost:8000/api/v1/applications/ \</pre>
            <pre className="text-slate-300">  -H "Authorization: Bearer &lt;OPERATOR_JWT&gt;" \</pre>
            <pre className="text-slate-300">  -H "Content-Type: application/json" \</pre>
            <pre className="text-emerald-400">  -d '&#123;"name": "Staging API", "target_url": "https://api.staging.example.com", "app_type": "REST_API"&#125;'</pre>
            <div className="my-2 border-t border-slate-800/80" />
            <pre className="text-slate-500"># 2. Launch security scan</pre>
            <pre className="text-cyan-400">curl -X POST http://localhost:8000/api/v1/scans/ \</pre>
            <pre className="text-slate-300">  -H "Authorization: Bearer &lt;OPERATOR_JWT&gt;" \</pre>
            <pre className="text-slate-300">  -H "Content-Type: application/json" \</pre>
            <pre className="text-emerald-400">  -d '&#123;"application_id": "&lt;APP_ID&gt;", "notes": "Automated CI/CD security check"&#125;'</pre>
          </div>
        </div>
      </div>
    </>
  );
};

export default DocumentationPage;
