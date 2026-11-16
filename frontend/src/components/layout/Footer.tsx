import React from "react";
import { Link } from "react-router-dom";
import { ShieldAlert, ShieldCheck, Terminal, ExternalLink, ArrowRight, Lock } from "lucide-react";
import { SITE_CONFIG } from "../../config/site";

interface FooterProps {
  variant?: "marketing" | "app";
}

export const Footer: React.FC<FooterProps> = ({ variant = "marketing" }) => {
  const currentYear = new Date().getFullYear();

  if (variant === "app") {
    return (
      <footer className="mt-auto py-3.5 px-6 border-t border-[#1D2B3A] bg-[#060910] text-xs text-[#91A1B4] flex flex-wrap items-center justify-between gap-3 flex-shrink-0 font-mono">
        <div className="flex items-center gap-2">
          <span className="text-[#00E6A0] font-semibold">{SITE_CONFIG.name}</span>
          <span>· DAST_CORE v{SITE_CONFIG.version}</span>
          <span className="hidden sm:inline text-[#607186]">·</span>
          <span className="hidden sm:inline text-[#607186]">DETERMINISTIC_FENCE_ENFORCED</span>
        </div>
        <div className="flex items-center gap-4 text-xs">
          <Link to="/documentation" className="hover:text-[#F0F5F9] transition-colors">DOCS</Link>
          <Link to="/security" className="hover:text-[#F0F5F9] transition-colors">SAFETY_POLICY</Link>
          <Link to="/privacy-policy" className="hover:text-[#F0F5F9] transition-colors">PRIVACY</Link>
          <span className="text-[#607186]">&copy; {currentYear} {SITE_CONFIG.legalEntity}</span>
        </div>
      </footer>
    );
  }

  return (
    <footer className="border-t border-slate-800/80 bg-phantom-950 font-mono text-xs">
      <div className="max-w-7xl mx-auto px-6 py-12 lg:py-16">
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-8">
          {/* Brand Col (2 cols) */}
          <div className="lg:col-span-2 space-y-4">
            <Link to="/" className="flex items-center gap-2.5">
              <div className="p-1.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
                <ShieldAlert className="w-5 h-5" />
              </div>
              <span className="font-bold text-base tracking-wider text-slate-100">
                PHANTOM-X
              </span>
            </Link>
            <p className="text-slate-400 text-xs leading-relaxed max-w-sm">
              Autonomous application security testing with evidence-backed vulnerability verification.
              Deterministic guardrails, multi-agent reasoning, and zero hallucinated findings.
            </p>
            <div className="flex items-center gap-2 text-[11px] text-emerald-400">
              <Lock className="w-3.5 h-3.5" />
              <span>Deterministic Scope & Rollback Guaranteed</span>
            </div>
          </div>

          {/* Platform Links */}
          <div className="space-y-3">
            <h3 className="text-slate-200 font-semibold uppercase tracking-wider text-xs">
              Platform
            </h3>
            <ul className="space-y-2 text-slate-400 text-xs">
              <li>
                <Link to="/platform" className="hover:text-cyan-400 transition-colors">
                  Architecture & Swarm
                </Link>
              </li>
              <li>
                <Link to="/features" className="hover:text-cyan-400 transition-colors">
                  27 Features & Checks
                </Link>
              </li>
              <li>
                <Link to="/how-it-works" className="hover:text-cyan-400 transition-colors">
                  How It Works
                </Link>
              </li>
              <li>
                <Link to="/security" className="hover:text-cyan-400 transition-colors">
                  Safety Guardian HUD
                </Link>
              </li>
              <li>
                <Link to="/missions/new" className="hover:text-cyan-400 transition-colors text-emerald-400">
                  Launch Assessment &rarr;
                </Link>
              </li>
            </ul>
          </div>

          {/* Documentation & Resources */}
          <div className="space-y-3">
            <h3 className="text-slate-200 font-semibold uppercase tracking-wider text-xs">
              Resources
            </h3>
            <ul className="space-y-2 text-slate-400 text-xs">
              <li>
                <Link to="/documentation" className="hover:text-cyan-400 transition-colors">
                  Documentation & API
                </Link>
              </li>
              <li>
                <a href="/llms.txt" target="_blank" rel="noopener noreferrer" className="hover:text-cyan-400 transition-colors flex items-center gap-1">
                  <span>llms.txt Specification</span>
                  <ExternalLink className="w-3 h-3 text-slate-500" />
                </a>
              </li>
              <li>
                <a href="/sitemap.xml" target="_blank" rel="noopener noreferrer" className="hover:text-cyan-400 transition-colors flex items-center gap-1">
                  <span>Sitemap</span>
                  <ExternalLink className="w-3 h-3 text-slate-500" />
                </a>
              </li>
              <li>
                <Link to="/app" className="hover:text-cyan-400 transition-colors">
                  Operator Console
                </Link>
              </li>
            </ul>
          </div>

          {/* Legal & Inquiries */}
          <div className="space-y-3">
            <h3 className="text-slate-200 font-semibold uppercase tracking-wider text-xs">
              Company & Legal
            </h3>
            <ul className="space-y-2 text-slate-400 text-xs">
              <li>
                <Link to="/contact" className="hover:text-cyan-400 transition-colors">
                  Contact & Inquiries
                </Link>
              </li>
              <li>
                <Link to="/privacy-policy" className="hover:text-cyan-400 transition-colors">
                  Privacy Policy
                </Link>
              </li>
              <li>
                <Link to="/terms-of-service" className="hover:text-cyan-400 transition-colors">
                  Terms of Service
                </Link>
              </li>
              <li>
                <span className="text-slate-500 text-[11px]">
                  Enterprise Support: {SITE_CONFIG.contactEmail}
                </span>
              </li>
            </ul>
          </div>
        </div>

        {/* Bottom Bar */}
        <div className="mt-12 pt-6 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-4 text-slate-500 text-[11px]">
          <div>
            &copy; {currentYear} {SITE_CONFIG.legalEntity}. All rights reserved.
          </div>
          <div className="flex items-center gap-4">
            <span className="text-emerald-400/80">Deterministic Zero-False-Positive Guarantee</span>
            <span>&bull;</span>
            <span className="text-slate-500 font-mono">v{SITE_CONFIG.version} Production Build</span>
          </div>
        </div>
      </div>
    </footer>
  );
};

export default Footer;
