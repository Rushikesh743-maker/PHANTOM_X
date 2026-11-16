import React, { useState } from "react";
import { Link, Outlet, useLocation } from "react-router-dom";
import {
  ShieldAlert,
  Rocket,
  Menu,
  X,
  ExternalLink,
  Lock,
  Terminal,
  ChevronRight,
} from "lucide-react";
import { Footer } from "./Footer";
import { SITE_CONFIG } from "../../config/site";

export const PublicLayout: React.FC = () => {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const location = useLocation();

  const navLinks = [
    { label: "Platform", path: "/platform" },
    { label: "Features", path: "/features" },
    { label: "How It Works", path: "/how-it-works" },
    { label: "Security & Safety", path: "/security" },
    { label: "Documentation", path: "/documentation" },
    { label: "Contact", path: "/contact" },
  ];

  return (
    <div className="min-h-screen bg-phantom-950 text-slate-100 flex flex-col font-mono selection:bg-emerald-500/20 selection:text-emerald-300">
      {/* Public Top Navigation */}
      <header className="sticky top-0 z-50 bg-phantom-950/90 backdrop-blur-md border-b border-slate-800/80">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between">
          {/* Brand Logo */}
          <Link to="/" className="flex items-center gap-3">
            <div className="p-1.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div>
              <span className="font-bold tracking-wider text-base text-slate-100">
                PHANTOM-X
              </span>
              <span className="hidden sm:inline-block ml-2 text-[10px] px-1.5 py-0.2 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                AUTONOMOUS DAST
              </span>
            </div>
          </Link>

          {/* Desktop Navigation Links */}
          <nav className="hidden md:flex items-center gap-6 text-xs text-slate-300 font-medium">
            {navLinks.map((link) => {
              const isActive = location.pathname === link.path;
              return (
                <Link
                  key={link.path}
                  to={link.path}
                  className={`hover:text-cyan-400 transition-colors ${
                    isActive ? "text-cyan-400 font-semibold border-b border-cyan-400 pb-0.5" : "text-slate-400"
                  }`}
                >
                  {link.label}
                </Link>
              );
            })}
          </nav>

          {/* Header Action Buttons */}
          <div className="hidden sm:flex items-center gap-3">
            <Link
              to="/app"
              className="px-3 py-1.5 rounded border border-slate-700/80 hover:border-slate-600 text-slate-300 hover:text-slate-100 text-xs transition-colors"
            >
              Operator Console
            </Link>
            <Link
              to="/missions/new"
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-gradient-to-r from-emerald-500 to-teal-500 hover:from-emerald-400 hover:to-teal-400 text-slate-950 font-semibold text-xs tracking-wider uppercase transition-all shadow-md shadow-emerald-950/40 glow-emerald"
            >
              <Rocket className="w-3.5 h-3.5" />
              <span>Launch Mission</span>
            </Link>
          </div>

          {/* Mobile Menu Toggle */}
          <button
            onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
            className="md:hidden p-2 text-slate-400 hover:text-slate-200"
            aria-label="Toggle navigation menu"
          >
            {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>

        {/* Mobile Dropdown Menu */}
        {mobileMenuOpen && (
          <div className="md:hidden bg-phantom-900 border-b border-slate-800 px-6 py-4 space-y-3">
            <nav className="flex flex-col space-y-2 text-xs">
              {navLinks.map((link) => (
                <Link
                  key={link.path}
                  to={link.path}
                  onClick={() => setMobileMenuOpen(false)}
                  className="py-1.5 text-slate-300 hover:text-cyan-400"
                >
                  {link.label}
                </Link>
              ))}
            </nav>
            <div className="pt-3 border-t border-slate-800 flex flex-col gap-2">
              <Link
                to="/app"
                onClick={() => setMobileMenuOpen(false)}
                className="py-2 text-center text-xs text-slate-300 border border-slate-700 rounded"
              >
                Operator Console
              </Link>
              <Link
                to="/missions/new"
                onClick={() => setMobileMenuOpen(false)}
                className="py-2 text-center text-xs font-semibold bg-emerald-500 text-slate-950 rounded"
              >
                Launch Assessment Mission
              </Link>
            </div>
          </div>
        )}
      </header>

      {/* Main Content Area */}
      <main className="flex-1">
        <Outlet />
      </main>

      {/* Marketing Footer */}
      <Footer variant="marketing" />
    </div>
  );
};

export default PublicLayout;
