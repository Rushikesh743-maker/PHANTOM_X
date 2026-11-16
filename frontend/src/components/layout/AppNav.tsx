import React, { useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import {
  Shield,
  Settings,
  LogOut,
  Menu,
  X,
  Bell,
  Activity,
  Terminal,
} from "lucide-react";
import { useAuthStore } from "../../stores/authStore";

interface NavItem {
  label: string;
  to: string;
  matchPrefixes?: string[];
}

const NAV_ITEMS: NavItem[] = [
  { label: "Home", to: "/app", matchPrefixes: ["/app"] },
  { label: "Investigations", to: "/app/investigations", matchPrefixes: ["/app/investigations", "/missions/", "/scans/"] },
  { label: "Assets", to: "/app/assets", matchPrefixes: ["/app/assets", "/app/discovery", "/app/inventory", "/discovery", "/inventory"] },
  { label: "Findings", to: "/app/findings", matchPrefixes: ["/app/findings", "/app/vulnerabilities", "/vulnerabilities"] },
  { label: "Reports", to: "/app/reports", matchPrefixes: ["/app/reports", "/reports"] },
];

export const AppNav: React.FC = () => {
  const location = useLocation();
  const navigate = useNavigate();
  const { userEmail, userRole, logout } = useAuthStore();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);

  const isActive = (item: NavItem): boolean => {
    if (item.to === "/app" && location.pathname === "/app") return true;
    if (item.to === "/app") return false;
    return !!(item.matchPrefixes?.some(
      (prefix) => location.pathname === prefix || location.pathname.startsWith(prefix + "/") || location.pathname.startsWith(prefix)
    ));
  };

  const handleLogout = () => {
    logout();
    navigate("/login");
  };

  const initials = userEmail ? userEmail.slice(0, 2).toUpperCase() : "OP";

  return (
    <header className="sticky top-0 z-50 bg-[#060910]/90 backdrop-blur-md border-b border-[#1D2B3A] h-14 flex-shrink-0 transition-colors">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 h-full flex items-center justify-between gap-6">
        {/* Brand identity */}
        <div className="flex items-center gap-3">
          <Link to="/app" className="flex items-center gap-2.5 group">
            <div className="w-8 h-8 rounded-lg bg-[#0E1723] border border-[#1D2B3A] flex items-center justify-center text-white shadow-sm group-hover:border-[#00E6A0]/50 transition-all">
              <svg
                viewBox="0 0 24 24"
                fill="none"
                className="w-4 h-4 text-[#00E6A0] group-hover:scale-110 transition-transform"
                stroke="currentColor"
                strokeWidth="2.2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                <circle cx="12" cy="11" r="2" fill="currentColor" />
              </svg>
            </div>
            <div className="flex flex-col">
              <div className="flex items-center gap-1.5">
                <span className="font-bold text-[#F0F5F9] text-sm tracking-wider font-mono">PHANTOM-X</span>
                <span className="text-[9px] font-mono text-[#00E6A0] bg-[#00E6A0]/10 px-1.5 py-0.2 rounded font-semibold border border-[#00E6A0]/30">
                  CORE_v2.4
                </span>
              </div>
            </div>
          </Link>
        </div>

        {/* Center horizontal navigation */}
        <nav className="hidden md:flex items-center gap-1">
          {NAV_ITEMS.map((item) => {
            const active = isActive(item);
            return (
              <Link
                key={item.to}
                to={item.to}
                className={`relative px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all ${
                  active
                    ? "text-[#F0F5F9] bg-[#0E1723] border border-[#1D2B3A] font-semibold"
                    : "text-[#91A1B4] hover:text-[#F0F5F9] hover:bg-[#0E1723]/60"
                }`}
              >
                {item.label}
                {active && (
                  <span className="absolute bottom-[-13px] left-1/2 -translate-x-1/2 w-5 h-[2px] bg-[#00E6A0] rounded-full shadow-[0_0_8px_#00E6A0]" />
                )}
              </Link>
            );
          })}
        </nav>

        {/* Right action controls */}
        <div className="hidden md:flex items-center gap-3">
          {/* Safety guardian badge */}
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[#00E6A0]/10 border border-[#00E6A0]/30 text-[11px] font-mono text-[#00E6A0]">
            <span className="w-1.5 h-1.5 rounded-full bg-[#00E6A0] animate-pulse" />
            <span>SCOPE ENFORCED</span>
          </div>

          {/* Notifications bell */}
          <div className="relative">
            <button
              onClick={() => setNotificationsOpen(!notificationsOpen)}
              className="p-1.5 rounded-lg text-[#91A1B4] hover:text-[#F0F5F9] hover:bg-[#0E1723] border border-transparent hover:border-[#1D2B3A] transition-colors relative"
              title="System Telemetry Notifications"
            >
              <Bell className="w-4 h-4" />
              <span className="absolute top-1 right-1 w-1.5 h-1.5 bg-[#00E6A0] rounded-full animate-ping" />
              <span className="absolute top-1 right-1 w-1.5 h-1.5 bg-[#00E6A0] rounded-full" />
            </button>

            {notificationsOpen && (
              <div className="absolute right-0 mt-2 w-80 bg-[#0E1723] border border-[#1D2B3A] rounded-xl shadow-2xl p-3 z-50 animate-fadeIn">
                <div className="flex items-center justify-between pb-2 border-b border-[#1D2B3A]">
                  <span className="text-xs font-mono font-semibold text-[#F0F5F9]">TELEMETRY FEED</span>
                  <span className="text-[10px] font-mono text-[#00E6A0]">LIVE_OK</span>
                </div>
                <div className="py-2 space-y-2 text-xs">
                  <div className="p-2 rounded bg-[#111D2B] border border-[#1D2B3A]">
                    <div className="flex items-center gap-1.5 text-[10px] text-[#28C7F0] font-mono">
                      <Activity className="w-3 h-3" /> FENCE_GUARD_ACTIVE
                    </div>
                    <p className="text-[#91A1B4] text-[11px] mt-0.5">Outbound execution rate limited to 10 req/s.</p>
                  </div>
                  <div className="p-2 rounded bg-[#111D2B] border border-[#1D2B3A]">
                    <div className="flex items-center gap-1.5 text-[10px] text-[#00E6A0] font-mono">
                      <Terminal className="w-3 h-3" /> CELERY_WORKER_ONLINE
                    </div>
                    <p className="text-[#91A1B4] text-[11px] mt-0.5">Durable execution dispatcher connected.</p>
                  </div>
                </div>
              </div>
            )}
          </div>

          <Link
            to="/app/settings"
            className="p-1.5 rounded-lg text-[#91A1B4] hover:text-[#F0F5F9] hover:bg-[#0E1723] border border-transparent hover:border-[#1D2B3A] transition-colors"
            title="Scope & Safety Settings"
          >
            <Settings className="w-4 h-4" />
          </Link>

          {/* User profile pill */}
          <div className="pl-2 border-l border-[#1D2B3A] flex items-center gap-2">
            <div className="w-7 h-7 rounded bg-[#111D2B] border border-[#1D2B3A] flex items-center justify-center text-[11px] font-mono font-bold text-[#00E6A0]">
              {initials}
            </div>
            <div className="hidden lg:flex flex-col text-left">
              <span className="text-xs font-mono font-medium text-[#F0F5F9] max-w-[120px] truncate leading-tight">
                {userEmail || "operator@phantom-x"}
              </span>
              <span className="text-[9px] font-mono text-[#607186] leading-none uppercase tracking-wider">
                {userRole || "SEC_OPERATOR"}
              </span>
            </div>
            <button
              onClick={handleLogout}
              className="p-1.5 rounded-lg text-[#91A1B4] hover:text-[#FF4558] hover:bg-red-500/10 transition-colors ml-1"
              title="Terminate Session"
            >
              <LogOut className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Mobile menu trigger */}
        <button
          className="md:hidden p-2 rounded-lg text-[#91A1B4] hover:bg-[#0E1723]"
          onClick={() => setMobileOpen(!mobileOpen)}
          aria-label="Toggle navigation menu"
        >
          {mobileOpen ? <X className="w-5 h-5 text-[#F0F5F9]" /> : <Menu className="w-5 h-5" />}
        </button>
      </div>

      {/* Mobile drop-down drawer */}
      {mobileOpen && (
        <div className="md:hidden border-b border-[#1D2B3A] bg-[#0E1723] px-4 py-3 space-y-1 shadow-2xl animate-fadeIn">
          {NAV_ITEMS.map((item) => {
            const active = isActive(item);
            return (
              <Link
                key={item.to}
                to={item.to}
                onClick={() => setMobileOpen(false)}
                className={`flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-colors ${
                  active
                    ? "text-[#F0F5F9] bg-[#111D2B] border border-[#1D2B3A] font-semibold"
                    : "text-[#91A1B4] hover:text-[#F0F5F9] hover:bg-[#111D2B]/50"
                }`}
              >
                <span>{item.label}</span>
                {active && <span className="w-1.5 h-1.5 rounded-full bg-[#00E6A0] shadow-[0_0_6px_#00E6A0]" />}
              </Link>
            );
          })}
          <div className="pt-3 mt-2 border-t border-[#1D2B3A] flex items-center justify-between px-3">
            <div className="flex items-center gap-2">
              <div className="w-6 h-6 rounded bg-[#111D2B] border border-[#1D2B3A] flex items-center justify-center text-[10px] font-mono text-[#00E6A0]">
                {initials}
              </div>
              <span className="text-xs font-mono text-[#91A1B4] truncate max-w-[160px]">{userEmail}</span>
            </div>
            <button
              onClick={handleLogout}
              className="text-xs font-mono text-[#FF4558] hover:underline flex items-center gap-1"
            >
              <LogOut className="w-3 h-3" /> Terminate
            </button>
          </div>
        </div>
      )}
    </header>
  );
};

export default AppNav;
