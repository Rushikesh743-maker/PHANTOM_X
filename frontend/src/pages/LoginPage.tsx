import React, { useState } from "react";
import { useNavigate, useLocation, useSearchParams, Link } from "react-router-dom";
import { ShieldCheck, Lock, Mail, ArrowRight, Loader2, AlertCircle, Info } from "lucide-react";
import { useAuthStore } from "../stores/authStore";
import { api } from "../services/api";

export const LoginPage: React.FC = () => {
  const [email, setEmail] = useState("admin@phantom-x.local");
  const [password, setPassword] = useState("admin123");
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState("");
  const navigate = useNavigate();
  const location = useLocation();
  const [searchParams] = useSearchParams();
  const setAuth = useAuthStore((state) => state.setAuth);

  const isSessionExpired = searchParams.get("session_expired") === "true";
  const redirectTarget = searchParams.get("from") || (location.state as any)?.from || "/app";

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsLoading(true);
    setError("");

    try {
      const data = await api.auth.login({ email, password });
      if (data?.access_token) {
        setAuth(data.access_token, data.email, data.role as any);
        navigate(redirectTarget, { replace: true });
      } else {
        setError("Invalid response payload from authentication service.");
      }
    } catch (err: any) {
      const msg = err?.response?.data?.detail || err?.message || "Authentication failed. Check your credentials.";
      setError(msg);
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#060910] text-[#F0F5F9] flex flex-col items-center justify-center p-4 cyber-grid font-mono">
      <div className="max-w-md w-full">
        {/* Brand */}
        <div className="text-center mb-8 space-y-2">
          <div className="inline-flex items-center justify-center w-12 h-12 rounded-xl bg-[#0E1723] border border-[#00E6A0]/40 text-[#00E6A0] shadow-[0_0_20px_rgba(0,230,160,0.3)]">
            <ShieldCheck className="w-6 h-6" />
          </div>
          <h1 className="text-2xl font-bold tracking-wider text-[#F0F5F9]">PHANTOM-X</h1>
          <p className="text-xs text-[#91A1B4] font-sans">Autonomous Application Security Intelligence</p>
        </div>

        {/* Card */}
        <div className="bg-[#0E1723] rounded-2xl border border-[#1D2B3A] shadow-2xl p-6 sm:p-8 space-y-6">
          <div className="border-b border-[#1D2B3A] pb-3">
            <span className="text-[10px] text-[#00E6A0] font-bold tracking-widest uppercase">
              OPERATOR ACCESS PORTAL
            </span>
            <p className="text-xs text-[#91A1B4] font-sans mt-0.5">
              Authenticate with authorized security credentials.
            </p>
          </div>

          {isSessionExpired && !error && (
            <div className="p-3 rounded-lg bg-[#28C7F0]/10 border border-[#28C7F0]/30 text-xs text-[#28C7F0] flex items-center gap-2">
              <Info className="w-4 h-4 flex-shrink-0" />
              <span>Authentication required: Please sign in to access security operations.</span>
            </div>
          )}

          {error && (
            <div className="p-3 rounded-lg bg-[#FF4558]/10 border border-[#FF4558]/30 text-xs text-[#FF4558] flex items-center gap-2">
              <AlertCircle className="w-4 h-4 flex-shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4 text-xs">
            <div>
              <label className="block text-[#91A1B4] mb-1.5 uppercase text-[10px] tracking-wider">
                Operator Email
              </label>
              <div className="relative">
                <Mail className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-[#607186]" />
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                  placeholder="admin@phantom-x.local"
                  className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-[#111D2B] border border-[#1D2B3A] text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
                />
              </div>
            </div>

            <div>
              <label className="block text-[#91A1B4] mb-1.5 uppercase text-[10px] tracking-wider">
                Access Key / Password
              </label>
              <div className="relative">
                <Lock className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-[#607186]" />
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  placeholder="••••••••"
                  className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-[#111D2B] border border-[#1D2B3A] text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={isLoading}
              className="w-full py-3 rounded-lg bg-[#00E6A0] hover:bg-[#00C78A] text-[#060910] font-bold text-xs tracking-wider uppercase transition-all shadow-[0_0_15px_rgba(0,230,160,0.3)] flex items-center justify-center gap-2 disabled:opacity-50 mt-2"
            >
              {isLoading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>AUTHENTICATING...</span>
                </>
              ) : (
                <>
                  <span>INITIALIZE SESSION</span>
                  <ArrowRight className="w-4 h-4" />
                </>
              )}
            </button>
          </form>

          <div className="pt-2 border-t border-[#1D2B3A] flex items-center justify-between text-[11px] text-[#607186]">
            <span>DEFAULT_ROLE: SEC_ADMIN</span>
            <Link to="/" className="text-[#00E6A0] hover:underline">
              Return to Public Overview
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
};

export default LoginPage;
