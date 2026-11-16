import React, { Component, ErrorInfo, ReactNode } from "react";
import { AlertTriangle, RefreshCw, Home, Terminal } from "lucide-react";

interface Props {
  children: ReactNode;
  fallback?: ReactNode;
}

interface State {
  hasError: boolean;
  error: Error | null;
  errorInfo: ErrorInfo | null;
}

export class ErrorBoundary extends Component<Props, State> {
  public state: State = {
    hasError: false,
    error: null,
    errorInfo: null,
  };

  public static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error, errorInfo: null };
  }

  public componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error("Uncaught runtime error captured by PHANTOM-X ErrorBoundary:", error, errorInfo);
    this.setState({ error, errorInfo });
  }

  private handleReset = () => {
    this.setState({ hasError: false, error: null, errorInfo: null });
    window.location.reload();
  };

  private handleGoHome = () => {
    this.setState({ hasError: false, error: null, errorInfo: null });
    window.location.href = "/app";
  };

  public render() {
    if (this.state.hasError) {
      if (this.props.fallback) {
        return this.props.fallback;
      }

      return (
        <div className="min-h-screen bg-[#060910] text-[#F0F5F9] flex flex-col items-center justify-center p-6 cyber-grid font-mono">
          <div className="max-w-xl w-full bg-[#0E1723] border border-[#FF4558]/40 rounded-2xl p-6 sm:p-8 shadow-2xl relative overflow-hidden space-y-6">
            {/* Top alert bar */}
            <div className="flex items-center justify-between pb-4 border-b border-[#1D2B3A]">
              <div className="flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-full bg-[#FF4558] animate-ping" />
                <span className="text-xs text-[#FF4558] font-bold tracking-wider uppercase">
                  SECURITY RUNTIME RECOVERY
                </span>
              </div>
              <span className="text-[10px] text-[#607186]">[CRASH_PREVENTED]</span>
            </div>

            {/* Content */}
            <div className="space-y-2">
              <div className="w-12 h-12 rounded-xl bg-[#FF4558]/10 border border-[#FF4558]/30 flex items-center justify-center text-[#FF4558] mb-3">
                <AlertTriangle className="w-6 h-6" />
              </div>
              <h1 className="text-xl font-bold text-[#F0F5F9]">
                COMPONENT RENDERING EXCEPTION INTERCEPTED
              </h1>
              <p className="text-xs text-[#91A1B4] font-sans leading-relaxed">
                An unexpected exception occurred while rendering this interface. The application state has been safely captured to prevent a system failure.
              </p>
            </div>

            {/* Error Detail */}
            {this.state.error && (
              <div className="p-3.5 rounded-lg bg-[#060910] border border-[#1D2B3A] text-[11px] text-[#FF4558] space-y-1 overflow-x-auto">
                <div className="flex items-center gap-1.5 text-[10px] text-[#607186]">
                  <Terminal className="w-3.5 h-3.5" />
                  <span>EXCEPTION DETAILS</span>
                </div>
                <div className="font-bold">{this.state.error.name}: {this.state.error.message}</div>
              </div>
            )}

            {/* Actions */}
            <div className="flex items-center gap-3 pt-2">
              <button
                onClick={this.handleReset}
                className="flex items-center gap-2 px-4 py-2.5 rounded-lg bg-[#00E6A0] hover:bg-[#00C78A] text-[#060910] text-xs font-bold tracking-wider transition-colors shadow-[0_0_15px_rgba(0,230,160,0.3)]"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>RELOAD SYSTEM</span>
              </button>
              <button
                onClick={this.handleGoHome}
                className="flex items-center gap-2 px-4 py-2.5 rounded-lg bg-[#111D2B] hover:bg-[#1D2B3A] border border-[#1D2B3A] text-xs text-[#F0F5F9] transition-colors"
              >
                <Home className="w-3.5 h-3.5" />
                <span>COMMAND CENTER</span>
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}

export default ErrorBoundary;
