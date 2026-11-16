import React, { useState, useEffect } from "react";
import { Radar, ShieldAlert, CheckCircle2, AlertCircle, Loader2 } from "lucide-react";
import { Modal } from "../common/Modal";
import { api } from "../../services/api";
import { ApplicationResponse, DiscoveryCrawlResponse } from "../../types";

interface RuntimeCrawlModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (response: DiscoveryCrawlResponse) => void;
  applications: ApplicationResponse[];
  selectedAppId: string;
}

export const CRAWL_LIMITS = {
  MIN_REQUESTS: 1,
  MAX_REQUESTS: 100,
  DEFAULT_REQUESTS: 100,
  MIN_REDIRECTS: 0,
  MAX_REDIRECTS: 3,
  DEFAULT_REDIRECTS: 3,
  MIN_TIMEOUT: 1.0,
  MAX_TIMEOUT: 5.0,
  DEFAULT_TIMEOUT: 5.0,
};

export const RuntimeCrawlModal: React.FC<RuntimeCrawlModalProps> = ({
  isOpen,
  onClose,
  onSuccess,
  applications,
  selectedAppId,
}) => {
  const [appId, setAppId] = useState<string>(selectedAppId || "");
  const [envId, setEnvId] = useState<string>("");
  const [seedPathsText, setSeedPathsText] = useState<string>("/api, /v1");
  const [maxRequests, setMaxRequests] = useState<number>(CRAWL_LIMITS.DEFAULT_REQUESTS);
  const [maxRedirects, setMaxRedirects] = useState<number>(CRAWL_LIMITS.DEFAULT_REDIRECTS);
  const [timeoutSeconds, setTimeoutSeconds] = useState<number>(CRAWL_LIMITS.DEFAULT_TIMEOUT);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [crawlResult, setCrawlResult] = useState<DiscoveryCrawlResponse | null>(null);

  useEffect(() => {
    if (isOpen) {
      setAppId(selectedAppId || (applications.length > 0 ? applications[0].id : ""));
      setEnvId("");
      setSeedPathsText("/api, /v1");
      setMaxRequests(CRAWL_LIMITS.DEFAULT_REQUESTS);
      setMaxRedirects(CRAWL_LIMITS.DEFAULT_REDIRECTS);
      setTimeoutSeconds(CRAWL_LIMITS.DEFAULT_TIMEOUT);
      setErrorMessage(null);
      setCrawlResult(null);
    }
  }, [isOpen, selectedAppId, applications]);

  const selectedApp = applications.find((a) => a.id === appId);
  const environments = selectedApp?.environments || [];

  const isOutOfRange =
    isNaN(maxRequests) ||
    maxRequests < CRAWL_LIMITS.MIN_REQUESTS ||
    maxRequests > CRAWL_LIMITS.MAX_REQUESTS ||
    isNaN(maxRedirects) ||
    maxRedirects < CRAWL_LIMITS.MIN_REDIRECTS ||
    maxRedirects > CRAWL_LIMITS.MAX_REDIRECTS ||
    isNaN(timeoutSeconds) ||
    timeoutSeconds < CRAWL_LIMITS.MIN_TIMEOUT ||
    timeoutSeconds > CRAWL_LIMITS.MAX_TIMEOUT;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!appId) {
      setErrorMessage("Please select a target application.");
      return;
    }

    const parsedMaxRequests = Number(maxRequests);
    if (
      isNaN(parsedMaxRequests) ||
      !Number.isInteger(parsedMaxRequests) ||
      parsedMaxRequests < CRAWL_LIMITS.MIN_REQUESTS ||
      parsedMaxRequests > CRAWL_LIMITS.MAX_REQUESTS
    ) {
      setErrorMessage(
        `Max requests must be an integer between ${CRAWL_LIMITS.MIN_REQUESTS} and ${CRAWL_LIMITS.MAX_REQUESTS}.`
      );
      return;
    }

    const parsedMaxRedirects = Number(maxRedirects);
    if (
      isNaN(parsedMaxRedirects) ||
      !Number.isInteger(parsedMaxRedirects) ||
      parsedMaxRedirects < CRAWL_LIMITS.MIN_REDIRECTS ||
      parsedMaxRedirects > CRAWL_LIMITS.MAX_REDIRECTS
    ) {
      setErrorMessage(
        `Max redirects must be an integer between ${CRAWL_LIMITS.MIN_REDIRECTS} and ${CRAWL_LIMITS.MAX_REDIRECTS}.`
      );
      return;
    }

    const parsedTimeoutSeconds = Number(timeoutSeconds);
    if (
      isNaN(parsedTimeoutSeconds) ||
      parsedTimeoutSeconds < CRAWL_LIMITS.MIN_TIMEOUT ||
      parsedTimeoutSeconds > CRAWL_LIMITS.MAX_TIMEOUT
    ) {
      setErrorMessage(
        `Timeout must be a number between ${CRAWL_LIMITS.MIN_TIMEOUT} and ${CRAWL_LIMITS.MAX_TIMEOUT} seconds.`
      );
      return;
    }

    const seedPaths = seedPathsText
      .split(/[\n,]/)
      .map((p) => p.trim())
      .filter((p) => p.length > 0);

    try {
      setIsSubmitting(true);
      setErrorMessage(null);
      const res = await api.discovery.triggerCrawl({
        application_id: appId,
        environment_id: envId ? envId : undefined,
        seed_paths: seedPaths.length > 0 ? seedPaths : undefined,
        max_requests: parsedMaxRequests,
        max_redirects: parsedMaxRedirects,
        timeout_seconds: parsedTimeoutSeconds,
      });
      setCrawlResult(res);
      onSuccess(res);
    } catch (err: any) {
      console.error("Runtime crawl error:", err);
      const detail = err.response?.data?.detail;
      setErrorMessage(typeof detail === "string" ? detail : err.message || "Failed to trigger runtime crawl.");
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title="Controlled Runtime Discovery Crawl"
      footer={
        crawlResult ? (
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 text-xs font-semibold rounded bg-cyan-600 hover:bg-cyan-500 text-white transition-colors"
          >
            Done
          </button>
        ) : (
          <div className="flex justify-end gap-3 w-full">
            <button
              type="button"
              onClick={onClose}
              disabled={isSubmitting}
              className="px-4 py-2 text-xs font-medium rounded border border-slate-700 hover:bg-slate-800 text-slate-300 transition-colors"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={handleSubmit}
              disabled={isSubmitting || !appId || isOutOfRange}
              className="px-4 py-2 text-xs font-semibold rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 disabled:cursor-not-allowed text-white flex items-center gap-2 transition-colors"
            >
              {isSubmitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              {isSubmitting ? "Executing Crawl..." : "Start Crawl"}
            </button>
          </div>
        )
      }
    >
      {crawlResult ? (
        <div className="space-y-4">
          <div className="p-4 rounded-lg bg-emerald-500/10 border border-emerald-500/30 flex items-start gap-3">
            <CheckCircle2 className="w-5 h-5 text-emerald-400 mt-0.5 shrink-0" />
            <div>
              <h4 className="text-sm font-semibold text-emerald-300">
                Crawl Completed ({crawlResult.status})
              </h4>
              <p className="text-xs text-emerald-200/80 mt-1">
                Job ID: <span className="font-mono">{crawlResult.job_id}</span>
              </p>
            </div>
          </div>

          <div className="grid grid-cols-4 gap-2 p-3 bg-slate-900/60 rounded border border-slate-800 text-center">
            <div>
              <div className="text-[10px] text-slate-400 uppercase">Requests</div>
              <div className="text-base font-bold text-slate-100">{crawlResult.request_count}</div>
            </div>
            <div>
              <div className="text-[10px] text-slate-400 uppercase">Discovered</div>
              <div className="text-base font-bold text-cyan-400">{crawlResult.discovered_endpoint_count}</div>
            </div>
            <div>
              <div className="text-[10px] text-slate-400 uppercase">Blocked</div>
              <div className="text-base font-bold text-amber-400">{crawlResult.blocked_request_count}</div>
            </div>
            <div>
              <div className="text-[10px] text-slate-400 uppercase">Errors</div>
              <div className="text-base font-bold text-rose-400">{crawlResult.error_count}</div>
            </div>
          </div>

          {crawlResult.scope_rejections && crawlResult.scope_rejections.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-xs font-medium text-amber-300 flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>Scope Rejections ({crawlResult.scope_rejections.length})</span>
              </div>
              <div className="max-h-32 overflow-y-auto space-y-1 p-2 bg-slate-950 rounded border border-slate-800 text-[11px]">
                {crawlResult.scope_rejections.map((rej, idx) => (
                  <div key={idx} className="text-slate-400 font-mono flex items-center justify-between">
                    <span className="truncate">{rej.url}</span>
                    <span className="text-rose-400 ml-2 shrink-0">{rej.reason || rej.violation_category}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="space-y-4">
          {errorMessage && (
            <div className="p-3 rounded bg-rose-500/10 border border-rose-500/30 flex items-start gap-2.5 text-xs text-rose-300">
              <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <span>{errorMessage}</span>
            </div>
          )}

          {/* Safety Notice */}
          <div className="p-3 rounded bg-slate-950 border border-slate-800 flex items-start gap-2.5 text-xs text-slate-400">
            <Radar className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
            <div>
              <span className="text-slate-200 font-medium">Safe Bounded Discovery:</span>
              {" "}Only safe, idempotent discovery methods (GET/HEAD) within authorized target scope boundaries are sent.
            </div>
          </div>

          {/* Target Application */}
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Target Application <span className="text-rose-400">*</span>
            </label>
            <select
              value={appId}
              onChange={(e) => {
                setAppId(e.target.value);
                setEnvId("");
              }}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
              required
            >
              <option value="" disabled>
                Select target application...
              </option>
              {applications.map((app) => (
                <option key={app.id} value={app.id}>
                  {app.name} ({app.target_url})
                </option>
              ))}
            </select>
          </div>

          {/* Target Environment */}
          {environments.length > 0 && (
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Target Environment <span className="text-slate-500">(Optional)</span>
              </label>
              <select
                value={envId}
                onChange={(e) => setEnvId(e.target.value)}
                className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
              >
                <option value="">Default (Application Target URL)</option>
                {environments.map((env) => (
                  <option key={env.id} value={env.id}>
                    {env.name} ({env.base_url}) - {env.env_type}
                  </option>
                ))}
              </select>
            </div>
          )}

          {/* Seed Paths */}
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Seed Paths <span className="text-slate-500">(comma or newline separated)</span>
            </label>
            <input
              type="text"
              value={seedPathsText}
              onChange={(e) => setSeedPathsText(e.target.value)}
              placeholder="/api, /v1, /health, /swagger"
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            />
          </div>

          {/* Crawl Parameters */}
          <div className="grid grid-cols-3 gap-3">
            <div>
              <label className="block text-[11px] font-medium text-slate-400 mb-1">
                Max Requests ({CRAWL_LIMITS.MIN_REQUESTS}–{CRAWL_LIMITS.MAX_REQUESTS})
              </label>
              <input
                type="number"
                min={CRAWL_LIMITS.MIN_REQUESTS}
                max={CRAWL_LIMITS.MAX_REQUESTS}
                value={maxRequests}
                aria-label="Max Requests"
                onChange={(e) => setMaxRequests(parseInt(e.target.value, 10))}
                className={`w-full px-2.5 py-1.5 bg-slate-950 border rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500 ${
                  maxRequests < CRAWL_LIMITS.MIN_REQUESTS || maxRequests > CRAWL_LIMITS.MAX_REQUESTS
                    ? "border-rose-500 text-rose-300"
                    : "border-slate-800"
                }`}
              />
              <span className="text-[10px] text-slate-500">1 – 100 requests</span>
            </div>
            <div>
              <label className="block text-[11px] font-medium text-slate-400 mb-1">
                Max Redirects ({CRAWL_LIMITS.MIN_REDIRECTS}–{CRAWL_LIMITS.MAX_REDIRECTS})
              </label>
              <input
                type="number"
                min={CRAWL_LIMITS.MIN_REDIRECTS}
                max={CRAWL_LIMITS.MAX_REDIRECTS}
                value={maxRedirects}
                aria-label="Max Redirects"
                onChange={(e) => setMaxRedirects(parseInt(e.target.value, 10))}
                className={`w-full px-2.5 py-1.5 bg-slate-950 border rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500 ${
                  maxRedirects < CRAWL_LIMITS.MIN_REDIRECTS || maxRedirects > CRAWL_LIMITS.MAX_REDIRECTS
                    ? "border-rose-500 text-rose-300"
                    : "border-slate-800"
                }`}
              />
              <span className="text-[10px] text-slate-500">0 – 3 redirects</span>
            </div>
            <div>
              <label className="block text-[11px] font-medium text-slate-400 mb-1">
                Timeout ({CRAWL_LIMITS.MIN_TIMEOUT}–{CRAWL_LIMITS.MAX_TIMEOUT}s)
              </label>
              <input
                type="number"
                step="0.5"
                min={CRAWL_LIMITS.MIN_TIMEOUT}
                max={CRAWL_LIMITS.MAX_TIMEOUT}
                value={timeoutSeconds}
                aria-label="Timeout (seconds)"
                onChange={(e) => setTimeoutSeconds(parseFloat(e.target.value))}
                className={`w-full px-2.5 py-1.5 bg-slate-950 border rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500 ${
                  timeoutSeconds < CRAWL_LIMITS.MIN_TIMEOUT || timeoutSeconds > CRAWL_LIMITS.MAX_TIMEOUT
                    ? "border-rose-500 text-rose-300"
                    : "border-slate-800"
                }`}
              />
              <span className="text-[10px] text-slate-500">1.0 – 5.0 seconds</span>
            </div>
          </div>
        </form>
      )}
    </Modal>
  );
};
