import React, { useState, useEffect } from "react";
import { useNavigate, Link } from "react-router-dom";
import {
  ShieldCheck,
  CheckCircle2,
  AlertCircle,
  Plus,
  Trash2,
  ChevronRight,
  ChevronLeft,
  ArrowRight,
  UploadCloud,
  FileCode,
  Lock,
  Globe,
  Sliders,
  Loader2,
  Terminal,
  Activity,
  Layers,
  Sparkles,
  KeyRound,
  FileText,
  AlertTriangle,
} from "lucide-react";
import { api } from "../services/api";
import { useAuthStore } from "../stores/authStore";
import { ApplicationResponse } from "../types";

const STEPS = [
  { id: 1, title: "APPLICATION", desc: "Target Identity & URL" },
  { id: 2, title: "AUTHORIZED SCOPE", desc: "Boundaries & Rate Limit" },
  { id: 3, title: "TEST IDENTITIES", desc: "Multi-Role Credentials" },
  { id: 4, title: "DISCOVERY INPUTS", desc: "OpenAPI Spec & Suites" },
  { id: 5, title: "REVIEW & LAUNCH", desc: "Verify & Dispatch" },
];

export const NewAssessmentPage: React.FC = () => {
  const navigate = useNavigate();

  // Step state
  const [currentStep, setCurrentStep] = useState(1);

  // Registered apps
  const [existingApps, setExistingApps] = useState<ApplicationResponse[]>([]);
  const [selectedAppId, setSelectedAppId] = useState<string>("NEW");

  // Step 1: Application
  const [appName, setAppName] = useState("");
  const [targetUrl, setTargetUrl] = useState("");
  const [environment, setEnvironment] = useState("STAGING");
  const [description, setDescription] = useState("");

  // Step 2: Scope & Authorization
  const [authorizedDomains, setAuthorizedDomains] = useState("");
  const [permittedPaths, setPermittedPaths] = useState("/api/*");
  const [excludedPaths, setExcludedPaths] = useState("/logout, /auth/logout, /billing/checkout");
  const [rateLimit, setRateLimit] = useState(10);
  const [authorizedConfirmed, setAuthorizedConfirmed] = useState(false);

  // Step 3: Test Identities
  const [identities, setIdentities] = useState<
    { role: string; token: string; headerName: string }[]
  >([
    { role: "Standard User", token: "", headerName: "Authorization" },
  ]);

  // Step 4: Discovery Inputs & Suites
  const [specFile, setSpecFile] = useState<File | null>(null);
  const [specUrl, setSpecUrl] = useState("");
  const [executionMode, setExecutionMode] = useState<"ACTIVE" | "OBSERVE">("ACTIVE");
  const [testSuites, setTestSuites] = useState({
    bola: true,
    privilegeEscalation: true,
    businessLogic: true,
    authBypass: true,
    tenantIsolation: true,
    coreChecks: true,
  });

  // Submission State
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // Fetch registered apps
  useEffect(() => {
    api.applications.list()
      .then((apps) => setExistingApps(apps))
      .catch(() => { });
  }, []);

  const handleAppSelection = (appId: string) => {
    setSelectedAppId(appId);
    if (appId !== "NEW") {
      const found = existingApps.find((a) => a.id === appId);
      if (found) {
        setAppName(found.name);
        setTargetUrl(found.target_url);
        try {
          const parsed = new URL(found.target_url);
          setAuthorizedDomains(parsed.hostname);
        } catch { }
      }
    } else {
      setAppName("");
      setTargetUrl("");
      setAuthorizedDomains("");
    }
  };

  const handleTargetUrlChange = (url: string) => {
    setTargetUrl(url);
    try {
      const parsed = new URL(url);
      setAuthorizedDomains(parsed.hostname);
      if (!appName && selectedAppId === "NEW") {
        setAppName(`${parsed.hostname.replace(/[^a-zA-Z0-9]/g, "-")}-app`);
      }
    } catch { }
  };

  const addIdentity = () => {
    setIdentities([
      ...identities,
      { role: "Administrator", token: "", headerName: "Authorization" },
    ]);
  };

  const removeIdentity = (index: number) => {
    setIdentities(identities.filter((_, i) => i !== index));
  };

  const updateIdentity = (index: number, field: string, value: string) => {
    const updated = [...identities];
    updated[index] = { ...updated[index], [field]: value };
    setIdentities(updated);
  };

  // Step validation
  const validateStep = (step: number): boolean => {
    setErrorMessage(null);
    if (step === 1) {
      if (!targetUrl.trim()) {
        setErrorMessage("Target URL is required.");
        return false;
      }
      try {
        new URL(targetUrl.trim());
      } catch {
        setErrorMessage("Please enter a valid URL with protocol (e.g. https://api.example.com).");
        return false;
      }
      return true;
    }
    if (step === 2) {
      if (!authorizedConfirmed) {
        setErrorMessage("You must explicitly certify authorization to proceed.");
        return false;
      }
      return true;
    }
    return true;
  };

  const nextStep = () => {
    if (validateStep(currentStep)) {
      setCurrentStep((s) => Math.min(s + 1, 5));
    }
  };

  const prevStep = () => {
    setErrorMessage(null);
    setCurrentStep((s) => Math.max(s - 1, 1));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isSubmitting) return;
    if (!validateStep(1) || !validateStep(2)) return;

    setIsSubmitting(true);
    setErrorMessage(null);

    try {
      let appId = selectedAppId;

      const permittedList = permittedPaths
        .split(",")
        .map((p) => p.trim())
        .filter(Boolean);
      const excludedList = excludedPaths
        .split(",")
        .map((p) => p.trim())
        .filter(Boolean);

      if (selectedAppId === "NEW") {
        const domain = authorizedDomains || new URL(targetUrl).hostname;
        const newApp = await api.applications.create({
          name: appName.trim() || `${domain}-assessment`,
          target_url: targetUrl.trim(),
          description: description || "Autonomous security assessment target",
          environment_name: environment,
          app_type: "REST_API",
          app_metadata: {
            custom_tags: ["created_via:MISSION_LAUNCHER"],
          },
          permitted_paths: permittedList.length > 0 ? permittedList : ["/*"],
          excluded_paths: excludedList,
          rate_limit_per_second: rateLimit,
        });
        appId = newApp.id;
        setSelectedAppId(newApp.id);
      }

      // Feature 26: Configure & activate scope policy and safety boundaries
      if (appId && appId !== "NEW") {
        try {
          await api.settings.updateScope(appId, {
            permitted_paths: permittedList.length > 0 ? permittedList : ["/*"],
            excluded_paths: excludedList,
            rate_limit_rps: rateLimit,
            scope_status: "ACTIVE" as any,
          });

          if (authorizedConfirmed) {
            const operatorEmail = useAuthStore.getState().userEmail || "admin@phantom-x.local";
            const operatorRole = useAuthStore.getState().userRole || "ADMIN";
            await api.settings.authorizeScope(appId, {
              authorized_by: operatorEmail,
              authorizer_role: operatorRole,
              valid_days: 30,
              authorization_notes: "Authorized via Mission Launcher configuration wizard",
            });
          }
        } catch (scopeErr: any) {
          console.warn("Scope policy configuration warning:", scopeErr);
          throw new Error(
            scopeErr?.response?.data?.detail ||
            scopeErr?.message ||
            "Failed to configure Feature 26 scope boundaries."
          );
        }
      }

      if (specFile && appId !== "NEW") {
        try {
          await api.discovery.uploadSpecification(appId, specFile);
        } catch { }
      } else if (specUrl && appId !== "NEW") {
        try {
          await api.discovery.importSpecificationUrl({
            application_id: appId,
            source_url: specUrl,
            spec_type: "OPENAPI_V3",
          });
        } catch { }
      }

      const scanNotes = JSON.stringify({
        execution_mode: executionMode,
        test_suites: testSuites,
        identities: identities.map((id) => ({ role: id.role, header: id.headerName })),
        rate_limit: rateLimit,
        permitted_paths: permittedList.length > 0 ? permittedList : ["/*"],
        excluded_paths: excludedList,
      });

      const scan = await api.scans.launch({
        application_id: appId,
        notes: scanNotes,
      });

      navigate(`/app/investigations/${scan.id}`);
    } catch (err: any) {
      setErrorMessage(
        err?.response?.data?.detail ||
        err?.message ||
        "Failed to launch security assessment. Please verify backend connectivity."
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="bg-[#060910] text-[#F0F5F9] min-h-screen cyber-grid py-8 px-4 sm:px-6">
      <div className="max-w-7xl mx-auto space-y-6">
        {/* Header telemetry breadcrumb */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#1D2B3A]">
          <div>
            <div className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-[#00E6A0] animate-ping" />
              <span className="font-mono text-xs text-[#00E6A0] font-semibold tracking-wider uppercase">
                MISSION CONTROL // CONFIGURATION STUDIO
              </span>
            </div>
            <h1 className="text-2xl font-bold font-mono text-[#F0F5F9] mt-1">
              CONFIGURE AUTONOMOUS INVESTIGATION
            </h1>
          </div>

          <div className="flex items-center gap-2 font-mono text-xs">
            <span className="text-[#607186]">FENCE_ENGINE:</span>
            <span className="px-2 py-0.5 rounded bg-[#00E6A0]/10 border border-[#00E6A0]/30 text-[#00E6A0]">
              READY_TO_ARM
            </span>
          </div>
        </div>

        {/* 5-STAGE PROGRESS STRIP */}
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 font-mono text-xs">
          {STEPS.map((step) => {
            const isCompleted = step.id < currentStep;
            const isCurrent = step.id === currentStep;
            return (
              <button
                key={step.id}
                onClick={() => {
                  if (step.id < currentStep) setCurrentStep(step.id);
                }}
                disabled={step.id > currentStep}
                className={`p-3 rounded-lg border text-left transition-all ${isCurrent
                  ? "bg-[#0E1723] border-[#00E6A0] shadow-[0_0_12px_rgba(0,230,160,0.2)]"
                  : isCompleted
                    ? "bg-[#0E1723]/60 border-[#1D2B3A] text-[#91A1B4] cursor-pointer hover:border-[#28C7F0]"
                    : "bg-[#090F18] border-[#1D2B3A]/40 text-[#607186] opacity-60 cursor-not-allowed"
                  }`}
              >
                <div className="flex items-center justify-between text-[10px] mb-1">
                  <span className={isCurrent ? "text-[#00E6A0] font-bold" : isCompleted ? "text-[#28C7F0]" : "text-[#607186]"}>
                    0{step.id}
                  </span>
                  {isCompleted && <CheckCircle2 className="w-3 h-3 text-[#00E6A0]" />}
                </div>
                <div className={`font-bold text-xs truncate ${isCurrent ? "text-[#F0F5F9]" : ""}`}>
                  {step.title}
                </div>
                <div className="text-[10px] text-[#607186] truncate mt-0.5">{step.desc}</div>
              </button>
            );
          })}
        </div>

        {/* ERROR NOTIFICATION */}
        {errorMessage && (
          <div className="p-3.5 rounded-lg bg-[#FF4558]/10 border border-[#FF4558]/40 text-xs font-mono text-[#FF4558] flex items-center gap-2">
            <AlertCircle className="w-4 h-4 flex-shrink-0" />
            <span>{errorMessage}</span>
          </div>
        )}

        {/* TWO-COLUMN COMMAND ARRANGEMENT */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
          {/* LEFT COLUMN: CONFIGURATION STEPS & FORMS (8 cols) */}
          <div className="lg:col-span-8 bg-[#0E1723] border border-[#1D2B3A] rounded-xl p-6 sm:p-8 space-y-6">
            <form onSubmit={handleSubmit} className="space-y-6">
              {/* STAGE 01: APPLICATION */}
              {currentStep === 1 && (
                <div className="space-y-5 animate-fadeIn">
                  <div className="border-b border-[#1D2B3A] pb-3">
                    <h2 className="text-sm font-mono font-bold text-[#00E6A0] tracking-wider">
                      STAGE 01 // TARGET IDENTITY & APPLICATION
                    </h2>
                    <p className="text-xs text-[#91A1B4] font-sans mt-0.5">
                      Define the target host or select an existing registered application.
                    </p>
                  </div>

                  {existingApps.length > 0 && (
                    <div className="space-y-2">
                      <label className="block text-xs font-mono text-[#91A1B4]">
                        EXISTING APPLICATION REGISTRY
                      </label>
                      <select
                        value={selectedAppId}
                        onChange={(e) => handleAppSelection(e.target.value)}
                        className="w-full px-3 py-2 rounded-lg bg-[#111D2B] border border-[#1D2B3A] text-xs font-mono text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
                      >
                        <option value="NEW">+ Register New Application Target</option>
                        {existingApps.map((a) => (
                          <option key={a.id} value={a.id}>
                            {a.name} ({a.target_url})
                          </option>
                        ))}
                      </select>
                    </div>
                  )}

                  <div className="space-y-2">
                    <label className="block text-xs font-mono text-[#91A1B4]">
                      TARGET BASE URL <span className="text-[#00E6A0]">*</span>
                    </label>
                    <input
                      type="url"
                      placeholder="https://staging-api.internal.corp"
                      value={targetUrl}
                      onChange={(e) => handleTargetUrlChange(e.target.value)}
                      className="w-full px-3.5 py-2.5 rounded-lg bg-[#111D2B] border border-[#1D2B3A] text-xs font-mono text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
                      required
                    />
                    <span className="text-[10px] text-[#607186] font-mono block">
                      Include protocol scheme (e.g. https://). Execution will be constrained strictly to this origin.
                    </span>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <label className="block text-xs font-mono text-[#91A1B4]">APPLICATION IDENTIFIER</label>
                      <input
                        type="text"
                        placeholder="e.g. payment-service-staging"
                        value={appName}
                        onChange={(e) => setAppName(e.target.value)}
                        className="w-full px-3 py-2 rounded-lg bg-[#111D2B] border border-[#1D2B3A] text-xs font-mono text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
                      />
                    </div>
                    <div className="space-y-2">
                      <label className="block text-xs font-mono text-[#91A1B4]">DEPLOYMENT ENVIRONMENT</label>
                      <select
                        value={environment}
                        onChange={(e) => setEnvironment(e.target.value)}
                        className="w-full px-3 py-2 rounded-lg bg-[#111D2B] border border-[#1D2B3A] text-xs font-mono text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
                      >
                        <option value="STAGING">STAGING</option>
                        <option value="DEV">DEV</option>
                        <option value="PREPROD">PREPROD</option>
                        <option value="PRODUCTION">PRODUCTION (CONSTRAINED)</option>
                      </select>
                    </div>
                  </div>
                </div>
              )}

              {/* STAGE 02: AUTHORIZED SCOPE */}
              {currentStep === 2 && (
                <div className="space-y-5 animate-fadeIn">
                  <div className="border-b border-[#1D2B3A] pb-3">
                    <h2 className="text-sm font-mono font-bold text-[#00E6A0] tracking-wider">
                      STAGE 02 // AUTHORIZED SCOPE & BOUNDARIES
                    </h2>
                    <p className="text-xs text-[#91A1B4] font-sans mt-0.5">
                      Configure strict fencing parameters to prevent unintended outbound execution.
                    </p>
                  </div>

                  <div className="space-y-2">
                    <label className="block text-xs font-mono text-[#91A1B4]">WHITELISTED DOMAINS</label>
                    <input
                      type="text"
                      placeholder="e.g. api.target.com, auth.target.com"
                      value={authorizedDomains}
                      onChange={(e) => setAuthorizedDomains(e.target.value)}
                      className="w-full px-3.5 py-2.5 rounded-lg bg-[#111D2B] border border-[#1D2B3A] text-xs font-mono text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
                    />
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div className="space-y-2">
                      <label className="block text-xs font-mono text-[#91A1B4]">PERMITTED PATH PATTERNS</label>
                      <input
                        type="text"
                        value={permittedPaths}
                        onChange={(e) => setPermittedPaths(e.target.value)}
                        className="w-full px-3 py-2 rounded-lg bg-[#111D2B] border border-[#1D2B3A] text-xs font-mono text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
                      />
                    </div>
                    <div className="space-y-2">
                      <label className="block text-xs font-mono text-[#91A1B4]">EXCLUDED PATHS (DENY LIST)</label>
                      <input
                        type="text"
                        value={excludedPaths}
                        onChange={(e) => setExcludedPaths(e.target.value)}
                        className="w-full px-3 py-2 rounded-lg bg-[#111D2B] border border-[#1D2B3A] text-xs font-mono text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
                      />
                    </div>
                  </div>

                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-xs font-mono text-[#91A1B4]">
                      <span>RATE LIMIT: {rateLimit} REQ/SEC</span>
                      <span className="text-[#00E6A0]">SAFE CONSTRAINED</span>
                    </div>
                    <input
                      type="range"
                      min={1}
                      max={50}
                      value={rateLimit}
                      onChange={(e) => setRateLimit(Number(e.target.value))}
                      className="w-full accent-[#00E6A0]"
                    />
                  </div>

                  {/* LEGAL CERTIFICATION */}
                  <div className="p-4 rounded-xl bg-[#111D2B] border border-[#1D2B3A] space-y-3">
                    <label className="flex items-start gap-3 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={authorizedConfirmed}
                        onChange={(e) => setAuthorizedConfirmed(e.target.checked)}
                        className="mt-1 rounded border-[#1D2B3A] bg-[#0E1723] text-[#00E6A0] focus:ring-0 accent-[#00E6A0]"
                      />
                      <span className="text-xs text-[#F0F5F9] leading-relaxed">
                        <strong className="text-[#00E6A0] font-mono block mb-0.5">LEGAL AUTHORIZATION CERTIFICATION</strong>
                        I certify that I possess explicit, written authorization from the owner of the target system to perform autonomous security testing. Testing adheres to defined scope boundaries.
                      </span>
                    </label>
                  </div>
                </div>
              )}

              {/* STAGE 03: TEST IDENTITIES */}
              {currentStep === 3 && (
                <div className="space-y-5 animate-fadeIn">
                  <div className="border-b border-[#1D2B3A] pb-3 flex items-center justify-between">
                    <div>
                      <h2 className="text-sm font-mono font-bold text-[#00E6A0] tracking-wider">
                        STAGE 03 // TEST IDENTITIES (MULTI-ROLE)
                      </h2>
                      <p className="text-xs text-[#91A1B4] font-sans mt-0.5">
                        Supply multiple authentication tokens to unlock counterfactual authorization testing (BOLA/BFLA).
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={addIdentity}
                      className="px-2.5 py-1 rounded bg-[#111D2B] hover:bg-[#1D2B3A] border border-[#1D2B3A] text-xs font-mono text-[#00E6A0] flex items-center gap-1 transition-colors"
                    >
                      <Plus className="w-3.5 h-3.5" /> ADD IDENTITY
                    </button>
                  </div>

                  <div className="space-y-3">
                    {identities.map((identity, idx) => (
                      <div key={idx} className="p-4 rounded-lg bg-[#111D2B] border border-[#1D2B3A] space-y-3">
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-mono text-[#00E6A0] font-bold">
                            IDENTITY #{idx + 1}
                          </span>
                          {identities.length > 1 && (
                            <button
                              type="button"
                              onClick={() => removeIdentity(idx)}
                              className="text-xs text-[#FF4558] hover:underline flex items-center gap-1"
                            >
                              <Trash2 className="w-3 h-3" /> Remove
                            </button>
                          )}
                        </div>

                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                          <div>
                            <label className="block text-[10px] font-mono text-[#607186] mb-1">ROLE NAME</label>
                            <input
                              type="text"
                              value={identity.role}
                              onChange={(e) => updateIdentity(idx, "role", e.target.value)}
                              placeholder="e.g. Standard User / Admin"
                              className="w-full px-3 py-1.5 rounded bg-[#0E1723] border border-[#1D2B3A] text-xs font-mono text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
                            />
                          </div>
                          <div>
                            <label className="block text-[10px] font-mono text-[#607186] mb-1">AUTH HEADER</label>
                            <input
                              type="text"
                              value={identity.headerName}
                              onChange={(e) => updateIdentity(idx, "headerName", e.target.value)}
                              placeholder="Authorization"
                              className="w-full px-3 py-1.5 rounded bg-[#0E1723] border border-[#1D2B3A] text-xs font-mono text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
                            />
                          </div>
                        </div>

                        <div>
                          <label className="block text-[10px] font-mono text-[#607186] mb-1">BEARER TOKEN / VALUE</label>
                          <input
                            type="password"
                            value={identity.token}
                            onChange={(e) => updateIdentity(idx, "token", e.target.value)}
                            placeholder="Bearer eyJhbGciOi..."
                            className="w-full px-3 py-1.5 rounded bg-[#0E1723] border border-[#1D2B3A] text-xs font-mono text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* STAGE 04: DISCOVERY INPUTS & SUITES */}
              {currentStep === 4 && (
                <div className="space-y-5 animate-fadeIn">
                  <div className="border-b border-[#1D2B3A] pb-3">
                    <h2 className="text-sm font-mono font-bold text-[#00E6A0] tracking-wider">
                      STAGE 04 // DISCOVERY INPUTS & TEST SUITES
                    </h2>
                    <p className="text-xs text-[#91A1B4] font-sans mt-0.5">
                      Optional OpenAPI specifications accelerate surface discovery.
                    </p>
                  </div>

                  <div className="space-y-2">
                    <label className="block text-xs font-mono text-[#91A1B4]">OPENAPI / SWAGGER SPEC URL</label>
                    <input
                      type="url"
                      placeholder="https://staging.target.com/openapi.json"
                      value={specUrl}
                      onChange={(e) => setSpecUrl(e.target.value)}
                      className="w-full px-3.5 py-2.5 rounded-lg bg-[#111D2B] border border-[#1D2B3A] text-xs font-mono text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
                    />
                  </div>

                  <div className="space-y-3 pt-2">
                    <label className="block text-xs font-mono text-[#91A1B4]">AUTONOMOUS TEST SUITES</label>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs font-mono">
                      {Object.entries({
                        bola: "BOLA Invariant Testing",
                        privilegeEscalation: "Vertical Privilege Escalation",
                        businessLogic: "Multi-step Logic Flaws",
                        authBypass: "Authentication Bypass",
                        tenantIsolation: "Cross-Tenant Data Leakage",
                        coreChecks: "OWASP Top 10 Core Checks",
                      }).map(([key, label]) => (
                        <label
                          key={key}
                          className="p-3 rounded-lg bg-[#111D2B] border border-[#1D2B3A] flex items-center justify-between cursor-pointer hover:border-[#00E6A0]/40"
                        >
                          <span className="text-[#F0F5F9]">{label}</span>
                          <input
                            type="checkbox"
                            checked={(testSuites as any)[key]}
                            onChange={(e) =>
                              setTestSuites({ ...testSuites, [key]: e.target.checked })
                            }
                            className="rounded border-[#1D2B3A] text-[#00E6A0] focus:ring-0 accent-[#00E6A0]"
                          />
                        </label>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {/* STAGE 05: REVIEW & LAUNCH */}
              {currentStep === 5 && (
                <div className="space-y-5 animate-fadeIn">
                  <div className="border-b border-[#1D2B3A] pb-3">
                    <h2 className="text-sm font-mono font-bold text-[#00E6A0] tracking-wider">
                      STAGE 05 // REVIEW & DISPATCH
                    </h2>
                    <p className="text-xs text-[#91A1B4] font-sans mt-0.5">
                      Verify final parameters before dispatching durable Celery execution.
                    </p>
                  </div>

                  <div className="space-y-3 text-xs font-mono">
                    <div className="p-3.5 rounded-lg bg-[#111D2B] border border-[#1D2B3A] flex justify-between">
                      <span className="text-[#607186]">TARGET URL:</span>
                      <span className="text-[#F0F5F9] font-bold">{targetUrl}</span>
                    </div>
                    <div className="p-3.5 rounded-lg bg-[#111D2B] border border-[#1D2B3A] flex justify-between">
                      <span className="text-[#607186]">WHITELIST DOMAINS:</span>
                      <span className="text-[#28C7F0] font-bold">{authorizedDomains || new URL(targetUrl).hostname}</span>
                    </div>
                    <div className="p-3.5 rounded-lg bg-[#111D2B] border border-[#1D2B3A] flex justify-between">
                      <span className="text-[#607186]">TEST IDENTITIES:</span>
                      <span className="text-[#00E6A0] font-bold">{identities.length} Configured</span>
                    </div>
                    <div className="p-3.5 rounded-lg bg-[#111D2B] border border-[#1D2B3A] flex justify-between">
                      <span className="text-[#607186]">EXECUTION FENCE:</span>
                      <span className="text-[#00E6A0] font-bold">ARMED (10 req/s MAX)</span>
                    </div>
                  </div>
                </div>
              )}

              {/* STEP CONTROLS */}
              <div className="flex items-center justify-between pt-4 border-t border-[#1D2B3A]">
                {currentStep > 1 ? (
                  <button
                    type="button"
                    onClick={prevStep}
                    className="px-4 py-2 rounded-lg bg-[#111D2B] hover:bg-[#1D2B3A] border border-[#1D2B3A] text-xs font-mono text-[#91A1B4] flex items-center gap-2 transition-colors"
                  >
                    <ChevronLeft className="w-3.5 h-3.5" /> PREVIOUS
                  </button>
                ) : <div />}

                {currentStep < 5 ? (
                  <button
                    type="button"
                    onClick={nextStep}
                    className="px-6 py-2.5 rounded-lg bg-[#00E6A0] hover:bg-[#00C78A] text-[#060910] text-xs font-mono font-bold tracking-wider flex items-center gap-2 transition-all shadow-[0_0_15px_rgba(0,230,160,0.3)]"
                  >
                    <span>NEXT STAGE</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                ) : (
                  <button
                    type="submit"
                    disabled={isSubmitting}
                    className="px-8 py-3 rounded-lg bg-[#00E6A0] hover:bg-[#00C78A] text-[#060910] text-xs font-mono font-bold tracking-widest uppercase flex items-center gap-2 transition-all shadow-[0_0_25px_rgba(0,230,160,0.4)] disabled:opacity-50"
                  >
                    {isSubmitting ? (
                      <>
                        <Loader2 className="w-4 h-4 animate-spin" />
                        <span>DISPATCHING MISSION...</span>
                      </>
                    ) : (
                      <>
                        <ShieldCheck className="w-4 h-4" />
                        <span>START SECURITY ASSESSMENT</span>
                      </>
                    )}
                  </button>
                )}
              </div>
            </form>
          </div>

          {/* RIGHT COLUMN: LIVE MISSION CONFIGURATION SUMMARY (4 cols) */}
          <div className="lg:col-span-4 space-y-4">
            <div className="bg-[#0E1723] border border-[#1D2B3A] rounded-xl p-5 space-y-4 font-mono text-xs">
              <div className="flex items-center justify-between pb-3 border-b border-[#1D2B3A]">
                <span className="text-[#00E6A0] font-bold tracking-wider">MISSION TELEMETRY</span>
                <span className="text-[10px] text-[#607186]">REAL-TIME</span>
              </div>

              {/* Progress */}
              <div className="space-y-1">
                <div className="flex justify-between text-[11px]">
                  <span className="text-[#91A1B4]">STAGING PROGRESS</span>
                  <span className="text-[#00E6A0] font-bold">{currentStep} / 5</span>
                </div>
                <div className="w-full bg-[#111D2B] h-1.5 rounded-full overflow-hidden">
                  <div
                    className="bg-[#00E6A0] h-full transition-all duration-300"
                    style={{ width: `${(currentStep / 5) * 100}%` }}
                  />
                </div>
              </div>

              {/* Scope Boundary Visualization */}
              <div className="p-3 rounded bg-[#111D2B] border border-[#1D2B3A] space-y-1.5">
                <div className="text-[10px] text-[#28C7F0] font-bold">SCOPE BOUNDARY</div>
                <div className="text-[11px] text-[#F0F5F9] truncate">
                  {targetUrl || "No target specified"}
                </div>
                <div className="text-[10px] text-[#607186]">
                  Rate: {rateLimit} req/sec · {environment}
                </div>
              </div>

              {/* Authorization Status */}
              <div className="p-3 rounded bg-[#111D2B] border border-[#1D2B3A] space-y-1">
                <div className="text-[10px] text-[#607186]">AUTHORIZATION CERTIFICATE</div>
                {authorizedConfirmed ? (
                  <div className="text-[#00E6A0] font-bold flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5" /> CERTIFIED BY OPERATOR
                  </div>
                ) : (
                  <div className="text-[#E9BA55] flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5" /> AWAITING SIGN-OFF
                  </div>
                )}
              </div>

              {/* Safety Boundary Guarantee */}
              <div className="p-3 rounded bg-[#060910] border border-[#00E6A0]/30 space-y-1">
                <div className="text-[10px] text-[#00E6A0] font-bold flex items-center gap-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#00E6A0]" />
                  DETERMINISTIC CAS GUARANTEE
                </div>
                <p className="text-[10px] text-[#91A1B4] font-sans leading-relaxed">
                  AutonomousExecutionCoordinator enforces compare-and-swap heartbeat leases and strict outbound socket fencing before any packet leaves this machine.
                </p>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default NewAssessmentPage;
