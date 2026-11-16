import React, { useState } from "react";
import { Server, AlertCircle, ChevronDown, ChevronUp, Loader2, ShieldAlert } from "lucide-react";
import { Modal } from "../common/Modal";
import { api } from "../../services/api";
import { ApplicationResponse, ApplicationCreate } from "../../types";

interface RegisterApplicationModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (app: ApplicationResponse) => void;
}

export const RegisterApplicationModal: React.FC<RegisterApplicationModalProps> = ({
  isOpen,
  onClose,
  onSuccess,
}) => {
  const [name, setName] = useState("");
  const [targetUrl, setTargetUrl] = useState("");
  const [description, setDescription] = useState("");
  const [environmentName, setEnvironmentName] = useState("staging");
  const [appType, setAppType] = useState("WEB_APP");

  // Metadata allowlist fields
  const [framework, setFramework] = useState("");
  const [techStack, setTechStack] = useState("");
  const [openapiUrl, setOpenapiUrl] = useState("");
  const [documentationUrl, setDocumentationUrl] = useState("");
  const [repositoryUrl, setRepositoryUrl] = useState("");
  const [businessCriticality, setBusinessCriticality] = useState("MEDIUM");
  const [customTags, setCustomTags] = useState("");

  const [showMetadata, setShowMetadata] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const resetForm = () => {
    setName("");
    setTargetUrl("");
    setDescription("");
    setEnvironmentName("staging");
    setAppType("WEB_APP");
    setFramework("");
    setTechStack("");
    setOpenapiUrl("");
    setDocumentationUrl("");
    setRepositoryUrl("");
    setBusinessCriticality("MEDIUM");
    setCustomTags("");
    setShowMetadata(false);
    setErrorMessage(null);
  };

  const handleClose = () => {
    if (!isSubmitting) {
      resetForm();
      onClose();
    }
  };

  const validateUrl = (url: string): string | null => {
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return "Target URL must use HTTP or HTTPS protocol.";
      }
      return null;
    } catch {
      return "Target URL must be a valid, well-formed URL (e.g. https://staging.example.com).";
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);

    // Validation
    const trimmedName = name.trim();
    if (trimmedName.length < 2) {
      setErrorMessage("Application name must be at least 2 characters.");
      return;
    }

    const trimmedUrl = targetUrl.trim();
    const urlError = validateUrl(trimmedUrl);
    if (urlError) {
      setErrorMessage(urlError);
      return;
    }

    // Build metadata dictionary strictly adhering to standardized allowlist
    const metadata: Record<string, any> = {};
    if (framework.trim()) metadata.framework = framework.trim();
    if (techStack.trim()) metadata.tech_stack = techStack.trim();
    if (openapiUrl.trim()) metadata.openapi_url = openapiUrl.trim();
    if (documentationUrl.trim()) metadata.documentation_url = documentationUrl.trim();
    if (repositoryUrl.trim()) metadata.repository_url = repositoryUrl.trim();
    if (businessCriticality) metadata.business_criticality = businessCriticality;
    if (customTags.trim()) {
      metadata.custom_tags = customTags
        .split(",")
        .map((t) => t.trim())
        .filter((t) => t.length > 0);
    }

    const payload: ApplicationCreate = {
      name: trimmedName,
      target_url: trimmedUrl,
      description: description.trim() || undefined,
      environment_name: environmentName.trim() || "staging",
      app_type: appType,
      app_metadata: Object.keys(metadata).length > 0 ? metadata : undefined,
    };

    try {
      setIsSubmitting(true);
      const createdApp = await api.applications.create(payload);
      resetForm();
      onSuccess(createdApp);
      onClose();
    } catch (err: any) {
      const detail = err.response?.data?.detail;
      if (typeof detail === "string") {
        setErrorMessage(detail);
      } else if (Array.isArray(detail)) {
        setErrorMessage(detail.map((d: any) => d.msg || JSON.stringify(d)).join(", "));
      } else {
        setErrorMessage(err.message || "Failed to register application. Please try again.");
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={handleClose}
      title="Register Application Target"
      footer={
        <div className="flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={handleClose}
            disabled={isSubmitting}
            className="px-3 py-1.5 rounded border border-slate-800 hover:bg-slate-800 text-slate-300 text-xs font-mono transition-colors disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={handleSubmit}
            disabled={isSubmitting}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-semibold text-xs transition-colors disabled:opacity-50"
          >
            {isSubmitting ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                <span>Registering...</span>
              </>
            ) : (
              <span>Register Target</span>
            )}
          </button>
        </div>
      }
    >
      <form onSubmit={handleSubmit} className="space-y-4 max-h-[70vh] overflow-y-auto pr-1">
        {/* Passive Registration Notice */}
        <div className="flex items-start gap-2.5 p-3 rounded bg-slate-950 border border-slate-800 text-xs text-slate-400">
          <ShieldAlert className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold text-slate-200 block">Passive Target Registration</span>
            <span>
              Registration validates target URL syntax and records initial target boundary. Outbound probing,
              endpoint discovery, and security scans remain prohibited until formal scope authorization is granted.
            </span>
          </div>
        </div>

        {errorMessage && (
          <div className="flex items-start gap-2 p-3 rounded bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span className="break-all">{errorMessage}</span>
          </div>
        )}

        <div>
          <label className="block text-xs font-mono text-slate-400 mb-1">
            APPLICATION NAME <span className="text-rose-400">*</span>
          </label>
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Core Banking API"
            required
            disabled={isSubmitting}
            className="w-full px-3 py-2 bg-phantom-950 border border-slate-800 rounded text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-cyan-500 disabled:opacity-50"
          />
        </div>

        <div>
          <label className="block text-xs font-mono text-slate-400 mb-1">
            TARGET BASE URL <span className="text-rose-400">*</span>
          </label>
          <input
            type="url"
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            placeholder="https://staging.example.com"
            required
            disabled={isSubmitting}
            className="w-full px-3 py-2 bg-phantom-950 border border-slate-800 rounded text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-cyan-500 disabled:opacity-50"
          />
          <span className="text-[11px] text-slate-500 font-mono mt-1 block">
            Must use http:// or https://. Private IP literals are strictly rejected.
          </span>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1">APPLICATION TYPE</label>
            <select
              value={appType}
              onChange={(e) => setAppType(e.target.value)}
              disabled={isSubmitting}
              className="w-full px-3 py-2 bg-phantom-950 border border-slate-800 rounded text-sm text-slate-100 focus:outline-none focus:border-cyan-500 disabled:opacity-50"
            >
              <option value="WEB_APP">Web Application</option>
              <option value="REST_API">REST API</option>
              <option value="GRAPHQL_API">GraphQL API</option>
              <option value="MOBILE_BACKEND">Mobile Backend</option>
              <option value="MICROSERVICE">Microservice</option>
            </select>
          </div>

          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1">INITIAL ENVIRONMENT</label>
            <select
              value={environmentName}
              onChange={(e) => setEnvironmentName(e.target.value)}
              disabled={isSubmitting}
              className="w-full px-3 py-2 bg-phantom-950 border border-slate-800 rounded text-sm text-slate-100 focus:outline-none focus:border-cyan-500 disabled:opacity-50"
            >
              <option value="staging">Staging</option>
              <option value="development">Development</option>
              <option value="sandbox">Sandbox</option>
              <option value="production">Production</option>
            </select>
          </div>
        </div>

        <div>
          <label className="block text-xs font-mono text-slate-400 mb-1">DESCRIPTION</label>
          <textarea
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Application purpose, system architecture, or relevant boundaries..."
            rows={2}
            disabled={isSubmitting}
            className="w-full px-3 py-2 bg-phantom-950 border border-slate-800 rounded text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-cyan-500 disabled:opacity-50"
          />
        </div>

        {/* Collapsible Metadata Accordion */}
        <div className="border border-slate-800/80 rounded bg-phantom-950/40">
          <button
            type="button"
            onClick={() => setShowMetadata(!showMetadata)}
            className="w-full flex items-center justify-between px-3 py-2 text-xs font-mono text-slate-400 hover:text-slate-200 transition-colors"
          >
            <span>STANDARDIZED METADATA (OPTIONAL)</span>
            {showMetadata ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
          </button>

          {showMetadata && (
            <div className="p-3 border-t border-slate-800/80 space-y-3">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">Framework</label>
                  <input
                    type="text"
                    value={framework}
                    onChange={(e) => setFramework(e.target.value)}
                    placeholder="e.g. FastAPI, Next.js"
                    disabled={isSubmitting}
                    className="w-full px-2.5 py-1.5 bg-phantom-950 border border-slate-800 rounded text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">Tech Stack</label>
                  <input
                    type="text"
                    value={techStack}
                    onChange={(e) => setTechStack(e.target.value)}
                    placeholder="e.g. Python, PostgreSQL"
                    disabled={isSubmitting}
                    className="w-full px-2.5 py-1.5 bg-phantom-950 border border-slate-800 rounded text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>

              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">Business Criticality</label>
                <select
                  value={businessCriticality}
                  onChange={(e) => setBusinessCriticality(e.target.value)}
                  disabled={isSubmitting}
                  className="w-full px-2.5 py-1.5 bg-phantom-950 border border-slate-800 rounded text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                >
                  <option value="LOW">LOW</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="HIGH">HIGH</option>
                  <option value="CRITICAL">CRITICAL</option>
                </select>
              </div>

              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">OpenAPI Specification URL</label>
                <input
                  type="url"
                  value={openapiUrl}
                  onChange={(e) => setOpenapiUrl(e.target.value)}
                  placeholder="https://staging.example.com/openapi.json"
                  disabled={isSubmitting}
                  className="w-full px-2.5 py-1.5 bg-phantom-950 border border-slate-800 rounded text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">Documentation URL</label>
                  <input
                    type="url"
                    value={documentationUrl}
                    onChange={(e) => setDocumentationUrl(e.target.value)}
                    placeholder="https://docs.example.com"
                    disabled={isSubmitting}
                    className="w-full px-2.5 py-1.5 bg-phantom-950 border border-slate-800 rounded text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-mono text-slate-400 mb-1">Repository URL</label>
                  <input
                    type="url"
                    value={repositoryUrl}
                    onChange={(e) => setRepositoryUrl(e.target.value)}
                    placeholder="https://github.com/org/repo"
                    disabled={isSubmitting}
                    className="w-full px-2.5 py-1.5 bg-phantom-950 border border-slate-800 rounded text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>

              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">Custom Tags (comma-separated)</label>
                <input
                  type="text"
                  value={customTags}
                  onChange={(e) => setCustomTags(e.target.value)}
                  placeholder="e.g. payment, internal, pci-dss"
                  disabled={isSubmitting}
                  className="w-full px-2.5 py-1.5 bg-phantom-950 border border-slate-800 rounded text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </div>
            </div>
          )}
        </div>
      </form>
    </Modal>
  );
};

