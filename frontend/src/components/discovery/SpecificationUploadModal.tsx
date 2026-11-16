import React, { useState, useEffect, useRef } from "react";
import { UploadCloud, FileText, AlertCircle, CheckCircle2, Loader2, X } from "lucide-react";
import { Modal } from "../common/Modal";
import { api } from "../../services/api";
import { ApplicationResponse, SpecificationUploadResponse } from "../../types";

interface SpecificationUploadModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (response: SpecificationUploadResponse) => void;
  applications: ApplicationResponse[];
  selectedAppId: string;
}

const ALLOWED_EXTENSIONS = [".json", ".yaml", ".yml", ".har"];
const MAX_FILE_SIZE = 10 * 1024 * 1024; // 10 MB

export const SpecificationUploadModal: React.FC<SpecificationUploadModalProps> = ({
  isOpen,
  onClose,
  onSuccess,
  applications,
  selectedAppId,
}) => {
  const [appId, setAppId] = useState<string>(selectedAppId || "");
  const [envId, setEnvId] = useState<string>("");
  const [specType, setSpecType] = useState<string>("");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [uploadResult, setUploadResult] = useState<SpecificationUploadResponse | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (isOpen) {
      setAppId(selectedAppId || (applications.length > 0 ? applications[0].id : ""));
      setEnvId("");
      setSpecType("");
      setSelectedFile(null);
      setErrorMessage(null);
      setUploadResult(null);
    }
  }, [isOpen, selectedAppId, applications]);

  const selectedApp = applications.find((a) => a.id === appId);
  const environments = selectedApp?.environments || [];

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      validateAndSetFile(e.target.files[0]);
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      validateAndSetFile(e.dataTransfer.files[0]);
    }
  };

  const validateAndSetFile = (file: File) => {
    setErrorMessage(null);
    const fileName = file.name.toLowerCase();
    const hasValidExt = ALLOWED_EXTENSIONS.some((ext) => fileName.endsWith(ext));

    if (!hasValidExt) {
      setErrorMessage(`Unsupported file format. Please upload a ${ALLOWED_EXTENSIONS.join(", ")} file.`);
      setSelectedFile(null);
      return;
    }

    if (file.size > MAX_FILE_SIZE) {
      setErrorMessage(`File size exceeds 10MB limit (${(file.size / (1024 * 1024)).toFixed(2)} MB).`);
      setSelectedFile(null);
      return;
    }

    if (file.size === 0) {
      setErrorMessage("Selected file is empty.");
      setSelectedFile(null);
      return;
    }

    setSelectedFile(file);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!appId) {
      setErrorMessage("Please select a target application.");
      return;
    }
    if (!selectedFile) {
      setErrorMessage("Please select a specification file to upload.");
      return;
    }

    try {
      setIsSubmitting(true);
      setErrorMessage(null);
      const result = await api.discovery.uploadSpecification(
        appId,
        selectedFile,
        envId ? envId : undefined,
        specType ? specType : undefined
      );
      setUploadResult(result);
      onSuccess(result);
    } catch (err: any) {
      console.error("Upload specification error:", err);
      const detail = err.response?.data?.detail;
      setErrorMessage(typeof detail === "string" ? detail : err.message || "Failed to upload specification.");
    } finally {
      setIsSubmitting(false);
    }
  };

  const resetForm = () => {
    setSelectedFile(null);
    setUploadResult(null);
    setErrorMessage(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title="Upload API Specification / Traffic File"
      footer={
        uploadResult ? (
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
              disabled={isSubmitting || !selectedFile || !appId}
              className="px-4 py-2 text-xs font-semibold rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 disabled:cursor-not-allowed text-white flex items-center gap-2 transition-colors"
            >
              {isSubmitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              {isSubmitting ? "Ingesting..." : "Upload & Ingest"}
            </button>
          </div>
        )
      }
    >
      {uploadResult ? (
        <div className="space-y-4">
          <div className="p-4 rounded-lg bg-emerald-500/10 border border-emerald-500/30 flex items-start gap-3">
            <CheckCircle2 className="w-5 h-5 text-emerald-400 mt-0.5 shrink-0" />
            <div>
              <h4 className="text-sm font-semibold text-emerald-300">Specification Ingested Successfully</h4>
              <p className="text-xs text-emerald-200/80 mt-1">
                Parsed specification of type <span className="font-mono">{uploadResult.spec_type}</span>.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3 p-3 bg-slate-900/60 rounded border border-slate-800 text-center">
            <div>
              <div className="text-xs text-slate-400">Discovered</div>
              <div className="text-lg font-bold text-slate-100">{uploadResult.endpoints_discovered}</div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Created</div>
              <div className="text-lg font-bold text-cyan-400">{uploadResult.endpoints_created}</div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Updated</div>
              <div className="text-lg font-bold text-amber-400">{uploadResult.endpoints_updated}</div>
            </div>
          </div>

          <button
            type="button"
            onClick={resetForm}
            className="w-full py-2 text-xs text-slate-400 hover:text-slate-200 border border-slate-800 rounded hover:bg-slate-800 transition-colors"
          >
            Upload Another Specification
          </button>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="space-y-4">
          {errorMessage && (
            <div className="p-3 rounded bg-rose-500/10 border border-rose-500/30 flex items-start gap-2.5 text-xs text-rose-300">
              <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <span>{errorMessage}</span>
            </div>
          )}

          {/* Application Selector */}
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

          {/* Environment Selector (Optional) */}
          {environments.length > 0 && (
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Environment <span className="text-slate-500">(Optional)</span>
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

          {/* Spec Type (Optional) */}
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Specification Format <span className="text-slate-500">(Auto-detected if blank)</span>
            </label>
            <select
              value={specType}
              onChange={(e) => setSpecType(e.target.value)}
              className="w-full px-3 py-2 bg-slate-950 border border-slate-800 rounded text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            >
              <option value="">Auto-Detect Format</option>
              <option value="OPENAPI_V3">OpenAPI 3.0 / 3.1</option>
              <option value="OPENAPI_V2">Swagger 2.0</option>
              <option value="POSTMAN">Postman Collection (v2 / v2.1)</option>
              <option value="HAR">HTTP Archive (HAR) Capture</option>
            </select>
          </div>

          {/* File Upload Drop Zone */}
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Specification File <span className="text-rose-400">*</span>
            </label>
            <input
              type="file"
              ref={fileInputRef}
              onChange={handleFileChange}
              accept=".json,.yaml,.yml,.har"
              className="hidden"
            />
            <div
              onDragOver={(e) => e.preventDefault()}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              className="border-2 border-dashed border-slate-700 hover:border-cyan-500/70 rounded-lg p-5 text-center cursor-pointer bg-slate-950/40 hover:bg-slate-900/40 transition-colors"
            >
              {selectedFile ? (
                <div className="flex items-center justify-between p-2 rounded bg-slate-900 border border-slate-800 text-left">
                  <div className="flex items-center gap-2 overflow-hidden">
                    <FileText className="w-5 h-5 text-cyan-400 shrink-0" />
                    <div className="truncate">
                      <div className="text-xs font-medium text-slate-200 truncate">{selectedFile.name}</div>
                      <div className="text-[10px] text-slate-400">
                        {(selectedFile.size / 1024).toFixed(1)} KB
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      resetForm();
                    }}
                    className="p-1 text-slate-400 hover:text-slate-200 hover:bg-slate-800 rounded"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              ) : (
                <div className="space-y-1.5">
                  <UploadCloud className="w-8 h-8 text-slate-400 mx-auto" />
                  <div className="text-xs font-medium text-slate-300">
                    Click to browse or drag & drop specification
                  </div>
                  <div className="text-[10px] text-slate-500">
                    Supports OpenAPI (JSON/YAML), Postman Collection v2/v2.1, or HAR file up to 10MB
                  </div>
                </div>
              )}
            </div>
          </div>
        </form>
      )}
    </Modal>
  );
};

