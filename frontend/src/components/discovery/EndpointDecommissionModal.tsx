import React, { useState } from "react";
import { AlertTriangle, AlertCircle, Loader2 } from "lucide-react";
import { Modal } from "../common/Modal";
import { api } from "../../services/api";
import { EndpointResponse, EndpointDecommissionResponse } from "../../types";

interface EndpointDecommissionModalProps {
  endpoint: EndpointResponse | null;
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (res: EndpointDecommissionResponse) => void;
}

export const EndpointDecommissionModal: React.FC<EndpointDecommissionModalProps> = ({
  endpoint,
  isOpen,
  onClose,
  onSuccess,
}) => {
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  if (!isOpen || !endpoint) return null;

  const handleConfirm = async () => {
    try {
      setIsSubmitting(true);
      setErrorMessage(null);
      const res = await api.discovery.decommissionEndpoint(endpoint.id);
      onSuccess(res);
      onClose();
    } catch (err: any) {
      console.error("Decommission endpoint error:", err);
      const detail = err.response?.data?.detail;
      setErrorMessage(typeof detail === "string" ? detail : err.message || "Failed to decommission endpoint.");
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title="Decommission Endpoint"
      footer={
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
            onClick={handleConfirm}
            disabled={isSubmitting}
            className="px-4 py-2 text-xs font-semibold rounded bg-rose-600 hover:bg-rose-500 disabled:opacity-50 disabled:cursor-not-allowed text-white flex items-center gap-2 transition-colors"
          >
            {isSubmitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            {isSubmitting ? "Decommissioning..." : "Confirm Decommission"}
          </button>
        </div>
      }
    >
      <div className="space-y-4">
        {errorMessage && (
          <div className="p-3 rounded bg-rose-500/10 border border-rose-500/30 flex items-start gap-2.5 text-xs text-rose-300">
            <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            <span>{errorMessage}</span>
          </div>
        )}

        <div className="p-3 rounded bg-amber-500/10 border border-amber-500/30 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <h4 className="text-sm font-semibold text-amber-300">Soft Decommission Notice</h4>
            <p className="text-xs text-amber-200/80 leading-relaxed">
              This action will mark endpoint{" "}
              <span className="font-mono font-bold text-white">
                {endpoint.method} {endpoint.normalized_path || endpoint.path}
              </span>{" "}
              as <span className="font-bold">DEPRECATED</span> and remove it from active attack surface testing.
            </p>
          </div>
        </div>

        <div className="p-3 rounded bg-slate-950 border border-slate-800 text-xs text-slate-400 space-y-1.5">
          <div className="font-medium text-slate-300">Safety Guarantees:</div>
          <ul className="list-disc pl-4 space-y-1 text-[11px]">
            <li>No database records or historical audit logs will be permanently deleted.</li>
            <li>Downstream security tests and vulnerability evidence remain linked.</li>
            <li>Confidence score is zeroed to prevent automated test generation.</li>
          </ul>
        </div>
      </div>
    </Modal>
  );
};

