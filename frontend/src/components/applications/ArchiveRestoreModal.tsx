import React, { useState } from "react";
import { AlertTriangle, Archive, RefreshCw, Loader2 } from "lucide-react";
import { Modal } from "../common/Modal";
import { api } from "../../services/api";
import { ApplicationResponse } from "../../types";

interface ArchiveRestoreModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (updatedApp?: ApplicationResponse) => void;
  application: ApplicationResponse;
  action: "archive" | "restore";
}

export const ArchiveRestoreModal: React.FC<ArchiveRestoreModalProps> = ({
  isOpen,
  onClose,
  onSuccess,
  application,
  action,
}) => {
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const handleAction = async () => {
    try {
      setIsSubmitting(true);
      setErrorMessage(null);
      if (action === "archive") {
        await api.applications.archive(application.id);
      } else {
        await api.applications.restore(application.id);
      }
      onSuccess();
      onClose();
    } catch (err: any) {
      setErrorMessage(err.response?.data?.detail || err.message || `Failed to ${action} application.`);
    } finally {
      setIsSubmitting(false);
    }
  };

  const isArchive = action === "archive";

  return (
    <Modal
      isOpen={isOpen}
      onClose={() => !isSubmitting && onClose()}
      title={isArchive ? `Archive Application: ${application.name}` : `Restore Application: ${application.name}`}
      footer={
        <div className="flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            disabled={isSubmitting}
            className="px-3 py-1.5 rounded border border-slate-800 hover:bg-slate-800 text-slate-300 text-xs font-mono transition-colors disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={handleAction}
            disabled={isSubmitting}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded font-semibold text-xs transition-colors disabled:opacity-50 ${
              isArchive
                ? "bg-amber-600 hover:bg-amber-500 text-slate-950"
                : "bg-cyan-600 hover:bg-cyan-500 text-slate-950"
            }`}
          >
            {isSubmitting ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                <span>Processing...</span>
              </>
            ) : isArchive ? (
              <>
                <Archive className="w-3.5 h-3.5" />
                <span>Confirm Archive</span>
              </>
            ) : (
              <>
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Confirm Restore</span>
              </>
            )}
          </button>
        </div>
      }
    >
      <div className="space-y-4">
        {errorMessage && (
          <div className="p-3 rounded bg-rose-500/10 border border-rose-500/20 text-rose-300 text-xs">
            {errorMessage}
          </div>
        )}

        <div className="flex items-start gap-3 p-3 rounded bg-slate-950 border border-slate-800 text-xs text-slate-300">
          <AlertTriangle
            className={`w-5 h-5 shrink-0 mt-0.5 ${isArchive ? "text-amber-400" : "text-cyan-400"}`}
          />
          <div className="space-y-1">
            {isArchive ? (
              <>
                <p className="font-semibold text-slate-200">
                  Are you sure you want to archive <strong>{application.name}</strong>?
                </p>
                <p className="text-slate-400">
                  • Archiving automatically suspends the active scope policy to halt test executions.
                </p>
                <p className="text-slate-400">
                  • The application is hidden from active target listings by default.
                </p>
                <p className="text-slate-400">
                  • Historical digital twin observations, workflow models, and audit logs are preserved.
                </p>
              </>
            ) : (
              <>
                <p className="font-semibold text-slate-200">
                  Restore <strong>{application.name}</strong> to active status?
                </p>
                <p className="text-slate-400">
                  • Restoring returns the application to the active target directory.
                </p>
                <p className="text-slate-400">
                  • Note: Scope policy remains <strong>SUSPENDED</strong>. Reauthorization is required before discovery or testing resumes.
                </p>
              </>
            )}
          </div>
        </div>
      </div>
    </Modal>
  );
};

