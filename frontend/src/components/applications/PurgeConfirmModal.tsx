import React, { useState } from "react";
import { AlertOctagon, Trash2, Loader2 } from "lucide-react";
import { Modal } from "../common/Modal";
import { api } from "../../services/api";
import { ApplicationResponse } from "../../types";

interface PurgeConfirmModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: () => void;
  application: ApplicationResponse;
}

export const PurgeConfirmModal: React.FC<PurgeConfirmModalProps> = ({
  isOpen,
  onClose,
  onSuccess,
  application,
}) => {
  const [confirmText, setConfirmText] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const handlePurge = async () => {
    if (confirmText !== "PURGE") return;

    try {
      setIsSubmitting(true);
      setErrorMessage(null);
      await api.applications.purge(application.id);
      onSuccess();
      onClose();
    } catch (err: any) {
      setErrorMessage(
        err.response?.data?.detail || err.message || "Failed to permanently purge application."
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleClose = () => {
    if (!isSubmitting) {
      setConfirmText("");
      setErrorMessage(null);
      onClose();
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={handleClose}
      title="Admin Action: Permanently Purge Target"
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
            onClick={handlePurge}
            disabled={isSubmitting || confirmText !== "PURGE"}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-rose-600 hover:bg-rose-500 text-white font-semibold text-xs transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
          >
            {isSubmitting ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                <span>Purging Target...</span>
              </>
            ) : (
              <>
                <Trash2 className="w-3.5 h-3.5" />
                <span>Permanently Purge Target</span>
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

        <div className="flex items-start gap-3 p-3 rounded bg-rose-950/20 border border-rose-900/40 text-xs text-rose-200">
          <AlertOctagon className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <p className="font-semibold text-rose-300">
              DANGER: Irreversible Administrative Destruction
            </p>
            <p className="text-slate-300">
              You are about to permanently delete <strong>{application.name}</strong> ({application.target_url}).
            </p>
            <p className="text-slate-400">
              This cascades deletion across all associated environments and scope policies.
              An audit event will be immutably recorded in the security audit trail.
            </p>
          </div>
        </div>

        <div>
          <label className="block text-xs font-mono text-slate-300 mb-1">
            Type <span className="text-rose-400 font-bold">PURGE</span> to confirm:
          </label>
          <input
            type="text"
            value={confirmText}
            onChange={(e) => setConfirmText(e.target.value.trim().toUpperCase())}
            placeholder="Type PURGE here"
            disabled={isSubmitting}
            className="w-full px-3 py-2 bg-phantom-950 border border-slate-800 rounded text-sm text-slate-100 placeholder-slate-600 focus:outline-none focus:border-rose-500 disabled:opacity-50 font-mono"
          />
        </div>
      </div>
    </Modal>
  );
};

