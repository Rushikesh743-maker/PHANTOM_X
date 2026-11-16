import React from "react";
import { VulnerabilitySeverity, ScanStatus, VulnerabilityStatus } from "../../types";

interface SeverityBadgeProps {
  severity: VulnerabilitySeverity | string;
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({ severity }) => {
  const styles: Record<string, string> = {
    CRITICAL: "bg-red-50 text-red-700 border-red-200",
    HIGH: "bg-orange-50 text-orange-700 border-orange-200",
    MEDIUM: "bg-amber-50 text-amber-700 border-amber-200",
    LOW: "bg-blue-50 text-blue-700 border-blue-200",
    INFO: "bg-gray-50 text-gray-700 border-gray-200",
  };

  const style = styles[severity.toUpperCase()] || styles.INFO;

  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold border ${style}`}>
      {severity.toUpperCase()}
    </span>
  );
};

interface StatusBadgeProps {
  status: ScanStatus | VulnerabilityStatus | string;
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({ status }) => {
  const styles: Record<string, string> = {
    RUNNING: "bg-emerald-50 text-emerald-700 border-emerald-200",
    COMPLETED: "bg-gray-50 text-gray-700 border-gray-200",
    FAILED: "bg-red-50 text-red-700 border-red-200",
    QUEUED: "bg-blue-50 text-blue-700 border-blue-200",
    VERIFIED: "bg-emerald-50 text-emerald-700 border-emerald-200",
    DISCOVERED: "bg-amber-50 text-amber-700 border-amber-200",
    ACTIVE: "bg-emerald-50 text-emerald-700 border-emerald-200",
  };

  const style = styles[status.toUpperCase()] || "bg-gray-50 text-gray-600 border-gray-200";

  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-medium border ${style}`}>
      {status.toUpperCase()}
    </span>
  );
};
