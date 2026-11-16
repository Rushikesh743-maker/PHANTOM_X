import React from "react";
import { Loader2 } from "lucide-react";

interface LoadingSpinnerProps {
  label?: string;
}

export const LoadingSpinner: React.FC<LoadingSpinnerProps> = ({ label = "Loading security intelligence..." }) => {
  return (
    <div className="flex flex-col items-center justify-center py-20 text-gray-500 gap-3">
      <Loader2 className="w-6 h-6 animate-spin text-emerald-600" />
      <span className="text-xs font-medium tracking-wide">{label}</span>
    </div>
  );
};
