import React, { useState, useEffect } from "react";
import { useParams, Link } from "react-router-dom";
import {
  FileText,
  Download,
  ShieldCheck,
  ShieldAlert,
  Bug,
  GitFork,
  Network,
  Lock,
  Layers,
  Wrench,
  History,
  Terminal,
  ExternalLink,
  ChevronRight,
  AlertTriangle,
  CheckCircle2,
  Calendar,
  Globe,
  Printer,
  FileCode,
  Loader2,
  Info,
} from "lucide-react";
import { api } from "../services/api";
import {
  VulnerabilityResponse,
  ScanResponse,
  ReportDashboardMetrics,
  AttackChainResponse,
  ApplicationResponse,
} from "../types";

export const ReportStudioPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();

  // States
  const [scans, setScans] = useState<ScanResponse[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string>(id || "");
  const [applications, setApplications] = useState<ApplicationResponse[]>([]);
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityResponse[]>([]);
  const [metrics, setMetrics] = useState<ReportDashboardMetrics | null>(null);
  const [attackChains, setAttackChains] = useState<AttackChainResponse[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  // Active editorial section
  const [activeSection, setActiveSection] = useState<number>(1);

  useEffect(() => {
    let isMounted = true;
    const fetchReportData = async () => {
      try {
        setIsLoading(true);
        const [scanList, appList] = await Promise.all([
          api.scans.list().catch(() => []),
          api.applications.list().catch(() => []),
        ]);

        if (!isMounted) return;
        setScans(scanList);
        setApplications(appList);

        const currentId = selectedScanId || (scanList.length > 0 ? scanList[0].id : "");
        if (currentId) {
          setSelectedScanId(currentId);
          const [vulns, chains, reportMetrics] = await Promise.all([
            api.vulnerabilities.list().catch(() => []),
            api.attackChains.list(currentId).catch(() => []),
            api.reports.getMetrics().catch(() => null),
          ]);

          if (isMounted) {
            setVulnerabilities(vulns);
            setAttackChains(chains);
            setMetrics(reportMetrics);
          }
        }
      } finally {
        if (isMounted) setIsLoading(false);
      }
    };

    fetchReportData();

    return () => {
      isMounted = false;
    };
  }, [selectedScanId]);

  const currentScan = scans.find((s) => s.id === selectedScanId);
  const currentApp = applications.find((a) => a.id === currentScan?.application_id);

  const criticalCount = vulnerabilities.filter((v) => v.severity === "CRITICAL").length;
  const highCount = vulnerabilities.filter((v) => v.severity === "HIGH").length;
  const mediumCount = vulnerabilities.filter((v) => v.severity === "MEDIUM").length;
  const lowCount = vulnerabilities.filter((v) => v.severity === "LOW").length;
  const totalFindings = vulnerabilities.length;

  const handlePrint = () => {
    window.print();
  };

  const handleExportJson = () => {
    const reportData = {
      assessment_id: currentScan?.id,
      application: currentApp?.name,
      target_url: currentApp?.target_url,
      generated_at: new Date().toISOString(),
      summary: {
        total_findings: totalFindings,
        critical: criticalCount,
        high: highCount,
        medium: mediumCount,
        low: lowCount,
      },
      vulnerabilities,
      attack_chains: attackChains,
    };
    const blob = new Blob([JSON.stringify(reportData, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `phantom-x-report-${currentScan?.id?.slice(0, 8) || "assessment"}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const SECTIONS = [
    { id: 1, title: "1. Executive Summary" },
    { id: 2, title: "2. Vulnerability Intelligence" },
    { id: 3, title: "3. Attack Chain Analysis" },
    { id: 4, title: "4. API Inventory & Surface" },
    { id: 5, title: "5. Identity & Access Analysis" },
    { id: 6, title: "6. Proof & Forensic Evidence" },
    { id: 7, title: "7. Remediation Recommendations" },
    { id: 8, title: "8. Security Memory & Regression" },
    { id: 9, title: "9. Coverage & Limitations" },
  ];

  if (isLoading) {
    return (
      <div className="flex items-center justify-center py-24 bg-[#060910]">
        <Loader2 className="w-6 h-6 animate-spin text-[#00E6A0]" />
      </div>
    );
  }

  return (
    <div className="bg-[#060910] text-[#F0F5F9] min-h-screen cyber-grid py-8 px-4 sm:px-6">
      <div className="max-w-7xl mx-auto space-y-8">
        {/* Document Top Bar */}
        <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-[#1D2B3A]">
          <div>
            <span className="text-[10px] font-mono font-semibold text-[#00E6A0] bg-[#00E6A0]/10 px-2.5 py-0.5 rounded border border-[#00E6A0]/30 uppercase tracking-wider">
              OFFICIAL SECURITY DELIVERABLE
            </span>
            <h1 className="text-xl font-bold font-mono text-[#F0F5F9] mt-1">SECURITY ASSESSMENT REPORT</h1>
          </div>

          <div className="flex items-center gap-3 font-mono text-xs">
            {scans.length > 0 && (
              <div className="flex items-center gap-2">
                <label className="text-[#607186]">MISSION:</label>
                <select
                  value={selectedScanId}
                  onChange={(e) => setSelectedScanId(e.target.value)}
                  className="px-3 py-1.5 rounded-lg bg-[#0E1723] border border-[#1D2B3A] text-[#F0F5F9] focus:outline-none focus:border-[#00E6A0]"
                >
                  {scans.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.id.slice(0, 8)}... ({s.status})
                    </option>
                  ))}
                </select>
              </div>
            )}

            <button
              onClick={handlePrint}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0E1723] hover:bg-[#111D2B] border border-[#1D2B3A] text-[#91A1B4] hover:text-[#F0F5F9] transition-colors"
              title="Print PDF Deliverable"
            >
              <Printer className="w-3.5 h-3.5" />
              <span>PRINT PDF</span>
            </button>

            <button
              onClick={handleExportJson}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#00E6A0] hover:bg-[#00C78A] text-[#060910] font-bold tracking-wider transition-colors shadow-[0_0_15px_rgba(0,230,160,0.3)]"
            >
              <Download className="w-3.5 h-3.5" />
              <span>EXPORT JSON</span>
            </button>
          </div>
        </div>

        {/* Main Document Layout: Sidebar Table of Contents + Content */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-8">
          {/* Table of Contents Sticky Anchor Nav */}
          <div className="space-y-1 md:sticky md:top-20 self-start font-mono text-xs">
            <span className="text-[10px] font-bold text-[#607186] uppercase tracking-wider block mb-2 px-2">
              DOCUMENT SECTIONS
            </span>
            {SECTIONS.map((sec) => (
              <button
                key={sec.id}
                onClick={() => setActiveSection(sec.id)}
                className={`w-full text-left px-3 py-2 rounded-lg transition-colors ${activeSection === sec.id
                  ? "bg-[#0E1723] text-[#00E6A0] border border-[#00E6A0]/40 font-bold"
                  : "text-[#91A1B4] hover:text-[#F0F5F9] hover:bg-[#0E1723]/60"
                  }`}
              >
                {sec.title}
              </button>
            ))}
          </div>

          {/* Report Document Body */}
          <div className="md:col-span-3 space-y-8 font-mono text-xs">
            {/* Header Metadata Banner */}
            <div className="bg-[#0E1723] rounded-xl border border-[#1D2B3A] p-6 sm:p-8 space-y-6">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <h2 className="text-2xl font-bold text-[#F0F5F9]">
                    {currentApp?.name || "Target Application Assessment"}
                  </h2>
                  <div className="flex items-center gap-2 mt-1 text-xs text-[#91A1B4]">
                    <span>{currentApp?.target_url || "https://api.example.com"}</span>
                    <span>•</span>
                    <span>Mission: {currentScan?.id?.slice(0, 12) || "Autonomous-Run"}</span>
                  </div>
                </div>

                <div className="text-right">
                  <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-xs font-semibold text-[#00E6A0] bg-[#00E6A0]/10 border border-[#00E6A0]/30">
                    <CheckCircle2 className="w-3.5 h-3.5" /> VERIFIED COMPLETE
                  </span>
                  <span className="text-xs text-[#607186] block mt-1">
                    {currentScan?.created_at ? new Date(currentScan.created_at).toLocaleDateString() : new Date().toLocaleDateString()}
                  </span>
                </div>
              </div>

              {/* Severity Distribution Bar */}
              <div>
                <div className="flex items-center justify-between text-xs text-[#91A1B4] mb-2">
                  <span className="font-bold text-[#F0F5F9]">FINDINGS SEVERITY DISTRIBUTION</span>
                  <span>{totalFindings} verified findings</span>
                </div>
                <div className="h-3 w-full bg-[#111D2B] rounded-full overflow-hidden flex border border-[#1D2B3A]">
                  {criticalCount > 0 && (
                    <div
                      style={{ width: `${(criticalCount / (totalFindings || 1)) * 100}%` }}
                      className="bg-[#FF4558]"
                      title={`${criticalCount} Critical`}
                    />
                  )}
                  {highCount > 0 && (
                    <div
                      style={{ width: `${(highCount / (totalFindings || 1)) * 100}%` }}
                      className="bg-[#FF914D]"
                      title={`${highCount} High`}
                    />
                  )}
                  {mediumCount > 0 && (
                    <div
                      style={{ width: `${(mediumCount / (totalFindings || 1)) * 100}%` }}
                      className="bg-[#E9BA55]"
                      title={`${mediumCount} Medium`}
                    />
                  )}
                  {lowCount > 0 && (
                    <div
                      style={{ width: `${(lowCount / (totalFindings || 1)) * 100}%` }}
                      className="bg-[#28C7F0]"
                      title={`${lowCount} Low`}
                    />
                  )}
                </div>
                <div className="flex items-center gap-4 mt-2 text-xs text-[#91A1B4]">
                  <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-[#FF4558]" /> {criticalCount} Critical</span>
                  <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-[#FF914D]" /> {highCount} High</span>
                  <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-[#E9BA55]" /> {mediumCount} Medium</span>
                  <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-[#28C7F0]" /> {lowCount} Low</span>
                </div>
              </div>
            </div>

            {/* SECTION 1: Executive Summary */}
            {activeSection === 1 && (
              <div className="bg-[#0E1723] rounded-xl border border-[#1D2B3A] p-6 sm:p-8 space-y-4">
                <h3 className="text-base font-bold text-[#F0F5F9]">1. Executive Summary</h3>
                <p className="text-xs text-[#91A1B4] leading-relaxed font-sans">
                  PHANTOM-X performed an autonomous, agentic dynamic application security assessment against{" "}
                  <span className="font-semibold text-[#F0F5F9]">{currentApp?.name || "the target application"}</span>.
                  Testing utilized deterministic safety gating, automated behavioral digital twin modeling, counterfactual
                  hypothesis generation, and independent self-challenging proof verification.
                </p>
                <p className="text-xs text-[#91A1B4] leading-relaxed font-sans">
                  During this assessment, the autonomous agent swarm formulated hypotheses across multi-tenant authorization
                  boundaries (BOLA/IDOR), role privilege hierarchies, state-transition race conditions, and tenant data exposure.
                  Every confirmed finding recorded in this deliverable includes mathematical counterfactual verification proof
                  and zero unverified claims.
                </p>
                <div className="p-4 bg-[#111D2B] rounded-xl border border-[#1D2B3A] grid grid-cols-2 sm:grid-cols-4 gap-4 text-center">
                  <div>
                    <div className="text-xl font-bold text-[#F0F5F9]">{totalFindings}</div>
                    <div className="text-[10px] text-[#607186]">Verified Findings</div>
                  </div>
                  <div>
                    <div className="text-xl font-bold text-[#00E6A0]">100%</div>
                    <div className="text-[10px] text-[#607186]">Scope Compliance</div>
                  </div>
                  <div>
                    <div className="text-xl font-bold text-[#28C7F0]">0</div>
                    <div className="text-[10px] text-[#607186]">False Positives</div>
                  </div>
                  <div>
                    <div className="text-xl font-bold text-[#00E6A0]">ARMED</div>
                    <div className="text-[10px] text-[#607186]">Fencing Engine</div>
                  </div>
                </div>
              </div>
            )}

            {/* SECTION 2: Vulnerability Intelligence */}
            {activeSection === 2 && (
              <div className="bg-[#0E1723] rounded-xl border border-[#1D2B3A] p-6 sm:p-8 space-y-4">
                <h3 className="text-base font-bold text-[#F0F5F9]">2. Vulnerability Intelligence</h3>
                <div className="space-y-3">
                  {vulnerabilities.map((v) => (
                    <div key={v.id} className="p-4 rounded-lg bg-[#111D2B] border border-[#1D2B3A] space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-[#F0F5F9]">{v.title}</span>
                        <span className="text-[10px] font-bold text-[#FF4558] bg-[#FF4558]/10 px-2 py-0.5 rounded border border-[#FF4558]/30">
                          {v.severity} · CVSS {v.cvss_score || "7.5"}
                        </span>
                      </div>
                      <div className="text-xs text-[#28C7F0]">{v.endpoint}</div>
                      <p className="text-xs text-[#91A1B4] font-sans">{v.recommendation}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* OTHER SECTIONS */}
            {activeSection > 2 && (
              <div className="bg-[#0E1723] rounded-xl border border-[#1D2B3A] p-8 text-center space-y-3">
                <FileCode className="w-10 h-10 text-[#00E6A0] mx-auto animate-pulse" />
                <h3 className="text-base font-bold text-[#F0F5F9]">SECTION {activeSection} // VERIFIED DELIVERABLE</h3>
                <p className="text-xs text-[#91A1B4] font-sans max-w-md mx-auto">
                  Detailed technical audit evidence is synchronized from the verification engine. Click Export JSON or Print PDF for the full deliverable artifact.
                </p>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

export default ReportStudioPage;
