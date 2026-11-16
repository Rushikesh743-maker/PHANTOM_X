import React, { Suspense, lazy } from "react";
import { BrowserRouter, Routes, Route, Navigate, useParams } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { AppLayout } from "../components/layout/AppLayout";
import { PublicLayout } from "../components/layout/PublicLayout";
import { LoadingSpinner } from "../components/common/LoadingSpinner";
import { ErrorBoundary } from "../components/common/ErrorBoundary";

// Public Marketing & SEO Pages (under PublicLayout)
const HomePage = lazy(() => import("../pages/public/HomePage"));
const PlatformPage = lazy(() => import("../pages/public/PlatformPage"));
const FeaturesPage = lazy(() => import("../pages/public/FeaturesPage"));
const HowItWorksPage = lazy(() => import("../pages/public/HowItWorksPage"));
const SecuritySafetyPage = lazy(() => import("../pages/public/SecuritySafetyPage"));
const DocumentationPage = lazy(() => import("../pages/public/DocumentationPage"));
const ContactPage = lazy(() => import("../pages/public/ContactPage"));
const PrivacyPolicyPage = lazy(() => import("../pages/public/PrivacyPolicyPage"));
const TermsOfServicePage = lazy(() => import("../pages/public/TermsOfServicePage"));

// Authentication
const LoginPage = lazy(() => import("../pages/LoginPage").then(m => ({ default: m.LoginPage })));

// Redesigned Core SaaS Pages
const OverviewPage = lazy(() => import("../pages/OverviewPage").then(m => ({ default: m.OverviewPage })));
const InvestigationsPage = lazy(() => import("../pages/InvestigationsPage").then(m => ({ default: m.InvestigationsPage })));
const NewAssessmentPage = lazy(() => import("../pages/NewAssessmentPage").then(m => ({ default: m.NewAssessmentPage })));
const LiveInvestigationPage = lazy(() => import("../pages/LiveInvestigationPage").then(m => ({ default: m.LiveInvestigationPage })));
const AssetsPage = lazy(() => import("../pages/AssetsPage").then(m => ({ default: m.AssetsPage })));
const FindingsPage = lazy(() => import("../pages/FindingsPage").then(m => ({ default: m.FindingsPage })));
const ReportStudioPage = lazy(() => import("../pages/ReportStudioPage").then(m => ({ default: m.ReportStudioPage })));
const AgentCommandCenterPage = lazy(() => import("../pages/AgentCommandCenterPage").then(m => ({ default: m.AgentCommandCenterPage })));

// 27 Feature Deep Dive Pages (Preserved)
const SecurityDashboardPage = lazy(() => import("../pages/SecurityDashboardPage").then(m => ({ default: m.SecurityDashboardPage })));
const ApplicationsPage = lazy(() => import("../pages/ApplicationsPage").then(m => ({ default: m.ApplicationsPage })));
const ApplicationDetailsPage = lazy(() => import("../pages/ApplicationDetailsPage").then(m => ({ default: m.ApplicationDetailsPage })));
const ApiDiscoveryPage = lazy(() => import("../pages/ApiDiscoveryPage").then(m => ({ default: m.ApiDiscoveryPage })));
const ApiInventoryPage = lazy(() => import("../pages/ApiInventoryPage").then(m => ({ default: m.ApiInventoryPage })));
const SecurityScansPage = lazy(() => import("../pages/SecurityScansPage").then(m => ({ default: m.SecurityScansPage })));
const VulnerabilitiesPage = lazy(() => import("../pages/VulnerabilitiesPage").then(m => ({ default: m.VulnerabilitiesPage })));
const VulnerabilityDetailsPage = lazy(() => import("../pages/VulnerabilityDetailsPage").then(m => ({ default: m.VulnerabilityDetailsPage })));
const AttackChainsPage = lazy(() => import("../pages/AttackChainsPage").then(m => ({ default: m.AttackChainsPage })));
const EvidenceExplorerPage = lazy(() => import("../pages/EvidenceExplorerPage").then(m => ({ default: m.EvidenceExplorerPage })));
const RegressionMonitoringPage = lazy(() => import("../pages/RegressionMonitoringPage").then(m => ({ default: m.RegressionMonitoringPage })));
const PlaygroundPage = lazy(() => import("../pages/PlaygroundPage").then(m => ({ default: m.PlaygroundPage })));
const SettingsPage = lazy(() => import("../pages/SettingsPage").then(m => ({ default: m.SettingsPage })));
const AuditLogsPage = lazy(() => import("../pages/AuditLogsPage").then(m => ({ default: m.AuditLogsPage })));
const ScanHistoryPage = lazy(() => import("../pages/ScanHistoryPage").then(m => ({ default: m.ScanHistoryPage })));
const TimeTravelPage = lazy(() => import("../pages/TimeTravelPage").then(m => ({ default: m.TimeTravelPage })));
const RemediationPage = lazy(() => import("../pages/RemediationPage").then(m => ({ default: m.RemediationPage })));
const BusinessLogicScenariosPage = lazy(() => import("../pages/BusinessLogicScenariosPage").then(m => ({ default: m.BusinessLogicScenariosPage })));
const RiskScoringPage = lazy(() => import("../pages/RiskScoringPage").then(m => ({ default: m.RiskScoringPage })));

// Redirect helpers
const ScanRedirect: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  return <Navigate to={`/app/investigations/${id}`} replace />;
};

const MissionRedirect: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  return <Navigate to={`/app/investigations/${id}`} replace />;
};

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: 1,
    },
  },
});

export const App: React.FC = () => {
  return (
    <ErrorBoundary>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <Suspense
            fallback={
              <div className="min-h-screen bg-[#060910] text-[#F0F5F9] flex flex-col items-center justify-center cyber-grid font-mono">
                <LoadingSpinner />
                <span className="mt-4 text-xs text-[#00E6A0] font-bold tracking-wider animate-pulse">
                  INITIALIZING PHANTOM-X RUNTIME...
                </span>
              </div>
            }
          >
          <Routes>
            {/* Root route redirects to /app (Console Dashboard); unauthenticated users are guarded to /login */}
            <Route path="/" element={<Navigate to="/app" replace />} />

            {/* Public Marketing & SEO Pages (under PublicLayout) */}
            <Route element={<PublicLayout />}>
              <Route path="/home" element={<HomePage />} />
              <Route path="/platform" element={<PlatformPage />} />
              <Route path="/features" element={<FeaturesPage />} />
              <Route path="/how-it-works" element={<HowItWorksPage />} />
              <Route path="/security" element={<SecuritySafetyPage />} />
              <Route path="/documentation" element={<DocumentationPage />} />
              <Route path="/contact" element={<ContactPage />} />
              <Route path="/privacy-policy" element={<PrivacyPolicyPage />} />
              <Route path="/terms-of-service" element={<TermsOfServicePage />} />
            </Route>

            {/* Authentication */}
            <Route path="/login" element={<LoginPage />} />

            {/* Authenticated SaaS Console (under horizontal AppLayout) */}
            <Route path="/app" element={<AppLayout />}>
              <Route index element={<OverviewPage />} />
              <Route path="investigations" element={<InvestigationsPage />} />
              <Route path="investigations/:id" element={<LiveInvestigationPage />} />
              <Route path="new-assessment" element={<NewAssessmentPage />} />
              <Route path="assets" element={<AssetsPage />} />
              <Route path="findings" element={<FindingsPage />} />
              <Route path="findings/:id" element={<VulnerabilityDetailsPage />} />
              <Route path="reports" element={<ReportStudioPage />} />
              <Route path="reports/:id" element={<ReportStudioPage />} />
              <Route path="attack-chains" element={<AttackChainsPage />} />
              <Route path="agent-command" element={<AgentCommandCenterPage />} />

              {/* All 27 feature deep dive routes preserved */}
              <Route path="security-dashboard" element={<SecurityDashboardPage />} />
              <Route path="applications" element={<ApplicationsPage />} />
              <Route path="applications/:id" element={<ApplicationDetailsPage />} />
              <Route path="discovery" element={<ApiDiscoveryPage />} />
              <Route path="inventory" element={<ApiInventoryPage />} />
              <Route path="scans" element={<SecurityScansPage />} />
              <Route path="scans/history" element={<ScanHistoryPage />} />
              <Route path="scan-history" element={<ScanHistoryPage />} />
              <Route path="vulnerabilities" element={<VulnerabilitiesPage />} />
              <Route path="vulnerabilities/:id" element={<VulnerabilityDetailsPage />} />
              <Route path="business-logic" element={<BusinessLogicScenariosPage />} />
              <Route path="risk-scoring" element={<RiskScoringPage />} />
              <Route path="evidence" element={<EvidenceExplorerPage />} />
              <Route path="regression" element={<RegressionMonitoringPage />} />
              <Route path="time-travel" element={<TimeTravelPage />} />
              <Route path="remediation" element={<RemediationPage />} />
              <Route path="playground" element={<PlaygroundPage />} />
              <Route path="settings" element={<SettingsPage />} />
              <Route path="audit-logs" element={<AuditLogsPage />} />
              <Route path="dashboard" element={<OverviewPage />} />
              <Route path="missions/new" element={<NewAssessmentPage />} />
              <Route path="missions/:id" element={<LiveInvestigationPage />} />
            </Route>

            {/* Direct Shortcuts & Deep Link Preservation */}
            <Route element={<AppLayout />}>
              <Route path="/missions/new" element={<Navigate to="/app/new-assessment" replace />} />
              <Route path="/missions/:id" element={<MissionRedirect />} />
              <Route path="/scans/:id" element={<ScanRedirect />} />
              <Route path="/scans" element={<Navigate to="/app/investigations" replace />} />
              <Route path="/discovery" element={<Navigate to="/app/assets" replace />} />
              <Route path="/inventory" element={<Navigate to="/app/assets" replace />} />
              <Route path="/vulnerabilities" element={<Navigate to="/app/findings" replace />} />
              <Route path="/attack-chains" element={<Navigate to="/app/attack-chains" replace />} />
              <Route path="/reports" element={<Navigate to="/app/reports" replace />} />
              <Route path="/reports/:id" element={<ReportStudioPage />} />
              <Route path="/time-travel" element={<Navigate to="/app/time-travel" replace />} />
              <Route path="/playground" element={<Navigate to="/app/playground" replace />} />
              <Route path="/remediation" element={<Navigate to="/app/remediation" replace />} />
              <Route path="/settings" element={<Navigate to="/app/settings" replace />} />
              <Route path="/audit-logs" element={<Navigate to="/app/audit-logs" replace />} />
              <Route path="/agent-command" element={<Navigate to="/app/agent-command" replace />} />
            </Route>

            {/* Fallback to Home */}
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Suspense>
      </BrowserRouter>
    </QueryClientProvider>
    </ErrorBoundary>
  );
};

export default App;
