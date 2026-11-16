import React from "react";
import { Outlet, useLocation, Navigate } from "react-router-dom";
import { AppNav } from "./AppNav";
import { Footer } from "./Footer";
import { useAuthStore } from "../../stores/authStore";

export const AppLayout: React.FC = () => {
  const location = useLocation();
  const { isAuthenticated, token } = useAuthStore();

  // Authentication guard: redirect to login if no valid session exists
  if (!isAuthenticated || !token) {
    const currentPath = location.pathname + location.search;
    return <Navigate to={`/login?from=${encodeURIComponent(currentPath)}`} replace state={{ from: currentPath }} />;
  }

  // Investigation pages use their own full-screen dark theme
  const isInvestigation =
    location.pathname.startsWith("/app/investigations/") ||
    location.pathname.startsWith("/missions/") ||
    location.pathname.startsWith("/scans/");

  if (isInvestigation) {
    // Dark immersive full-screen for live investigations — no nav chrome
    return (
      <div className="investigation-theme min-h-screen flex flex-col">
        <Outlet />
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-surface flex flex-col">
      <AppNav />
      <main className="flex-1 overflow-y-auto">
        <Outlet />
      </main>
      <Footer variant="app" />
    </div>
  );
};

export default AppLayout;
