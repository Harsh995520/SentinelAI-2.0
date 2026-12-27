import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AuthProvider, useAuth } from "@/lib/auth";
import { AppShell } from "@/components/layout/AppShell";
import { LoadingState } from "@/components/common";
import { LoginPage } from "@/pages/LoginPage";
import { DashboardPage } from "@/pages/DashboardPage";
import { EventsPage } from "@/pages/EventsPage";
import { IncidentsPage } from "@/pages/IncidentsPage";
import { InvestigationPage } from "@/pages/InvestigationPage";
import { AgentsPage } from "@/pages/AgentsPage";
import { CopilotPage } from "@/pages/CopilotPage";
import { ThreatIntelPage } from "@/pages/ThreatIntelPage";
import { MitrePage } from "@/pages/MitrePage";
import { KnowledgePage } from "@/pages/KnowledgePage";
import { ResponsesPage } from "@/pages/ResponsesPage";
import { AuditLogsPage } from "@/pages/AuditLogsPage";
import { SettingsPage } from "@/pages/SettingsPage";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen bg-soc-bg flex items-center justify-center">
        <LoadingState label="Validating SOC session..." />
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
};

export const AppRoutes: React.FC = () => {
  const { user } = useAuth();
  return (
    <Routes>
      <Route path="/login" element={user ? <Navigate to="/" replace /> : <LoginPage />} />
      <Route
        path="/"
        element={
          <ProtectedRoute>
            <AppShell />
          </ProtectedRoute>
        }
      >
        <Route index element={<DashboardPage />} />
        <Route path="events" element={<EventsPage />} />
        <Route path="incidents" element={<IncidentsPage />} />
        <Route path="incidents/:id" element={<InvestigationPage />} />
        <Route path="agents" element={<AgentsPage />} />
        <Route path="copilot" element={<CopilotPage />} />
        <Route path="threat-intel" element={<ThreatIntelPage />} />
        <Route path="mitre" element={<MitrePage />} />
        <Route path="knowledge" element={<KnowledgePage />} />
        <Route path="responses" element={<ResponsesPage />} />
        <Route path="audit" element={<AuditLogsPage />} />
        <Route path="settings" element={<SettingsPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
};

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}
