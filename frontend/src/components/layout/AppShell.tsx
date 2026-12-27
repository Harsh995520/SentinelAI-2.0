import React, { useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import {
  Activity,
  AlertOctagon,
  BookOpen,
  Bot,
  CheckSquare,
  FileSearch,
  LayoutDashboard,
  LogOut,
  Menu,
  Radio,
  Settings,
  Shield,
  ShieldCheck,
  Target,
  X,
} from "lucide-react";
import { useAuth } from "@/lib/auth";
import { useLiveSocket } from "@/lib/ws";
import { cn } from "@/lib/utils";
import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/events", label: "Event Explorer", icon: Activity },
  { to: "/incidents", label: "Incidents", icon: AlertOctagon },
  { to: "/agents", label: "AI Agent Monitor", icon: Bot },
  { to: "/copilot", label: "AI SOC Copilot", icon: ShieldCheck },
  { to: "/threat-intel", label: "Threat Intelligence", icon: Radio },
  { to: "/mitre", label: "MITRE ATT&CK", icon: Target },
  { to: "/knowledge", label: "Knowledge & RAG", icon: BookOpen },
  { to: "/responses", label: "Response Approvals", icon: CheckSquare },
  { to: "/audit", label: "Audit Logs", icon: FileSearch },
  { to: "/settings", label: "System Settings", icon: Settings },
];

export const AppShell: React.FC = () => {
  const { user, logout } = useAuth();
  const { connected } = useLiveSocket();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const { data: llmStatus } = useQuery({
    queryKey: ["llm-status"],
    queryFn: api.getLLMStatus,
    staleTime: 60_000,
  });

  const handleLogout = () => {
    logout();
    navigate("/login");
  };

  return (
    <div className="min-h-screen bg-soc-bg text-soc-text flex soc-grid-bg">
      {/* Mobile backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={cn(
          "fixed lg:sticky top-0 left-0 z-40 h-screen w-64 shrink-0 flex flex-col border-r border-soc-border bg-soc-surface/95 backdrop-blur-md transition-transform duration-200",
          sidebarOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0",
        )}
      >
        <div className="h-16 px-5 border-b border-soc-border flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-emerald-500 to-sky-600 flex items-center justify-center shadow-lg shadow-emerald-950/60">
              <Shield className="w-5 h-5 text-white" />
            </div>
            <div>
              <div className="font-bold text-sm tracking-wide text-white leading-none">
                SentinelAI <span className="text-emerald-400">2.0</span>
              </div>
              <div className="text-[10px] text-soc-subtle tracking-widest uppercase mt-1">
                Enterprise SOC
              </div>
            </div>
          </div>
          <button
            className="lg:hidden text-soc-muted hover:text-white"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close sidebar"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              onClick={() => setSidebarOpen(false)}
              className={({ isActive }) =>
                cn(
                  "flex items-center gap-3 rounded-lg px-3 py-2 text-xs font-medium transition-colors duration-150",
                  isActive
                    ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                    : "text-soc-muted hover:text-white hover:bg-soc-cardHover border border-transparent",
                )
              }
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="p-3 border-t border-soc-border space-y-2">
          <div className="rounded-lg bg-soc-card px-3 py-2 border border-soc-border">
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-soc-subtle">AI Engine</span>
              <span
                className={cn(
                  "flex items-center gap-1 font-medium",
                  llmStatus?.configured ? "text-emerald-400" : "text-yellow-400",
                )}
              >
                <span
                  className={cn(
                    "w-1.5 h-1.5 rounded-full",
                    llmStatus?.configured ? "bg-emerald-400" : "bg-yellow-400",
                  )}
                />
                {llmStatus?.configured ? "LLM Ready" : "Fallback"}
              </span>
            </div>
            <div className="text-[10px] text-soc-subtle mt-1 truncate font-mono">
              {llmStatus?.configured ? llmStatus.model : "Deterministic engine active"}
            </div>
          </div>

          <div className="flex items-center justify-between gap-2 px-2 py-1.5">
            <div className="min-w-0">
              <div className="text-xs font-medium text-white truncate">{user?.full_name}</div>
              <div className="text-[10px] text-emerald-400 uppercase tracking-wider">{user?.role}</div>
            </div>
            <button
              onClick={handleLogout}
              className="p-1.5 rounded-lg text-soc-muted hover:text-red-400 hover:bg-red-950/30 transition"
              title="Sign out"
              aria-label="Sign out"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-20 h-14 px-4 sm:px-6 border-b border-soc-border bg-soc-surface/85 backdrop-blur-md flex items-center justify-between">
          <div className="flex items-center gap-3">
            <button
              className="lg:hidden p-1.5 rounded-lg text-soc-muted hover:text-white hover:bg-soc-cardHover"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="hidden sm:flex items-center gap-2 text-xs text-soc-muted">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>Security Operations Command Plane</span>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <div
              className={cn(
                "flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium",
                connected
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-slate-700 bg-slate-800/60 text-slate-400",
              )}
            >
              <span
                className={cn(
                  "w-1.5 h-1.5 rounded-full",
                  connected ? "bg-emerald-400 animate-pulse" : "bg-slate-500",
                )}
              />
              {connected ? "Live Stream" : "Reconnecting"}
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1600px] w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
