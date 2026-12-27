import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Lock, Shield, UserPlus, AlertCircle, Loader2 } from "lucide-react";
import { useAuth } from "@/lib/auth";
import { Button, Card, CardContent, Input, Select } from "@/components/ui/primitives";

export const LoginPage: React.FC = () => {
  const { login, register } = useAuth();
  const navigate = useNavigate();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("analyst@sentinelai.local");
  const [password, setPassword] = useState("Analyst@Sentinel2026!");
  const [fullName, setFullName] = useState("");
  const [role, setRole] = useState("analyst");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (mode === "login") {
        await login(email, password);
      } else {
        await register(email, fullName, password, role);
      }
      navigate("/");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-soc-bg soc-grid-bg flex items-center justify-center p-4">
      <div className="w-full max-w-md space-y-6">
        <div className="text-center">
          <div className="mx-auto w-14 h-14 rounded-2xl bg-gradient-to-br from-emerald-500 to-sky-600 flex items-center justify-center shadow-xl shadow-emerald-950/60 mb-4">
            <Shield className="w-7 h-7 text-white" />
          </div>
          <h1 className="text-2xl font-bold text-white tracking-tight">
            SentinelAI <span className="text-emerald-400">2.0</span>
          </h1>
          <p className="text-xs text-soc-muted mt-1">
            Enterprise AI-Powered Security Operations Center
          </p>
        </div>

        <Card className="border-soc-borderBright/80">
          <div className="grid grid-cols-2 border-b border-soc-border">
            <button
              type="button"
              onClick={() => {
                setMode("login");
                setError(null);
              }}
              className={`py-3 text-xs font-semibold tracking-wide transition ${
                mode === "login"
                  ? "text-emerald-400 border-b-2 border-emerald-500 bg-emerald-500/5"
                  : "text-soc-muted hover:text-white"
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode("register");
                setError(null);
              }}
              className={`py-3 text-xs font-semibold tracking-wide transition ${
                mode === "register"
                  ? "text-emerald-400 border-b-2 border-emerald-500 bg-emerald-500/5"
                  : "text-soc-muted hover:text-white"
              }`}
            >
              Create Account
            </button>
          </div>

          <CardContent>
            <form onSubmit={handleSubmit} className="space-y-4">
              {error && (
                <div className="rounded-lg border border-red-500/40 bg-red-950/30 p-3 text-xs text-red-200 flex items-center gap-2">
                  <AlertCircle className="w-4 h-4 text-red-400 shrink-0" />
                  <span>{error}</span>
                </div>
              )}

              {mode === "register" && (
                <div>
                  <label className="block text-xs font-medium text-soc-muted mb-1">Full Name</label>
                  <Input
                    type="text"
                    required
                    minLength={2}
                    placeholder="Jordan Taylor"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                  />
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-soc-muted mb-1">Work Email</label>
                <Input
                  type="email"
                  required
                  placeholder="analyst@sentinelai.local"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-soc-muted mb-1">Password</label>
                <Input
                  type="password"
                  required
                  minLength={mode === "register" ? 8 : 1}
                  placeholder="••••••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </div>

              {mode === "register" && (
                <div>
                  <label className="block text-xs font-medium text-soc-muted mb-1">SOC Role</label>
                  <Select className="w-full" value={role} onChange={(e) => setRole(e.target.value)}>
                    <option value="analyst">Security Analyst (Investigate & Approve)</option>
                    <option value="viewer">Security Auditor (Read-Only)</option>
                  </Select>
                </div>
              )}

              <Button type="submit" className="w-full" disabled={submitting}>
                {submitting ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : mode === "login" ? (
                  <Lock className="w-4 h-4" />
                ) : (
                  <UserPlus className="w-4 h-4" />
                )}
                {mode === "login" ? "Authenticate to SOC" : "Register Account"}
              </Button>
            </form>

            {mode === "login" && (
              <div className="mt-5 rounded-lg border border-soc-border bg-soc-surface p-3 text-[11px] space-y-1.5">
                <div className="text-soc-subtle font-medium uppercase tracking-wider">
                  Seeded Local Accounts (Demo)
                </div>
                <div className="flex flex-wrap gap-1.5 pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      setEmail("admin@sentinelai.local");
                      setPassword("Admin@Sentinel2026!");
                    }}
                    className="px-2 py-1 rounded bg-soc-card hover:bg-soc-cardHover text-emerald-300 border border-soc-borderBright font-mono"
                  >
                    admin
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setEmail("analyst@sentinelai.local");
                      setPassword("Analyst@Sentinel2026!");
                    }}
                    className="px-2 py-1 rounded bg-soc-card hover:bg-soc-cardHover text-sky-300 border border-soc-borderBright font-mono"
                  >
                    analyst
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setEmail("viewer@sentinelai.local");
                      setPassword("Viewer@Sentinel2026!");
                    }}
                    className="px-2 py-1 rounded bg-soc-card hover:bg-soc-cardHover text-slate-300 border border-soc-borderBright font-mono"
                  >
                    viewer
                  </button>
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
};
