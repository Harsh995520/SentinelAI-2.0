import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { LoginPage } from "@/pages/LoginPage";
import { AuthProvider } from "@/lib/auth";

describe("Login & navigation flow", () => {
  it("renders SentinelAI login form and demo account shortcuts", () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("unauthenticated")));
    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <AuthProvider>
          <MemoryRouter>
            <LoginPage />
          </MemoryRouter>
        </AuthProvider>
      </QueryClientProvider>,
    );
    expect(screen.getByText(/SentinelAI/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Authenticate to SOC/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "admin" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "analyst" })).toBeInTheDocument();
  });
});
