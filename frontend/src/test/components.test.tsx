import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { ErrorBanner, ModeBadge, SeverityBadge, StatusBadge } from "@/components/common";

describe("SOC UI common components", () => {
  it("renders severity and status badges accurately", () => {
    render(
      <div>
        <SeverityBadge severity="critical" />
        <StatusBadge status="pending_approval" />
      </div>,
    );
    expect(screen.getByText("critical")).toBeInTheDocument();
    expect(screen.getByText("pending approval")).toBeInTheDocument();
  });

  it("distinguishes LLM powered vs deterministic fallback mode clearly", () => {
    const { rerender } = render(<ModeBadge mode="llm" />);
    expect(screen.getByText(/LLM Powered/i)).toBeInTheDocument();

    rerender(<ModeBadge mode="deterministic_fallback" />);
    expect(screen.getByText(/Deterministic Fallback/i)).toBeInTheDocument();
  });

  it("renders error banner message", () => {
    render(<ErrorBanner message="LLM returned HTTP 401" />);
    expect(screen.getByText("LLM returned HTTP 401")).toBeInTheDocument();
  });
});
