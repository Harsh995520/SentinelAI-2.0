import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, apiRequest } from "@/lib/api";

describe("apiRequest error handling", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("throws ApiError with backend detail on HTTP error", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 403,
        headers: new Headers({ "content-type": "application/json" }),
        json: async () => ({ detail: "Insufficient permissions." }),
      }),
    );

    await expect(apiRequest("/events/ingest", { method: "POST" })).rejects.toMatchObject({
      name: "ApiError",
      status: 403,
      message: "Insufficient permissions.",
    });
  });

  it("handles network failure cleanly", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    await expect(apiRequest("/health")).rejects.toBeInstanceOf(ApiError);
  });
});
