import { afterEach, describe, expect, it, vi } from "vitest";
import { resolveTenantSubdomain } from "./tenant";
import { loginPath, rememberTenantSubdomain } from "./lastTenant";

function stubLocalStorage() {
  const store = new Map<string, string>();
  vi.stubGlobal("localStorage", {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => void store.set(k, v),
  });
}

afterEach(() => vi.unstubAllGlobals());

describe("resolveTenantSubdomain", () => {
  it("extracts the subdomain from a real hostname under the platform root domain", () => {
    expect(resolveTenantSubdomain("acme.platform.example.com", null)).toBe("acme");
  });

  it("falls back to the dev override when the hostname has no recognizable subdomain", () => {
    expect(resolveTenantSubdomain("localhost", "acme")).toBe("acme");
  });

  // The explicit ?tenant= always wins (docs/DECISIONS.md, 2026-10-26): the console is served from one shared hostname.
  it("prefers the explicit ?tenant= over the hostname when both are present", () => {
    expect(resolveTenantSubdomain("acme.platform.example.com", "someone-else")).toBe("someone-else");
  });

  it("returns null when neither a real subdomain nor an override is available", () => {
    expect(resolveTenantSubdomain("localhost", null)).toBeNull();
  });

  it("never matches the bare root domain itself as a subdomain", () => {
    expect(resolveTenantSubdomain("platform.example.com", null)).toBeNull();
  });

  // Found live at GRT (2026-12-14): after a sign-out the console's own "admin" label was read as an organization.
  it("never takes the console's own admin address for an organization, and uses the one last signed in to", () => {
    stubLocalStorage();
    expect(resolveTenantSubdomain("admin.platform.example.com", null)).toBeNull();
    rememberTenantSubdomain("grtjewels");
    expect(resolveTenantSubdomain("admin.platform.example.com", null)).toBe("grtjewels");
  });
});

describe("loginPath", () => {
  it("keeps the organization and the reason in the sign-in link after a sign-out", () => {
    stubLocalStorage();
    expect(loginPath()).toBe("/login");
    rememberTenantSubdomain("grtjewels");
    expect(loginPath()).toBe("/login?tenant=grtjewels");
    expect(loginPath("idle")).toBe("/login?tenant=grtjewels&reason=idle");
    expect(loginPath("network")).toBe("/login?tenant=grtjewels&reason=network");
  });
});
