import { describe, expect, it } from "vitest";
import { validRememberedTenant } from "./rememberedTenant";

describe("validRememberedTenant (the organization this browser last used)", () => {
  it("accepts an ordinary subdomain", () => {
    expect(validRememberedTenant("grtjewels")).toBe("grtjewels");
    expect(validRememberedTenant("econz-test")).toBe("econz-test");
  });

  it("returns nothing when there is no cookie", () => {
    expect(validRememberedTenant(undefined)).toBeNull();
    expect(validRememberedTenant(null)).toBeNull();
    expect(validRememberedTenant("")).toBeNull();
  });

  it("refuses anything that is not a plain subdomain, so a hand-edited cookie carries nothing into a redirect or lookup", () => {
    for (const bad of ["../etc", "a/b", "a b", "GRT", "x?y=1", "x&tenant=evil", "-lead", "trail-", "a".repeat(64), "https://evil.example", "grt\njewels"]) {
      expect(validRememberedTenant(bad), bad).toBeNull();
    }
  });
});
