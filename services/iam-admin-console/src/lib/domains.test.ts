import { describe, expect, it } from "vitest";
import { normalizeDomain, parseDomains, sameDomains } from "./domains";

describe("normalizeDomain", () => {
  it("lower-cases and trims a good domain", () => {
    expect(normalizeDomain("  Demo.Econz.NET ")).toBe("demo.econz.net");
    expect(normalizeDomain("a-b.example.co.in")).toBe("a-b.example.co.in");
  });

  it("refuses what would be unsafe or meaningless in the laptop's registry value", () => {
    for (const bad of ["", "nodot", "a b.com", "evil.com/path", "*.econz.net", "x@econz.net", "-a.com", "a-.com", "a..com", "https://a.com", "a.com.", "é.com"]) {
      expect(normalizeDomain(bad), bad).toBeNull();
    }
  });

  it("refuses a label longer than 63 characters and a name longer than 253", () => {
    expect(normalizeDomain("a".repeat(64) + ".com")).toBeNull();
    expect(normalizeDomain(("a".repeat(60) + ".").repeat(5) + "com")).toBeNull();
  });
});

describe("parseDomains", () => {
  it("accepts a mixed paste, sorted and without repeats, and lists what it refused", () => {
    const r = parseDomains("econz.net, Demo.Econz.net\nbad domain; econz.net *.x.com");
    expect(r.valid).toEqual(["demo.econz.net", "econz.net"]);
    expect(r.invalid).toEqual(["bad", "domain", "*.x.com"]);
  });

  it("returns nothing for blank text", () => {
    expect(parseDomains("  \n ,; ")).toEqual({ valid: [], invalid: [] });
  });
});

describe("sameDomains", () => {
  it("compares lists in order", () => {
    expect(sameDomains(["a.com", "b.com"], ["a.com", "b.com"])).toBe(true);
    expect(sameDomains(["a.com"], ["a.com", "b.com"])).toBe(false);
    expect(sameDomains([], [])).toBe(true);
  });
});
