import { describe, expect, it } from "vitest";
import { launchHref } from "./launchUrl";

describe("launchHref (the address a launchpad tile opens)", () => {
  it("leaves an address without the placeholder exactly as saved", () => {
    expect(launchHref("https://mail.google.com/a/grtjewels.com", "a@grtjewels.com")).toBe("https://mail.google.com/a/grtjewels.com");
  });

  it("puts the signed-in person's email in place of {email}, encoded", () => {
    expect(launchHref("https://accounts.google.com/AccountChooser?Email={email}&continue=x", "insurance.helpdesk+1@grtjewels.com")).toBe(
      "https://accounts.google.com/AccountChooser?Email=insurance.helpdesk%2B1%40grtjewels.com&continue=x",
    );
  });

  it("replaces every occurrence", () => {
    expect(launchHref("https://a.example.com/{email}?h={email}", "a@b.com")).toBe("https://a.example.com/a%40b.com?h=a%40b.com");
  });

  it("an email that tries to add its own query parameters stays a single encoded value", () => {
    expect(launchHref("https://a.example.com/?Email={email}", "x@y.com&continue=https://evil.example")).toBe(
      "https://a.example.com/?Email=x%40y.com%26continue%3Dhttps%3A%2F%2Fevil.example",
    );
  });

  it("with no email known the placeholder is left empty rather than sent as literal text", () => {
    expect(launchHref("https://a.example.com/?Email={email}", null)).toBe("https://a.example.com/?Email=");
  });
});
