import { describe, expect, it } from "vitest";
import { mergeRanges, parseEmails, parseRanges } from "./bulkParse";

describe("parseEmails", () => {
  it("splits on lines, commas, semicolons and spaces, and trims", () => {
    expect(parseEmails("a@x.com\n b@x.com,c@x.com; d@x.com  e@x.com\r\n").emails).toEqual([
      "a@x.com", "b@x.com", "c@x.com", "d@x.com", "e@x.com",
    ]);
  });

  it("drops repeats, ignoring case, and counts them", () => {
    const r = parseEmails("A@x.com\na@X.com\nb@x.com");
    expect(r.emails).toEqual(["A@x.com", "b@x.com"]);
    expect(r.duplicates).toBe(1);
  });

  it("returns nothing for blank input", () => {
    expect(parseEmails("  \n ,; ").emails).toEqual([]);
  });
});

describe("parseRanges", () => {
  it("accepts an address or an address with a length from /0 to /32", () => {
    expect(parseRanges("10.1.0.0/16\n203.0.113.7\n0.0.0.0/0\n255.255.255.255/32").valid).toEqual([
      "10.1.0.0/16", "203.0.113.7", "0.0.0.0/0", "255.255.255.255/32",
    ]);
  });

  it("reports what the policy engine would never match instead of adding it", () => {
    const r = parseRanges("10.1.0.0/33\n256.1.1.1\n10.1.1\n2001:db8::/32\nhello\n10.2.0.0/16");
    expect(r.valid).toEqual(["10.2.0.0/16"]);
    expect(r.invalid).toEqual(["10.1.0.0/33", "256.1.1.1", "10.1.1", "2001:db8::/32", "hello"]);
  });

  it("drops repeats and counts them", () => {
    const r = parseRanges("10.1.0.0/16, 10.1.0.0/16\n10.2.0.0/16");
    expect(r.valid).toEqual(["10.1.0.0/16", "10.2.0.0/16"]);
    expect(r.duplicates).toBe(1);
  });
});

describe("mergeRanges", () => {
  it("adds new ranges after the existing ones, ignoring blank rows and repeats", () => {
    expect(mergeRanges(["", "10.1.0.0/16", " "], ["10.2.0.0/16", "10.1.0.0/16"])).toEqual(["10.1.0.0/16", "10.2.0.0/16"]);
  });
});
