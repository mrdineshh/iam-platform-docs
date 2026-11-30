/** What an administrator pastes into the "many emails" and "many IP ranges" boxes, turned into clean lists. */

const SEPARATORS = /[\s,;]+/;

/** Splits on new lines, spaces, commas and semicolons; trims; drops blanks; keeps the first spelling of a repeated address. */
export function parseEmails(text: string): { emails: string[]; duplicates: number } {
  const seen = new Set<string>();
  const emails: string[] = [];
  let duplicates = 0;
  for (const raw of text.split(SEPARATORS)) {
    const email = raw.trim();
    if (!email) continue;
    const key = email.toLowerCase();
    if (seen.has(key)) {
      duplicates++;
      continue;
    }
    seen.add(key);
    emails.push(email);
  }
  return { emails, duplicates };
}

const OCTET = "(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const IPV4_RANGE = new RegExp(`^${OCTET}\\.${OCTET}\\.${OCTET}\\.${OCTET}(/(3[0-2]|[12]?\\d))?$`);

/**
 * The policy engine matches IPv4 only (iam-policy-svc's CidrMatcher): a range in any other shape would be saved and then never
 * match anyone, silently. So anything that is not an IPv4 address, or IPv4 with a /0 to /32 length, is reported and not added.
 */
export function parseRanges(text: string): { valid: string[]; invalid: string[]; duplicates: number } {
  const seen = new Set<string>();
  const valid: string[] = [];
  const invalid: string[] = [];
  let duplicates = 0;
  for (const raw of text.split(SEPARATORS)) {
    const range = raw.trim();
    if (!range) continue;
    if (!IPV4_RANGE.test(range)) {
      invalid.push(range);
      continue;
    }
    if (seen.has(range)) {
      duplicates++;
      continue;
    }
    seen.add(range);
    valid.push(range);
  }
  return { valid, invalid, duplicates };
}

/** Existing rows (blank ones ignored) plus the new ranges, without repeats, keeping the order. */
export function mergeRanges(existing: string[], added: string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const r of [...existing, ...added]) {
    const t = r.trim();
    if (t && !seen.has(t)) {
      seen.add(t);
      out.push(t);
    }
  }
  return out;
}
