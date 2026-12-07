/**
 * The email domains an endpoint agent lets people sign in to Chrome and Edge with. The same strict rule the server and the agent
 * apply: letters, digits and hyphens in dot-separated labels, at least one dot. Wildcards, `@`, spaces, schemes and paths are
 * refused, because the value ends up inside a regular expression on the laptop.
 */
export function normalizeDomain(raw: string): string | null {
  const d = raw.trim().toLowerCase();
  if (d.length === 0 || d.length > 253 || !d.includes(".")) return null;
  const ok = d.split(".").every((label) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
  return ok ? d : null;
}

/** Splits pasted text on spaces, commas, semicolons and new lines; returns the good domains (no repeats, sorted) and what was refused. */
export function parseDomains(text: string): { valid: string[]; invalid: string[] } {
  const valid = new Set<string>();
  const invalid: string[] = [];
  for (const raw of text.split(/[\s,;]+/)) {
    if (!raw.trim()) continue;
    const d = normalizeDomain(raw);
    if (d) valid.add(d);
    else invalid.push(raw.trim());
  }
  return { valid: Array.from(valid).sort(), invalid };
}

export const sameDomains = (a: string[], b: string[]): boolean => a.length === b.length && a.every((d, i) => d === b[i]);
