// The quick checks: brainproxy's own checks for the vulnerabilities that matter now. They come
// from its signed feed, so new ones arrive without a new app version.

export interface QuickCheck {
  id: string;
  name: string;
  severity: string;
  tags: string[];
  requests?: number;
}

export const QUICK_CHECKS_LIST = ["checks", "list", "brainproxy", "--tags", "quick-check", "--limit", "500"];
export const QUICK_CHECKS_UPDATE = ["checks", "update", "--source", "brainproxy"];

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

const rank = (s: string) => {
  const i = SEVERITIES.indexOf(s);
  return i < 0 ? SEVERITIES.length : i;
};

/** Most serious first, then by name. */
export const sortQuickChecks = (checks: QuickCheck[]): QuickCheck[] =>
  [...checks].sort((a, b) => rank(a.severity) - rank(b.severity) || a.name.localeCompare(b.name));

/** The checks whose name, id or tags have every word of `text`. */
export function findQuickChecks(checks: QuickCheck[], text: string): QuickCheck[] {
  const words = text.toLowerCase().split(/\s+/).filter(Boolean);
  return checks.filter((c) => {
    const hay = [c.name, c.id, ...c.tags].join(" ").toLowerCase();
    return words.every((w) => hay.includes(w));
  });
}

/** Known to be exploited: listed in CISA's catalogue. */
export const isExploited = (c: QuickCheck) => c.tags.includes("kev");

/** The scan that runs only quick checks on `urls`: those picked, or with none picked all. */
export const quickScanArgs = (urls: string[], picked: string[], auth: string): string[] => [
  "scan",
  "active",
  ...urls,
  "--no-rules",
  "--quick-checks",
  ...(picked.length ? [`--check-ids=${picked.join(",")}`] : []),
  ...(auth ? [`--auth=${auth}`] : []),
  "--background",
];
