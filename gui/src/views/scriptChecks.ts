// Checks written as scripts (`scan script add`), passive and active, as the Scanner's rule
// list, the passive scan's result, New scan, Policies and a finished scan show them.

/** A script check that failed on an exchange or didn't run, as `scan passive` reports it. */
export interface ScriptError {
  script: string;
  error: string;
  /** The first history row it failed on; 0 when it couldn't be loaded at all. */
  history_id: number;
  count: number;
}

/** What `scan passive` answers. */
export interface PassiveStats {
  scanned: number;
  new_findings: number;
  script_errors?: ScriptError[];
}

/** One failure, as a sentence. */
export function scriptErrorNote(e: ScriptError): string {
  if (e.history_id === 0) return `Script check ${e.script} didn't run: ${e.error}`;
  const where = e.count === 1 ? `history #${e.history_id}` : `${e.count} exchanges, first history #${e.history_id}`;
  return `Script check ${e.script} failed on ${where}: ${e.error}`;
}

/** What to say after a passive scan: its counts, and as an error any script check that failed. */
export function passiveNote(stats: PassiveStats): { text: string; error: boolean } {
  const text = `Passive scan: ${stats.scanned} captures, ${stats.new_findings} new findings`;
  const errors = stats.script_errors ?? [];
  if (!errors.length) return { text, error: false };
  return { text: `${text}. ${errors.map(scriptErrorNote).join(". ")}`, error: true };
}

/** A passive rule's highest risk for its row; a script check's isn't known before it runs. */
export const maxRiskLabel = (maxRisk: string | null | undefined) => maxRisk ?? "set by the script";

// ---------------- Adding, testing and removing ----------------

/** A script check, as `scan script list` lists it. */
export interface ScriptCheck {
  name: string;
  file: string;
  /** The file's sha256 when it was named; it runs only while the file still has it. */
  sha256: string;
  /** Who named it: gui, cli or mcp; absent from before brainproxy kept it. */
  origin?: string | null;
  /** Its check id, script:NAME, for `scan enable` and `scan disable`. */
  id: string;
  enabled: boolean;
  /** Why it doesn't run (its file changed or can't be read); absent when it runs. */
  problem?: string;
  /** An active one has scans send requests; absent from a CLI that has only passive ones. */
  kind?: Kind;
  /** An active one's: what it runs once for. */
  scope?: Per;
}

export type Kind = "passive" | "active";

/** What an active script check runs once for (`--active PER`). */
export type Per = "param" | "page" | "host";

export const PER_TEXT: Record<Per, string> = {
  param: "each insertion point",
  page: "each request attacked",
  host: "each site",
};

/** The script checks of one kind. */
export const ofKind = (scripts: ScriptCheck[], kind: Kind) => scripts.filter((s) => (s.kind ?? "passive") === kind);

/** A finding a script returned, as `scan script test` shows it. */
export interface TestFinding {
  alert_ref: string;
  name: string;
  risk: string;
  confidence: string;
  param: string;
  evidence: string;
}

/** What `scan script test` answers: nothing is saved and nothing is sent. */
export interface ScriptTest {
  history: number;
  /** The sha256 of the file as it was tested. */
  sha256: string;
  findings: TestFinding[];
  errors: ScriptError[];
}

/** Why `name` can't name a script check, or null; the CLI checks the same. */
export function scriptNameProblem(name: string): string | null {
  if (!name) return "Name it";
  if (name.length > 40 || !/^[A-Za-z0-9_.-]+$/.test(name)) return "Use up to 40 letters, digits, '_', '-' and '.'";
  return null;
}

/** A history id typed in, or null when it isn't one. */
export function historyId(text: string): number | null {
  const t = text.trim().replace(/^#/, "");
  // At most 15 digits: a longer one is past what a number holds exactly, and would name another row.
  return /^[1-9]\d{0,14}$/.test(t) ? Number(t) : null;
}

/**
 * `scan script add`. `sha256` pins the file to the text that was tested, so a file changed
 * since is refused rather than added unseen. `per` makes it an active check.
 */
export const scriptAddArgs = (name: string, file: string, sha256?: string | null, per?: Per | null) => [
  "scan",
  "script",
  "add",
  ...(sha256 ? [`--sha256=${sha256}`] : []),
  ...(per ? [`--active=${per}`] : []),
  "--",
  name,
  file,
];

export const scriptTestArgs = (file: string, history: number) => ["scan", "script", "test", `--history=${history}`, "--", file];

export const scriptRemoveArgs = (name: string) => ["scan", "script", "remove", "--", name];

export const SCRIPT_LIST_ARGS = ["scan", "script", "list"];

/** The sha256 to pin an add to: the last test's, when it tested this same file. */
export const pinFor = (tested: { file: string; sha256: string } | null, file: string) => (tested && tested.file === file ? tested.sha256 : null);

/** A test's outcome, as a sentence. */
export function testNote(t: ScriptTest): string {
  const found = t.findings.length;
  const what = `History #${t.history}: ${found ? `${found} finding${found === 1 ? "" : "s"}` : "no findings"}`;
  return t.errors.length ? `${what}; the check failed: ${t.errors.map((e) => e.error).join("; ")}` : `${what}.`;
}

// ---------------- Active checks ----------------

/** A request of an active script's test: to be sent, or sent and how it ended. */
export interface TestRequest {
  method: string;
  target: string;
  /** A preview's: the request as it would be sent. */
  request?: string;
  status?: number;
  error?: string;
  history_id?: number | null;
}

/** What `scan script test --active` answers: no finding is saved, and nothing is sent without --send. */
export interface ActiveTest {
  history: number;
  sha256: string;
  /** The site its requests go to. */
  target: string;
  /** Whether requests were sent, rather than shown. */
  sent: boolean;
  units: number;
  requests: TestRequest[];
  findings: TestFinding[];
  problems: { error: string; count: number }[];
}

/** `scan script test --active`; without `send`, the requests are only shown. */
export const activeTestArgs = (file: string, history: number, per: Per, send: boolean) => [
  "scan",
  "script",
  "test",
  `--history=${history}`,
  `--active=${per}`,
  ...(send ? ["--send"] : []),
  "--",
  file,
];

/** What a test was of: its file, history row and what it runs once for. */
export interface TestedAs {
  file: string;
  history: number;
  per: Per;
}

/**
 * The last test, when it was of exactly this: only then may its requests be sent, as its
 * target says which site they go to. Null otherwise: preview it first.
 */
export function previewOf<T extends TestedAs>(last: T | null, now: { file: string; history: number | null; per: Per }): T | null {
  return last && last.file === now.file && last.history === now.history && last.per === now.per ? last : null;
}

/** What is asked before a test sends requests: title and text. `target` is the site they go to. */
export function sendConfirm(history: number, target: string): [string, string] {
  return [
    "Send this script's requests?",
    `This test sends real requests to ${target}, built from history #${history}: at most 100, inside the engagement scope, recorded in Traffic. Methods other than GET, HEAD, OPTIONS and POST aren't sent. No finding is saved.`,
  ];
}

/** An active test's outcome, as a sentence. */
export function activeTestNote(t: ActiveTest): string {
  const n = t.requests.filter((r) => !t.sent || r.status !== undefined).length;
  const requests = `${n} request${n === 1 ? "" : "s"}`;
  const found = t.findings.length;
  const what =
    t.units === 0
      ? "nothing to run on: the request has no insertion point"
      : t.sent
        ? `${requests} answered by ${t.target}, ${found ? `${found} finding${found === 1 ? "" : "s"}` : "no findings"}`
        : `nothing was sent; it would first send ${requests} to ${t.target}`;
  const text = `History #${t.history}: ${what}`;
  return t.problems.length ? `${text}; problems: ${t.problems.map((p) => p.error).join("; ")}` : `${text}.`;
}

/** One request of a test, on a line. */
export function testRequestLine(r: TestRequest): string {
  const outcome = r.status !== undefined ? ` → ${r.status}${r.history_id ? ` (history #${r.history_id})` : ""}` : r.error ? ` → not answered (${r.error})` : "";
  return `${r.method} ${r.target}${outcome}`;
}

/** Why an active script check wouldn't run in a scan that names it, or null. */
export const cantRun = (s: ScriptCheck): string | null => s.problem ?? (s.enabled ? null : "switched off in Rules › Active");

/** A list of names with one put in or taken out. */
export const withName = (names: string[], name: string, on: boolean) => (on ? [...new Set([...names, name])] : names.filter((n) => n !== name));

/** The names a scan or a policy has that no active script check has any more. */
export const goneNames = (names: string[], scripts: ScriptCheck[]) => names.filter((n) => !ofKind(scripts, "active").some((s) => s.name === n));

/**
 * The `scan active` flag for the ticked script checks. A picked policy brings its own
 * (`policys`): they aren't repeated while they are the ones ticked, and ticking none of them
 * has to be said.
 */
export function scanScriptArgs(ticked: string[], policys: string[]): string[] {
  const same = ticked.length === policys.length && ticked.every((n) => policys.includes(n));
  if (same) return [];
  return [`--scripts=${ticked.length ? ticked.join(",") : "none"}`];
}

/** What a script check did in a finished scan (`scripts` of its result). */
export interface ScriptRun {
  name: string;
  status: "completed" | "incomplete" | "skipped";
  reason?: string;
  units: number;
  units_done: number;
  requests: number;
  findings: number;
  problems: { error: string; count: number }[];
  covered: boolean;
}

/** A finished scan's script checks, as facts to show. */
export function scriptFacts(r: { scripts?: ScriptRun[] }): [string, string][] {
  return (r.scripts ?? []).map((s): [string, string] => {
    if (s.status === "skipped") return [`Script ${s.name}`, `skipped: ${s.reason ?? "it couldn't run"}`];
    const did = `${s.status}: ${s.units_done}/${s.units} units, ${s.requests} requests, ${s.findings} findings`;
    const problems = s.problems.map((p) => (p.count > 1 ? `${p.error} (${p.count} times)` : p.error));
    const notCovered = s.covered ? [] : ["its earlier findings aren't taken as gone"];
    return [`Script ${s.name}`, [did, ...problems, ...notCovered].join("; ")];
  });
}
