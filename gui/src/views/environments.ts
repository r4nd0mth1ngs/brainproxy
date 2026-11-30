// Environments: named sets of variables that stand for {{name}} in a request (the CLI's
// `send` and `fuzz run` with --environment) and in match-and-replace rules (`environment use`).
// The CLI replaces them. This is what the app shows beforehand (which names will be replaced and
// which won't) and the commands that change them. A secret's value never comes back from the CLI.

/** A variable as `environment list` shows it. */
export interface Variable {
  name: string;
  secret: boolean;
  /** An ordinary variable's value. */
  value?: string;
  /** A secret kept in the project file; otherwise it is read from `env`. */
  stored?: boolean;
  env?: string;
  /** The only origins a secret is sent to, and the only header it goes in (null: anywhere). */
  origins?: string[];
  header?: string | null;
  /** Why a secret can't be used now. */
  problem?: string;
}

export interface Environment {
  name: string;
  /** Match-and-replace rules use it. */
  in_use: boolean;
  /** Who changed it last: gui, cli or mcp. */
  origin: string | null;
  updated: string;
  variables: Variable[];
}

/** `environment list`. */
export interface Environments {
  environments: Environment[];
  in_use: string | null;
}

export const find = (all: Environments | null, name: string): Environment | undefined => all?.environments.find((e) => e.name === name);

/** How an environment is listed: one an agent changed last says so. */
export const environmentLabel = (e: Environment) => (e.origin === "mcp" ? `${e.name} (changed by an agent)` : e.name);

// What the CLI replaces (crates/core/src/environment.rs): {{name}} with no spaces, and
// {{{{name}}}}, which sends {{name}}. The longer form is tried first at each place.
const NAME = "[A-Za-z_][A-Za-z0-9_.-]{0,63}";
const tokens = () => new RegExp(`\\{\\{\\{\\{(${NAME})\\}\\}\\}\\}|\\{\\{(${NAME})\\}\\}`, "g");

/** The names in double braces in `text`, each once, in order. */
export function namesIn(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(tokens())) if (m[2]) out.add(m[2]);
  return [...out];
}

/**
 * Splits `text` into what auto URL-encode may change and the names it mustn't: an encoded
 * `%7B%7Bname%7D%7D` is no variable. Only the environment's own names are kept, so any other
 * braces (a payload) are encoded as they are without an environment. While it isn't known what
 * it holds, every name is kept.
 */
export function splitVariables(text: string, environment: Environment | undefined): { text: string; keep: boolean }[] {
  const out: { text: string; keep: boolean }[] = [];
  let at = 0;
  for (const m of text.matchAll(tokens())) {
    const name = m[1] ?? m[2];
    if (environment && !environment.variables.some((v) => v.name === name)) continue;
    out.push({ text: text.slice(at, m.index), keep: false }, { text: m[0], keep: true });
    at = m.index + m[0].length;
  }
  out.push({ text: text.slice(at), keep: false });
  return out.filter((p) => p.text);
}

/** What an environment does to a request: the names it has, the ones it doesn't, and what is wrong. */
export interface Preview {
  used: string[];
  undefined: string[];
  problems: string[];
}

/**
 * What the variables in `texts` (the request, its target) become. With `marker`, `texts` are a
 * fuzz template: each part outside and inside its positions is on its own, and a secret can't be
 * inside one. `target` is where it goes, for the secrets that go only to some origins.
 */
export function preview(environment: Environment, texts: string[], target: string, marker?: string): Preview {
  const out: Preview = { used: [], undefined: [], problems: [] };
  const add = (list: string[], v: string) => void (list.includes(v) || list.push(v));
  const origin = originOf(target);
  for (const text of texts) {
    (marker ? text.split(marker) : [text]).forEach((part, i) => {
      for (const name of namesIn(part)) {
        const v = environment.variables.find((x) => x.name === name);
        if (!v) {
          add(out.undefined, name);
          continue;
        }
        add(out.used, name);
        if (!v.secret) continue;
        if (v.problem) add(out.problems, `${name}: ${v.problem}`);
        else if (origin && v.origins && !v.origins.includes(origin)) add(out.problems, `${name} is sent only to ${v.origins.join(", ")}`);
        if (marker && i % 2 === 1) add(out.problems, `${name} is a secret, so it can't be inside a payload position`);
      }
    });
  }
  return out;
}

/** `scheme://host[:port]` of a target, or null when it isn't a URL yet (a variable names its host). */
function originOf(target: string): string | null {
  try {
    return namesIn(target).length ? null : new URL(target).origin;
  } catch {
    return null;
  }
}

/** What the picker says of the chosen environment and the request. */
export interface Note {
  text: string;
  title?: string;
  warn: boolean;
}

export function previewNote(all: Environments | null, name: string, texts: string[], target: string, marker?: string): Note | null {
  if (!name || !all) return null;
  const environment = find(all, name);
  if (!environment) return { text: `There is no environment ${name}`, title: "It was renamed or removed: choose another, or none.", warn: true };
  const p = preview(environment, texts, target, marker);
  if (p.problems.length) return { text: p.problems[0], title: p.problems.join("\n"), warn: true };
  if (p.undefined.length) {
    const names = p.undefined.map((n) => `{{${n}}}`).join(", ");
    return { text: `Not in ${name}, sent as typed: ${names}`, title: `${name} has no variable with ${p.undefined.length === 1 ? "this name" : "these names"}, so it is left as it is.`, warn: true };
  }
  if (!p.used.length) return { text: "No variables in this request", title: "Write {{name}} for a variable. {{{{name}}}} sends {{name}} itself.", warn: false };
  return { text: `Replaces ${p.used.map((n) => `{{${n}}}`).join(", ")}`, title: p.used.join("\n"), warn: false };
}

/** The undefined names of a rule, as `rules list` gives them, for its row. */
export interface RuleUndefined {
  id: number;
  names: string[];
}

export function undefinedNote(id: number, all: RuleUndefined[], environment: string | null): string | null {
  const names = all.find((u) => u.id === id)?.names ?? [];
  return names.length ? `${names.map((n) => `{{${n}}}`).join(", ")} not in ${environment}, written as typed` : null;
}

/** What the rules' environment is, and what that means for the rule being written. */
export function rulesNote(all: Environments | null, replace: string): Note | null {
  if (!all) return null;
  const names = namesIn(replace);
  if (!all.in_use) {
    return names.length
      ? { text: `No environment in use: ${names.map((n) => `{{${n}}}`).join(", ")} written as typed`, warn: true }
      : { text: "{{name}} in a replacement is written as typed", warn: false };
  }
  const environment = find(all, all.in_use);
  if (!environment) return null;
  const p = preview(environment, [replace], "");
  if (p.problems.length) return { text: `${p.problems[0]}: the rule isn't applied`, title: p.problems.join("\n"), warn: true };
  if (p.undefined.length) return { text: `Not in ${all.in_use}, written as typed: ${p.undefined.map((n) => `{{${n}}}`).join(", ")}`, warn: true };
  return { text: "A running proxy takes a change up within a second. Replay and the Fuzzer use their own environment, when they have one, for their rules too.", warn: false };
}

/** Why a name can't be an environment's; null when it can. */
export function environmentNameProblem(name: string, all: Environments | null): string | null {
  const n = name.trim();
  if (!n) return "Give it a name.";
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(n)) return "A name has up to 64 letters, digits, _, - and ., and starts with a letter or a digit.";
  return find(all, n) ? `There is an environment ${n} already.` : null;
}

/** A variable being added or changed. */
export interface VariableDraft {
  name: string;
  kind: "value" | "env" | "stored";
  value: string;
  /** The environment variable a secret is read from. */
  env: string;
  /** A stored secret's new value. Empty for one already stored: it is kept. */
  secret: string;
  /** Origins a secret may be sent to, separated by spaces, commas or line breaks. */
  origins: string;
  header: string;
  /** The variable is a stored secret already, so its value can be left as it is. */
  kept: boolean;
}

export const NEW_VARIABLE: VariableDraft = { name: "", kind: "value", value: "", env: "", secret: "", origins: "", header: "", kept: false };

/** A variable as it is edited. A secret's value isn't known here, and isn't needed to keep it. */
export function draftFrom(v: Variable): VariableDraft {
  if (!v.secret) return { ...NEW_VARIABLE, name: v.name, value: v.value ?? "" };
  return { ...NEW_VARIABLE, name: v.name, kind: v.stored ? "stored" : "env", env: v.env ?? "", origins: (v.origins ?? []).join(" "), header: v.header ?? "", kept: !!v.stored };
}

const list = (s: string) => s.split(/[\s,]+/).filter(Boolean);

/** Why the variable can't be saved; null when it can. The CLI checks the rest. */
export function variableProblem(d: VariableDraft): string | null {
  const name = d.name.trim();
  if (!new RegExp(`^${NAME}$`).test(name)) return "A variable's name has up to 64 letters, digits, _, - and ., and starts with a letter or _.";
  if (d.kind === "value") return null;
  if (d.kind === "env" && !d.env.trim()) return "Name the environment variable the secret is read from.";
  if (d.kind === "stored" && !d.secret && !d.kept) return "Give the secret's value.";
  return list(d.origins).length ? null : "Give the origins the secret may be sent to, such as https://app.example.com.";
}

/** Carries a secret's value to `environment set`, which stores it: never on the command line. */
export const VALUE_ENV = "BRAINPROXY_SECRET_VARIABLE";

/** `environment set`, and the environment a new stored value is passed in. */
export function setArgs(environment: string, d: VariableDraft): { args: string[]; env?: Record<string, string> } {
  const set = ["environment", "set"];
  // After --, so no name or value is read as a flag.
  const names = ["--", environment, d.name.trim()];
  if (d.kind === "value") return { args: [...set, ...names, d.value] };
  const where = [...list(d.origins).map((o) => `--origin=${o}`), ...(d.header.trim() ? [`--header=${d.header.trim()}`] : [])];
  if (d.kind === "env") return { args: [...set, `--secret-env=${d.env.trim()}`, ...where, ...names] };
  if (!d.secret) return { args: [...set, ...where, ...names] };
  return { args: [...set, `--secret-env=${VALUE_ENV}`, "--store-secret", ...where, ...names], env: { [VALUE_ENV]: d.secret } };
}

/** What a variable's row shows in place of its value: for a secret, never the value. */
export function describeValue(v: Variable): string {
  if (!v.secret) return v.value || "(empty)";
  const from = v.stored ? "stored in the project" : `from ${v.env}`;
  return `•••••• ${from}, to ${(v.origins ?? []).join(", ")}${v.header ? ` in ${v.header}` : ""}`;
}

/** The question asked before an environment is removed. */
export function removeQuestion(e: Environment): string {
  const n = e.variables.length;
  const rules = e.in_use ? " Match-and-replace rules use it: they will write {{names}} as typed." : "";
  const secrets = e.variables.some((v) => v.secret) ? " Requests in history that hold its secrets' placeholders can't be sent again." : "";
  return `Remove ${e.name} and its ${n === 1 ? "variable" : `${n} variables`}?${rules}${secrets}`;
}
