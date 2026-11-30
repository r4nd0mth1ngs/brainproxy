import { test } from "node:test";
import assert from "node:assert/strict";
import {
  describeValue,
  dialogChoices,
  emptyHostProblem,
  draftFrom,
  environmentLabel,
  environmentNameProblem,
  namesIn,
  NEW_VARIABLE,
  preview,
  previewNote,
  removeQuestion,
  rulesNote,
  setArgs,
  shownEnvironment,
  firstVariable,
  groupTargetProblem,
  splitVariables,
  targetToSend,
  VALUE_ENV,
  variableProblem,
  nextLatest,
  type Environment,
  type Environments,
  type Variable,
} from "./environments.ts";

const token: Variable = { name: "token", secret: true, stored: false, env: "API_TOKEN", origins: ["https://app.test"], header: "Authorization" };
const kept: Variable = { name: "kept", secret: true, stored: true, origins: ["https://a.test", "https://b.test:8443"], header: null };
const broken: Variable = { ...token, name: "broken", problem: "environment variable API_TOKEN is not set" };
const staging: Environment = {
  name: "staging",
  in_use: true,
  origin: "gui",
  updated: "2026-11-30T10:00:00.000Z",
  variables: [{ name: "user", secret: false, value: "alice" }, { name: "empty", secret: false, value: "" }, token, kept, broken],
};
const all: Environments = { environments: [staging], in_use: "staging" };

test("names are found as the CLI finds them", () => {
  assert.deepEqual(namesIn("{{a}}{{b.c-d_2}}{{a}} {{{e}}}"), ["a", "b.c-d_2", "e"]);
  for (const none of ["", "{{7*7}}", "{{ a }}", "{{a", "{{1a}}", "{{a b}}", "${a}", "{{{{a}}}}", "{{é}}", `{{${"a".repeat(65)}}}`]) assert.deepEqual(namesIn(none), [], none);
  // Five braces are one, then the four that mean {{a}} itself; three close one around a name.
  assert.deepEqual(namesIn("{{{{{a}}}}}"), []);
  assert.deepEqual(namesIn("{{{{a}}"), ["a"]);
});

test("auto URL-encode keeps every name, and encodes one to be sent as itself", () => {
  const text = "/{{user}}?q={{7*7}}&c={{config}}&l={{{{user}}}}";
  assert.deepEqual(splitVariables(text).filter((p) => p.keep).map((p) => p.text), ["{{user}}", "{{config}}"]);
  assert.equal(splitVariables(text).map((p) => p.text).join(""), "/{{user}}?q={{7*7}}&c={{config}}&l={{user}}");
  assert.deepEqual(splitVariables("{{{{user}}}}"), [{ text: "{{user}}", keep: false }]);
  assert.deepEqual(splitVariables(""), []);
  assert.deepEqual([firstVariable("{{7*7}} {{{{a}}}} {{b}}"), firstVariable("{{7*7}}")], ["{{{{a}}}}", undefined]);
});

test("a target that starts with a variable gets no scheme, as its value may have one", () => {
  assert.equal(targetToSend(" {{base}} ", "staging"), "{{base}}");
  assert.equal(targetToSend("{{host}}:8080", "staging"), "{{host}}:8080");
  // With no environment, and for anything else, as it always was.
  assert.equal(targetToSend("{{base}}", ""), "https://{{base}}");
  for (const e of ["", "staging"]) assert.deepEqual(["a.test:80", "http://{{host}}", "api.{{host}}", ""].map((t) => targetToSend(t, e)), ["http://a.test:80", "http://{{host}}", "https://api.{{host}}", ""]);
});

test("an empty Host isn't filled in from a variable that may be a whole URL", () => {
  const blank = "GET /?q=§1§ HTTP/1.1\nHost: \nAccept: */*\n\n";
  assert.ok(emptyHostProblem(blank, "{{base}}"));
  assert.ok(emptyHostProblem(blank.replace(/\n/g, "\r\n"), " {{host}}:8080"));
  // A URL after the variable says nothing of what the variable is.
  assert.ok(emptyHostProblem(blank, "{{base}}/fetch?next=https://a.test"));
  // Known, or given, or nothing to fill in.
  for (const target of ["https://{{host}}", "a.test", "https://a.test", "api.{{host}}"]) assert.equal(emptyHostProblem(blank, target), null, target);
  assert.equal(emptyHostProblem(blank.replace("Host: ", "Host: {{host}}"), "{{base}}"), null);
  assert.equal(emptyHostProblem("GET / HTTP/1.1\n\nHost: \n", "{{base}}"), null);
});

test("tabs sent together with a variable in a target need the same one", () => {
  assert.equal(groupTargetProblem(["{{a}}", "{{a}}"]), null);
  assert.equal(groupTargetProblem(["https://a.test", "https://b.test"]), null);
  for (const targets of [["{{a}}", "{{b}}"], ["https://a.test", "{{a}}"], ["{{a}}", "{{a}}/"]]) assert.ok(groupTargetProblem(targets), targets.join());
});

test("a preview says what is replaced, what isn't and what is wrong", () => {
  const p = preview(staging, ["GET /{{user}} HTTP/1.1\nAuthorization: {{token}}\n\n{{user}}{{config}}{{7*7}}", "https://{{host}}"], "https://app.test/x");
  assert.deepEqual(p, { used: ["user", "token"], undefined: ["config", "host"], problems: [] });
  assert.deepEqual(preview(staging, ["{{token}}"], "https://other.test").problems, ["token is sent only to https://app.test"]);
  assert.deepEqual(preview(staging, ["{{kept}}"], "https://b.test:8443/a").problems, []);
  assert.deepEqual(preview(staging, ["{{broken}}"], "https://other.test").problems, ["broken: environment variable API_TOKEN is not set"]);
  // Where it goes isn't known until the target is, or its variables are replaced.
  for (const target of ["", "https://{{host}}", "nonsense"]) assert.deepEqual(preview(staging, ["{{token}}"], target).problems, [], target);
});

test("a fuzz template is read position by position", () => {
  assert.deepEqual(preview(staging, ["{{§user§}} {{user}}§{{empty}}§"], "", "§"), { used: ["user", "empty"], undefined: [], problems: [] });
  assert.deepEqual(preview(staging, ["§{{kept}}§"], "", "§").problems, ["kept is a secret, so it can't be inside a payload position"]);
  assert.deepEqual(preview(staging, ["§x§{{kept}}§y§"], "", "§").problems, []);
});

test("the picker's note is about what will be sent", () => {
  const note = (text: string, name = "staging") => previewNote(all, name, [text], "https://app.test");
  assert.equal(note("{{user}}", ""), null);
  assert.equal(previewNote(null, "staging", ["{{user}}"], ""), null);
  assert.deepEqual(note("{{user}} {{token}}"), { text: "Replaces {{user}}, {{token}}", title: "user\ntoken", warn: false });
  assert.equal(note("{{7*7}}")?.text, "No variables in this request");
  const missing = note("{{user}}{{tokn}}");
  assert.ok(missing?.warn && missing.text === "Not in staging, so it won't be sent: {{tokn}}" && missing.title?.includes("{{{{tokn}}}}"));
  assert.ok(note("{{broken}}{{tokn}}")?.text.startsWith("broken: environment variable"));
  const gone = note("{{user}}", "qa");
  assert.ok(gone?.warn && gone.text === "There is no environment qa");
});

test("rules say which environment they use and what they don't find in it", () => {
  assert.equal(rulesNote(null, "{{user}}"), null);
  const none = { ...all, in_use: null };
  assert.deepEqual(rulesNote(none, "{{user}}"), { text: "No environment in use: {{user}} written as typed", warn: true });
  assert.equal(rulesNote(none, "x")?.warn, false);
  assert.equal(rulesNote(all, "{{user}}")?.warn, false);
  assert.equal(rulesNote(all, "{{nope}}")?.text, "Not in staging, so the rule isn't applied: {{nope}}");
  assert.ok(rulesNote(all, "{{broken}}")?.text.endsWith("the rule isn't applied"));
});

test("names are checked as the CLI checks them", () => {
  for (const ok of ["qa", "1", "a.b-c_d", "x".repeat(64)]) assert.equal(environmentNameProblem(ok, all), null, ok);
  for (const bad of ["", " ", "-a", "a b", "a:b", "é", "x".repeat(65)]) assert.ok(environmentNameProblem(bad, all), bad);
  assert.equal(environmentNameProblem("staging", all), "There is an environment staging already.");
  for (const ok of ["a", "_a", "a.b-c_1"]) assert.equal(variableProblem({ ...NEW_VARIABLE, name: ok }), null, ok);
  for (const bad of ["", "1a", "a b", "-a", "a}}", "x".repeat(65)]) assert.ok(variableProblem({ ...NEW_VARIABLE, name: bad }), bad);
});

test("the dialog shows the one chosen, or nothing once it is gone", () => {
  const first = { ...staging, name: "a" };
  const two = { environments: [first, staging], in_use: null };
  assert.equal(shownEnvironment(two, "", null)?.name, "a");
  assert.equal(shownEnvironment(two, "staging", null), staging);
  // Never another in its place, as an edit of it may be open.
  assert.equal(shownEnvironment(two, "gone", null), undefined);
  assert.equal(shownEnvironment(null, "", null), undefined);
  // Just made or renamed: what the change answered, until the list has it.
  const made = { ...staging, name: "made" };
  const latest = { environment: made, missed: 0 };
  assert.equal(shownEnvironment(two, "made", latest), made);
  assert.equal(shownEnvironment(two, "", latest)?.name, "a");
  assert.equal(shownEnvironment(two, "staging", { environment: { ...staging, variables: [] }, missed: 0 }), staging);
  // Until the list has it, or two lists didn't (it went elsewhere meanwhile).
  assert.equal(nextLatest(latest, { environments: [made], in_use: null }), null);
  assert.deepEqual(nextLatest(latest, two), { environment: made, missed: 1 });
  assert.equal(nextLatest({ environment: made, missed: 1 }, two), null);
  assert.equal(nextLatest(latest, null), latest);
  assert.equal(nextLatest(null, two), null);
});

test("a secret needs a source and somewhere to go", () => {
  const env = { ...NEW_VARIABLE, name: "t", kind: "env" as const, env: "API_TOKEN", origins: "https://a.test" };
  assert.equal(variableProblem(env), null);
  assert.ok(variableProblem({ ...env, env: " " })?.includes("environment variable"));
  assert.ok(variableProblem({ ...env, origins: " , " })?.includes("origins"));
  const stored = { ...env, kind: "stored" as const, env: "" };
  assert.ok(variableProblem(stored)?.includes("value"));
  assert.equal(variableProblem({ ...stored, secret: "s" }), null);
  assert.equal(variableProblem({ ...stored, kept: "t" }), null);
  // Under another name there is no value to keep.
  assert.ok(variableProblem({ ...stored, name: "u", kept: "t" })?.includes("only t's is kept"));
  assert.equal(variableProblem({ ...stored, name: "u", secret: "s", kept: "t" }), null);
});

test("a secret's value is passed in the environment, never as an argument", () => {
  const d = { ...NEW_VARIABLE, name: " t ", kind: "stored" as const, secret: "hunter2 ", origins: "https://a.test, https://b.test\nhttps://c.test", header: " X-Key " };
  const where = ["--origin=https://a.test", "--origin=https://b.test", "--origin=https://c.test", "--header=X-Key"];
  const { args, env } = setArgs("staging", d);
  assert.deepEqual(args, ["environment", "set", `--secret-env=${VALUE_ENV}`, "--store-secret", ...where, "--", "staging", "t"]);
  assert.deepEqual(env, { [VALUE_ENV]: "hunter2 " });
  assert.ok(!args.join(" ").includes("hunter2"));
  // Left empty, the stored value stays and only where it goes changes.
  assert.deepEqual(setArgs("staging", { ...d, secret: "", kept: "t" }), { args: ["environment", "set", ...where, "--", "staging", "t"] });
  assert.deepEqual(setArgs("staging", { ...d, kind: "env", env: " API " }), { args: ["environment", "set", "--secret-env=API", ...where, "--", "staging", "t"] });
  // A value is as typed, whatever it looks like; one typed before the kind was changed isn't sent.
  assert.deepEqual(setArgs("staging", { ...d, kind: "value", value: "--none " }), { args: ["environment", "set", "--", "staging", "t", "--none "] });
});

test("a secret is shown and edited without its value", () => {
  assert.equal(describeValue(staging.variables[0]), "alice");
  assert.equal(describeValue(staging.variables[1]), "(empty)");
  assert.equal(describeValue(token), "•••••• from API_TOKEN, to https://app.test in Authorization");
  assert.equal(describeValue(kept), "•••••• stored in the project, to https://a.test, https://b.test:8443");
  assert.deepEqual(draftFrom(staging.variables[0]), { ...NEW_VARIABLE, name: "user", value: "alice" });
  assert.deepEqual(draftFrom(token), { ...NEW_VARIABLE, name: "token", kind: "env", env: "API_TOKEN", origins: "https://app.test", header: "Authorization" });
  const d = draftFrom(kept);
  assert.ok(d.kind === "stored" && d.kept === "kept" && d.secret === "" && variableProblem(d) === null);
});

test("what is listed and removed says who changed it and what goes with it", () => {
  assert.equal(environmentLabel(staging), "staging");
  assert.equal(environmentLabel({ ...staging, origin: "mcp" }), "staging (changed by an agent)");
  const q = removeQuestion(staging);
  assert.ok(q.startsWith("Remove staging and its 5 variables?") && q.includes("rules use it") && q.includes("can't be sent again"));
  assert.equal(removeQuestion({ ...staging, in_use: false, variables: [staging.variables[0]] }), "Remove staging and its variable?");
});

test("an environment that can't be read says so, and is never used", () => {
  const unread: Environment = { ...staging, variables: [], problem: 'environment "staging": its stored variables can\'t be read' };
  const broken = { environments: [unread], in_use: "staging" };
  assert.equal(environmentLabel(unread), "staging (can't be read)");
  const note = previewNote(broken, "staging", ["{{user}}"], "https://app.test");
  assert.ok(note?.warn && note.text === "staging can't be read, so nothing will be sent" && note.title === unread.problem);
  assert.ok(rulesNote(broken, "{{user}}")?.warn && rulesNote(broken, "{{{{user}}}}")?.warn);
  assert.equal(rulesNote(broken, "plain")?.warn, false);
  assert.ok(removeQuestion(unread).startsWith("Remove staging? Its variables can't be read") && !removeQuestion(unread).includes("0 variables"));
});

test("the dialog's picker lists the one shown before the list has it", () => {
  const made = { ...staging, name: "made" };
  assert.deepEqual(dialogChoices(all, made).map((e) => e.name), ["staging", "made"]);
  assert.deepEqual(dialogChoices(all, staging).map((e) => e.name), ["staging"]);
  assert.deepEqual(dialogChoices(all, undefined), all.environments);
  assert.deepEqual(dialogChoices(null, made), [made]);
});
