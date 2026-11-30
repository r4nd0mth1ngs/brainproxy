import { test } from "node:test";
import assert from "node:assert/strict";
import {
  activeTestArgs,
  activeTestNote,
  cantRun,
  goneNames,
  historyId,
  maxRiskLabel,
  ofKind,
  passiveNote,
  pinFor,
  previewOf,
  scanScriptArgs,
  scriptAddArgs,
  scriptErrorNote,
  scriptFacts,
  scriptNameProblem,
  scriptRemoveArgs,
  scriptTestArgs,
  sendConfirm,
  testNote,
  testRequestLine,
  withName,
  type ActiveTest,
  type Kind,
  type Per,
  type ScriptCheck,
  type ScriptRun,
} from "./scriptChecks.ts";

test("a passive scan with no script failures says its counts", () => {
  assert.deepEqual(passiveNote({ scanned: 3, new_findings: 1 }), { text: "Passive scan: 3 captures, 1 new findings", error: false });
  assert.equal(passiveNote({ scanned: 0, new_findings: 0, script_errors: [] }).error, false);
});

test("a script check that failed or didn't run is said, as an error", () => {
  const threw = { script: "debug", error: "Error: boom", history_id: 12, count: 1 };
  const often = { script: "debug", error: "it ran past the time limit of 2 s", history_id: 4, count: 30 };
  const stale = { script: "old", error: "script file /x/old.js changed since it was named here; read it and name it again", history_id: 0, count: 1 };
  assert.equal(scriptErrorNote(threw), "Script check debug failed on history #12: Error: boom");
  assert.equal(scriptErrorNote(often), "Script check debug failed on 30 exchanges, first history #4: it ran past the time limit of 2 s");
  assert.match(scriptErrorNote(stale), /^Script check old didn't run: script file \/x\/old\.js changed/);
  const note = passiveNote({ scanned: 40, new_findings: 2, script_errors: [threw, stale] });
  assert.equal(note.error, true);
  assert.match(note.text, /^Passive scan: 40 captures, 2 new findings\. Script check debug failed on history #12: Error: boom\. Script check old didn't run/);
});

test("a script check's risk isn't known before it runs", () => {
  assert.equal(maxRiskLabel("high"), "high");
  assert.equal(maxRiskLabel(null), "set by the script");
  assert.equal(maxRiskLabel(undefined), "set by the script");
});

test("script check names follow the CLI's rule", () => {
  assert.equal(scriptNameProblem("csp.v2_x-1"), null);
  assert.equal(scriptNameProblem(""), "Name it");
  assert.match(scriptNameProblem("bad name")!, /letters, digits/);
  assert.match(scriptNameProblem("é")!, /letters, digits/);
  assert.match(scriptNameProblem("a".repeat(41))!, /40/);
  assert.equal(scriptNameProblem("a".repeat(40)), null);
});

test("historyId takes a positive id, with or without #", () => {
  assert.equal(historyId(" 12 "), 12);
  assert.equal(historyId("#7"), 7);
  assert.equal(historyId("0"), null);
  assert.equal(historyId("1.5"), null);
  assert.equal(historyId("-3"), null);
  assert.equal(historyId(""), null);
  assert.equal(historyId("999999999999999"), 999999999999999);
  assert.equal(historyId("9999999999999999"), null);
});

test("script commands put names and files after --, so a leading dash isn't a flag", () => {
  assert.deepEqual(scriptAddArgs("-x", "/a/c.js"), ["scan", "script", "add", "--", "-x", "/a/c.js"]);
  assert.deepEqual(scriptAddArgs("csp", "/a/c.js", "ab12"), ["scan", "script", "add", "--sha256=ab12", "--", "csp", "/a/c.js"]);
  assert.deepEqual(scriptTestArgs("-c.js", 4), ["scan", "script", "test", "--history=4", "--", "-c.js"]);
  assert.deepEqual(scriptRemoveArgs("csp"), ["scan", "script", "remove", "--", "csp"]);
});

test("an add is pinned to the tested text only for the file that was tested", () => {
  assert.equal(pinFor(null, "/a.js"), null);
  assert.equal(pinFor({ file: "/a.js", sha256: "ab" }, "/a.js"), "ab");
  assert.equal(pinFor({ file: "/a.js", sha256: "ab" }, "/b.js"), null);
});

test("testNote counts findings and says a failure", () => {
  assert.equal(testNote({ history: 3, sha256: "", findings: [], errors: [] }), "History #3: no findings.");
  const f = { alert_ref: "script:test:x", name: "X", risk: "low", confidence: "medium", param: "", evidence: "" };
  assert.equal(testNote({ history: 3, sha256: "", findings: [f, f], errors: [] }), "History #3: 2 findings.");
  assert.equal(
    testNote({ history: 3, sha256: "", findings: [], errors: [{ script: "test", error: "Error: boom", history_id: 3, count: 1 }] }),
    "History #3: no findings; the check failed: Error: boom",
  );
});

test("a CLI that doesn't say a script check's kind has only passive ones", () => {
  const s = (name: string, kind?: Kind): ScriptCheck => ({ name, file: "/a.js", sha256: "ab", id: name, enabled: true, kind });
  const all = [s("old"), s("seen", "passive"), s("sqli", "active")];
  assert.deepEqual(ofKind(all, "passive").map((x) => x.name), ["old", "seen"]);
  assert.deepEqual(ofKind(all, "active").map((x) => x.name), ["sqli"]);
  assert.deepEqual(goneNames(["sqli", "seen", "x"], all), ["seen", "x"]);
});

test("an active script is added with what it runs once for", () => {
  assert.deepEqual(scriptAddArgs("sqli", "/a.js", "ab", "param"), ["scan", "script", "add", "--sha256=ab", "--active=param", "--", "sqli", "/a.js"]);
  assert.deepEqual(scriptAddArgs("seen", "/a.js", null, null), ["scan", "script", "add", "--", "seen", "/a.js"]);
});

test("an active test sends only when asked to", () => {
  assert.deepEqual(activeTestArgs("-a.js", 4, "page", false), ["scan", "script", "test", "--history=4", "--active=page", "--", "-a.js"]);
  assert.deepEqual(activeTestArgs("/a.js", 4, "host", true), ["scan", "script", "test", "--history=4", "--active=host", "--send", "--", "/a.js"]);
});

const activeTest: ActiveTest = { history: 4, sha256: "ab", target: "http://a.test", sent: false, units: 1, requests: [{ method: "GET", target: "/x" }], findings: [], problems: [] };

test("what a test sent, and where, is said before and after", () => {
  assert.match(sendConfirm(4, activeTest.target)[1], /sends real requests to http:\/\/a\.test, .* recorded in Traffic/);
  assert.equal(activeTestNote(activeTest), "History #4: nothing was sent; it would first send 1 request to http://a.test.");
  const sent = { ...activeTest, sent: true, requests: [{ method: "GET", target: "/x", status: 200, history_id: 9 }, { method: "PUT", target: "/x", error: "invalid_input" }] };
  assert.equal(activeTestNote(sent), "History #4: 1 request answered by http://a.test, no findings.");
  assert.match(activeTestNote({ ...sent, problems: [{ error: "not sent", count: 1 }] }), /no findings; problems: not sent$/);
  assert.match(activeTestNote({ ...activeTest, units: 0, requests: [] }), /no insertion point\.$/);
  assert.deepEqual(sent.requests.map(testRequestLine), ["GET /x → 200 (history #9)", "PUT /x → not answered (invalid_input)"]);
  assert.equal(testRequestLine(activeTest.requests[0]), "GET /x");
});

test("requests are sent only for exactly what was previewed, so their site is known", () => {
  const last = { file: "/a.js", history: 4, per: "param" as Per, target: "http://a.test" };
  assert.equal(previewOf(last, { file: "/a.js", history: 4, per: "param" }), last);
  assert.equal(previewOf(null, { file: "/a.js", history: 4, per: "param" }), null);
  assert.equal(previewOf(last, { file: "/b.js", history: 4, per: "param" }), null);
  assert.equal(previewOf(last, { file: "/a.js", history: 5, per: "param" }), null);
  assert.equal(previewOf(last, { file: "/a.js", history: null, per: "param" }), null);
  assert.equal(previewOf(last, { file: "/a.js", history: 4, per: "page" }), null);
});

test("a script check that can't run says why", () => {
  const s: ScriptCheck = { name: "a", file: "/a.js", sha256: "ab", id: "active-script:a", enabled: true, kind: "active" };
  assert.equal(cantRun(s), null);
  assert.match(cantRun({ ...s, enabled: false })!, /switched off/);
  assert.equal(cantRun({ ...s, enabled: false, problem: "it changed" }), "it changed");
});

test("a scan names its script checks only where they differ from its policy's", () => {
  assert.deepEqual(scanScriptArgs([], []), []);
  assert.deepEqual(scanScriptArgs(["a", "b"], []), ["--scripts=a,b"]);
  assert.deepEqual(scanScriptArgs(["b", "a"], ["a", "b"]), []);
  assert.deepEqual(scanScriptArgs(["a"], ["a", "b"]), ["--scripts=a"]);
  assert.deepEqual(scanScriptArgs([], ["a"]), ["--scripts=none"]);
  assert.deepEqual(withName(["a"], "b", true), ["a", "b"]);
  assert.deepEqual(withName(["a"], "a", true), ["a"]);
  assert.deepEqual(withName(["a", "b"], "a", false), ["b"]);
});

test("a finished scan says what each script check did", () => {
  const ran: ScriptRun = { name: "sqli", status: "completed", units: 3, units_done: 3, requests: 6, findings: 1, problems: [], covered: true };
  const failed: ScriptRun = { ...ran, name: "bad", status: "incomplete", units_done: 1, problems: [{ error: "Error: no", count: 2 }, { error: "late", count: 1 }], covered: false };
  const skipped: ScriptRun = { ...ran, name: "off", status: "skipped", reason: "it is switched off", covered: false };
  assert.deepEqual(scriptFacts({}), []);
  assert.deepEqual(scriptFacts({ scripts: [ran, failed, skipped] }), [
    ["Script sqli", "completed: 3/3 units, 6 requests, 1 findings"],
    ["Script bad", "incomplete: 1/3 units, 6 requests, 1 findings; Error: no (2 times); late; its earlier findings aren't taken as gone"],
    ["Script off", "skipped: it is switched off"],
  ]);
});
