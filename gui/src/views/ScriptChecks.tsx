// Scans › Rules: the checks written as scripts (`scan script`), passive and active: add one,
// test a file on a history row, name a changed file again, remove one. Passive ones are
// switched on and off in the rules table (`scan enable|disable script:NAME`), active ones, which
// have scans send requests, in their list here. New scan and Policies pick active ones with
// ActiveScriptPicker. The arguments are in scriptChecks.ts.

import { useRef, useState } from "react";
import { inTauri, run } from "../api";
import { useApp } from "../store";
import { ask, confirm } from "../ui/Confirm";
import { useDialogFocus } from "../ui/dialogFocus";
import {
  activeTestArgs,
  activeTestNote,
  cantRun,
  goneNames,
  historyId,
  ofKind,
  PER_TEXT,
  pinFor,
  previewOf,
  scriptAddArgs,
  scriptNameProblem,
  scriptRemoveArgs,
  SCRIPT_LIST_ARGS,
  scriptTestArgs,
  sendConfirm,
  testNote,
  testRequestLine,
  withName,
  type ActiveTest,
  type Kind,
  type Per,
  type ScriptCheck,
  type ScriptTest,
  type TestFinding,
  type TestRequest,
  type TestedAs,
} from "./scriptChecks.ts";

/** A script file's path; null if cancelled. In a browser (the dev bridge) the path is typed. */
async function chooseScript(): Promise<string | null> {
  if (inTauri) {
    const dialog = await import("@tauri-apps/plugin-dialog");
    const p = await dialog.open({ filters: [{ name: "JavaScript", extensions: ["js", "mjs"] }], multiple: false });
    return typeof p === "string" ? p : null;
  }
  return (await ask("Script file", "Its full path on this computer.", "Choose", "Cancel"))?.trim() || null;
}

/** The script checks, each with its file, what stops it running, and Test… and Remove. */
export function ScriptChecks({ scripts, changed }: { scripts: ScriptCheck[]; changed: () => void }) {
  const app = useApp();
  const [editing, setEditing] = useState<ScriptCheck | null>(null);

  const remove = async (s: ScriptCheck) => {
    const kept =
      s.kind === "active"
        ? "Its findings are kept, and no scan runs it any more. The file itself is kept."
        : "Its findings stay until a rescan, which removes the ones nobody triaged. The file itself is kept.";
    if (!(await confirm(`Remove the script check ${s.name}?`, kept, "Remove", "Cancel"))) return;
    try {
      await run(scriptRemoveArgs(s.name));
      app.toast(`Removed the script check ${s.name}`);
    } catch (e: any) {
      app.toast(e.message, "error");
    }
    changed();
  };

  const toggle = async (s: ScriptCheck, on: boolean) => {
    try {
      await run(["scan", on ? "enable" : "disable", s.id]);
    } catch (e: any) {
      app.toast(e.message, "error");
    }
    changed();
  };

  return (
    <>
      {scripts.length > 0 && (
        <ul className="script-checks" aria-label="Script checks">
          {scripts.map((s) => (
            <li key={s.name}>
              {s.kind === "active" && (
                <input
                  type="checkbox"
                  checked={s.enabled}
                  aria-label={`${s.name} may run`}
                  title="Whether a scan that names this check may run it: yours, or an AI agent's through MCP"
                  onChange={(e) => toggle(s, e.target.checked)}
                />
              )}
              <b>{s.name}</b>
              {s.kind === "active" && (
                <span className="s4 small" title="Scans that name it send the requests it describes, inside the engagement scope">
                  sends requests for {s.scope ? PER_TEXT[s.scope] : "each target"}
                </span>
              )}
              <span className="mono small muted" title={`sha256 ${s.sha256}`}>
                {s.file}
              </span>
              {!s.enabled && <span className="muted small">off</span>}
              {s.problem && <span className="s5 small">Doesn't run: {s.problem}</span>}
              <span className="grow" />
              <button className="btn small" onClick={() => setEditing(s)} title="Run it on a history row, or name its file again after a change">
                Test…
              </button>
              <button className="btn small" onClick={() => remove(s)}>
                Remove
              </button>
            </li>
          ))}
        </ul>
      )}
      {editing && (
        <ScriptCheckDialog
          kind={editing.kind ?? "passive"}
          initial={editing}
          known={scripts.some((s) => s.name === editing.name)}
          close={() => setEditing(null)}
          saved={() => {
            setEditing(null);
            changed();
          }}
        />
      )}
    </>
  );
}

/** Opens the dialog to add a script check of one kind. */
export function AddScriptCheck({ kind, changed }: { kind: Kind; changed: () => void }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button
        className="btn"
        onClick={() => setOpen(true)}
        title={kind === "active" ? "Add an active check written in JavaScript: scans that name it send the requests it describes" : "Add a passive check written in JavaScript"}
      >
        {kind === "active" ? "Add active script…" : "Add script check…"}
      </button>
      {open && (
        <ScriptCheckDialog
          kind={kind}
          initial={{ name: "", file: "" }}
          known={false}
          close={() => setOpen(false)}
          saved={() => {
            setOpen(false);
            changed();
          }}
        />
      )}
    </>
  );
}

/**
 * The active script checks to run, ticked by name; `names` may hold some that are gone or can't
 * run, which say so and can be unticked. Nothing when there are none.
 */
export function ActiveScriptPicker({ scripts, names, pick }: { scripts: ScriptCheck[]; names: string[]; pick: (names: string[]) => void }) {
  const active = ofKind(scripts, "active");
  const gone = goneNames(names, scripts);
  if (!active.length && !gone.length) return null;
  return (
    <fieldset className="script-picker">
      <legend className="label">Script checks (each sends the requests it describes)</legend>
      {active.map((s) => {
        const why = cantRun(s);
        const on = names.includes(s.name);
        return (
          <label key={s.name} className={`check ${why ? "muted" : ""}`} title={why ? `Doesn't run: ${why}` : `${s.file}: runs for ${s.scope ? PER_TEXT[s.scope] : "each target"}`}>
            <input type="checkbox" checked={on} disabled={!!why && !on} onChange={(e) => pick(withName(names, s.name, e.target.checked))} /> {s.name}
            {why && <span className="small"> (doesn't run: {why})</span>}
          </label>
        );
      })}
      {gone.map((name) => (
        <label key={name} className="check muted">
          <input type="checkbox" checked onChange={() => pick(withName(names, name, false))} /> {name}
          <span className="small"> (no longer there: it is skipped)</span>
        </label>
      ))}
    </fieldset>
  );
}

/**
 * Name, file, and a test on a history row. `known`: it is an existing check (the name is fixed
 * and adding names its file again). Adding under a name already taken asks first. An active
 * check also says what it runs once for; testing it shows its first requests, and sends them
 * only after a confirmation.
 */
function ScriptCheckDialog(p: { kind: Kind; initial: { name: string; file: string; scope?: Per }; known: boolean; close: () => void; saved: () => void }) {
  const app = useApp();
  const [name, setName] = useState(p.initial.name);
  const [file, setFile] = useState(p.initial.file);
  const [row, setRow] = useState("");
  const active = p.kind === "active";
  const [per, setPer] = useState<Per>(p.initial.scope ?? "param");
  const [busy, setBusy] = useState(false);
  // The last test, of which file: an add of that file is pinned to the text tested.
  const [tested, setTested] = useState<{ file: string; sha256: string; note: string; findings: TestFinding[]; preview?: ActiveTest & TestedAs; requests: TestRequest[] } | null>(null);
  const [error, setError] = useState("");
  const box = useRef<HTMLFormElement>(null);
  useDialogFocus(box);

  const nameProblem = scriptNameProblem(name.trim());
  const id = historyId(row);
  const pin = pinFor(tested, file.trim());
  // Sending waits for a preview of just this, which says which site the requests go to.
  const preview = previewOf(tested?.preview ?? null, { file: file.trim(), history: id, per });

  const pick = async () => {
    try {
      const f = await chooseScript();
      if (f) setFile(f);
    } catch (e: any) {
      setError(e.message);
    }
  };

  const test = async (send = false) => {
    const f = file.trim();
    if (!f || id == null) return;
    if (send && (!preview || !(await confirm(...sendConfirm(id, preview.target), "Send requests", "Cancel")))) return;
    setBusy(true);
    setError("");
    try {
      if (active) {
        const t = await run<ActiveTest>(activeTestArgs(f, id, per, send));
        setTested({ file: f, sha256: t.sha256, note: activeTestNote(t), findings: t.findings, preview: { ...t, file: f, per }, requests: t.requests });
      } else {
        const t = await run<ScriptTest>(scriptTestArgs(f, id));
        setTested({ file: f, sha256: t.sha256, note: testNote(t), findings: t.findings, requests: [] });
      }
    } catch (e: any) {
      setTested(null);
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const add = async () => {
    const n = name.trim();
    if (nameProblem || !file.trim()) return;
    setBusy(true);
    setError("");
    try {
      // The names as they are now, not as last polled: an add under a name already taken
      // replaces that check's file, so it asks first.
      if (!p.known) {
        const { scripts } = await run<{ scripts: ScriptCheck[] }>(SCRIPT_LIST_ARGS);
        if (
          scripts.some((s) => s.name === n) &&
          !(await confirm(`Replace the script check ${n}?`, "A script check already has that name: it would run this file instead.", "Replace", "Cancel"))
        ) {
          setBusy(false);
          return;
        }
      }
      await run(scriptAddArgs(n, file.trim(), pin, active ? per : null));
      const added = active ? `Added the active script check ${n}. Tick it in New scan or in a policy to run it.` : `Added the script check ${n}. Rescan to run it over the history there already is.`;
      app.toast(p.known ? `The script check ${n} runs ${file.trim()} as it is now` : added);
      p.saved();
    } catch (e: any) {
      setError(e.message);
      setBusy(false);
    }
  };

  return (
    <div className="confirm-backdrop" onKeyDown={(e) => e.key === "Escape" && p.close()}>
      <form
        ref={box}
        className="confirm-dialog script-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="script-title"
        aria-describedby="script-help"
        onSubmit={(e) => {
          e.preventDefault();
          add();
        }}
      >
        <h2 id="script-title">{p.known ? `Script check ${p.initial.name}` : active ? "Add an active script check" : "Add a script check"}</h2>
        {active ? (
          <p id="script-help">
            A JavaScript file whose <code>scan(unit)</code> says what to send and reads the answers. <b>Scans that name it send those requests, an AI agent's through MCP too:</b>{" "}
            brainproxy builds and checks each one and sends it to the scanned site, inside the engagement scope. The script itself runs with no file or
            network access and under limits. The file is pinned by its sha256: if it changes, the check stops until you name it again here.
          </p>
        ) : (
        <p id="script-help">
          A JavaScript file whose <code>check(exchange)</code> is given each recorded request and response and returns findings. It runs with no file
          or network access and under a time limit, and sends nothing. The file is pinned by its sha256: if it changes, the check stops until you name
          it again here.
        </p>
        )}
        <div className="form">
          <label>
            <span>Name</span>
            <input
              className="input"
              value={name}
              disabled={p.known}
              autoFocus={!p.known}
              spellCheck={false}
              placeholder="letters, digits, _ - ."
              aria-invalid={!!name && !!nameProblem}
              onChange={(e) => setName(e.target.value)}
            />
          </label>
          {name && nameProblem && <p className="script-error">{nameProblem}</p>}
          <label>
            <span>File</span>
            <span className="row gap">
              <input className="input mono grow" value={file} spellCheck={false} placeholder="/path/to/check.js" onChange={(e) => setFile(e.target.value)} />
              <button type="button" className="btn" onClick={pick}>
                Choose…
              </button>
            </span>
          </label>
          {active && (
            <label>
              <span>Runs once for</span>
              <select className="input" value={per} onChange={(e) => setPer(e.target.value as Per)}>
                {(Object.keys(PER_TEXT) as Per[]).map((x) => (
                  <option key={x} value={x}>
                    {PER_TEXT[x]}
                  </option>
                ))}
              </select>
            </label>
          )}
          <label>
            <span>Test on history #</span>
            <span className="row gap">
              <input
                className="input"
                style={{ width: 120 }}
                value={row}
                inputMode="numeric"
                placeholder="id in Traffic"
                onChange={(e) => setRow(e.target.value)}
                onKeyDown={(e) => {
                  // Enter here tests the row, as the first button beside it does (which never sends
                  // an active check's requests), rather than adding the check.
                  if (e.key !== "Enter") return;
                  e.preventDefault();
                  if (!busy && file.trim() && id != null) test();
                }}
              />
              <button
                type="button"
                className="btn"
                disabled={busy || !file.trim() || id == null}
                onClick={() => test()}
                title={active ? "Show the first requests it would send for that row. Nothing is sent." : "Run the file's check on that row's request and response. Nothing is saved or sent."}
              >
                {active ? "Preview (sends nothing)" : "Test"}
              </button>
              {active && (
                <button
                  type="button"
                  className="btn"
                  disabled={busy || !preview}
                  onClick={() => test(true)}
                  title="Preview it first. Run it on that row and send its requests to the row's site, after asking. They are recorded in Traffic; no finding is saved."
                >
                  Send and test…
                </button>
              )}
            </span>
          </label>
        </div>
        {tested && (
          <div className="script-test" role="status">
            <p>{tested.note}</p>
            {tested.requests.length > 0 && (
              <ul className="mono small" aria-label={tested.preview?.sent ? "Requests sent" : "Requests it would send"}>
                {tested.requests.map((r, i) => (
                  <li key={i} title={r.request}>
                    {testRequestLine(r)}
                  </li>
                ))}
              </ul>
            )}
            {tested.findings.length > 0 && (
              <ul>
                {tested.findings.map((f, i) => (
                  <li key={i}>
                    <span className={`dot-risk risk-${f.risk}`} /> {f.name} <span className="muted">({f.risk}, {f.confidence} confidence)</span>
                    {f.evidence && <span className="mono small"> {f.evidence}</span>}
                  </li>
                ))}
              </ul>
            )}
            {tested.file !== file.trim() && <p className="muted small">Another file was chosen since the test: test it to pin what is added to what was tested.</p>}
          </div>
        )}
        {error && (
          <p className="script-error" role="alert">
            {error}
          </p>
        )}
        <div className="row gap">
          {pin && <span className="muted small">Adds the file as tested (sha256 {pin.slice(0, 12)}…)</span>}
          <span className="grow" />
          <button type="button" className="btn" onClick={p.close}>
            Cancel
          </button>
          <button type="submit" className="btn primary" disabled={busy || !!nameProblem || !file.trim()}>
            {p.known ? "Name file again" : "Add"}
          </button>
        </div>
      </form>
    </div>
  );
}
