// Environments in the app: the picker Replay and the Fuzzer have, which says what the chosen
// one will replace, and the dialog that changes them. The logic is in environments.ts.

import { useEffect, useRef, useState } from "react";
import { run } from "../api";
import { useApp } from "../store";
import { confirm } from "../ui/Confirm";
import { focusLost, useDialogFocus } from "../ui/dialogFocus";
import { usePoll } from "../ui/usePoll";
import { useRunner } from "../ui/useRunner";
import {
  describeValue,
  dialogChoices,
  draftFrom,
  environmentLabel,
  environmentNameProblem,
  find,
  NEW_VARIABLE,
  removeQuestion,
  setArgs,
  shownEnvironment,
  variableProblem,
  nextLatest,
  type Environment,
  type Environments as All,
  type Latest,
  type Note,
  type Variable,
  type VariableDraft,
} from "./environments.ts";

/** The project's environments, read again as they can change elsewhere (a terminal, an agent). */
export function useEnvironments(enabled = true): [All | null, () => void] {
  const { project } = useApp();
  return usePoll<All>(() => run(["environment", "list"], { project }), 5000, enabled);
}

/** What a picker or a rule says of the environment: a warning reads as one. */
export function NoteText({ note }: { note: Note | null }) {
  return note && (
    <span className={note.warn ? "warn-text small" : "muted small"} title={note.title} role={note.warn ? "status" : undefined}>
      {note.text}
    </span>
  );
}

interface PickerProps {
  all: All | null;
  refresh: () => void;
  value: string;
  onChange: (name: string) => void;
  note: Note | null;
  /** Says why none can be used now, and is why the picker is off. */
  unavailable?: string;
  title?: string;
}

/** Chooses an environment, says what it does, and opens the dialog that changes them. */
export function EnvironmentPicker({ all, refresh, value, onChange, note, unavailable, title }: PickerProps) {
  const [managing, setManaging] = useState(false);
  return (
    <>
      <label className="label">
        Environment{" "}
        <select
          className="input"
          value={value}
          disabled={!!unavailable}
          title={unavailable ?? title ?? "Whose variables replace {{name}} in the request. With none, it is sent as typed."}
          onChange={(e) => onChange(e.target.value)}
        >
          <option value="">None</option>
          {all?.environments.map((e) => (
            <option key={e.name} value={e.name}>
              {environmentLabel(e)}
            </option>
          ))}
          {value && all && !find(all, value) && <option value={value}>{value} (missing)</option>}
        </select>
      </label>
      <button className="btn small" title="Add, change and remove environments and their variables" onClick={() => setManaging(true)}>
        Manage…
      </button>
      {!unavailable && <NoteText note={note} />}
      {managing && (
        <EnvironmentsDialog
          all={all}
          refresh={refresh}
          start={value}
          onRenamed={(from, to) => from === value && onChange(to)}
          close={() => setManaging(false)}
        />
      )}
    </>
  );
}

interface DialogProps {
  all: All | null;
  refresh: () => void;
  /** The environment to show first. */
  start: string;
  onRenamed: (from: string, to: string) => void;
  close: () => void;
}

function EnvironmentsDialog({ all, refresh, start, onRenamed, close }: DialogProps) {
  const app = useApp();
  const exec = useRunner();
  const dialog = useRef<HTMLDivElement>(null);
  useDialogFocus(dialog);
  const [chosen, setChosen] = useState(start);
  const [name, setName] = useState("");
  // With the environment it was opened in, which may be renamed or removed elsewhere meanwhile:
  // it is saved there or not at all.
  const [edit, setEdit] = useState<{ environment: string; draft: VariableDraft } | null>(null);
  const draft = edit?.draft;
  const [busy, setBusy] = useState(false);
  // Kept only until the list has it: a list read before the change was made doesn't.
  const [latest, setLatest] = useState<Latest | null>(null);
  useEffect(() => setLatest((l) => nextLatest(l, all)), [all]);
  const environment = shownEnvironment(all, chosen, latest);
  // Focus leaves with what had it (a field when the edit ends, a button that is now disabled),
  // and without it Escape wouldn't reach the dialog. A question asked over it has focus itself.
  useEffect(() => {
    if (focusLost(document.activeElement, document.body)) dialog.current?.focus({ preventScroll: true });
  });
  // Always for the environment shown, which stays the one shown: the list can change under it.
  const open = (d: VariableDraft) => {
    if (!environment) return;
    setChosen(environment.name);
    setEdit({ environment: environment.name, draft: d });
  };

  /** Runs one change, then reads the environments again. */
  const change = async (args: string[], env?: Record<string, string>) => {
    setBusy(true);
    const done = await exec<{ environment?: Environment; host_warning?: string }>(args, { env });
    setBusy(false);
    if (done?.environment) setLatest({ environment: done.environment, missed: 0 });
    refresh();
    if (done?.host_warning) app.toast(done.host_warning, "error");
    return done !== undefined;
  };
  const show = (n: string) => {
    setChosen(n);
    setEdit(null);
  };
  const nameProblem = environmentNameProblem(name, all);
  const create = async () => {
    const n = name.trim();
    if (!nameProblem && (await change(["environment", "create", "--", n]))) {
      show(n);
      setName("");
    }
  };
  const rename = async () => {
    const n = name.trim();
    if (!environment || nameProblem) return;
    const from = environment.name;
    if (await change(["environment", "rename", "--", from, n])) {
      onRenamed(from, n);
      show(n);
      setName("");
    }
  };
  const remove = async () => {
    if (!environment || !(await confirm("Remove environment", removeQuestion(environment), "Remove", "Cancel"))) return;
    if (await change(["environment", "remove", "--", environment.name])) show("");
  };
  const problem = draft && variableProblem(draft);
  const save = async () => {
    if (!edit || problem) return;
    const { args, env } = setArgs(edit.environment, edit.draft);
    if (await change(args, env)) setEdit(null);
  };
  const set = (patch: Partial<VariableDraft>) => setEdit((e) => e && { ...e, draft: { ...e.draft, ...patch } });
  // A stored secret can't be read back, so it can't be put back either.
  const unset = async (v: Variable) => {
    if (!environment) return;
    if (v.stored && !(await confirm("Remove variable", `Remove ${v.name} and the value stored for it? It can't be recovered.`, "Remove", "Cancel"))) return;
    await change(["environment", "unset", "--", environment.name, v.name]);
  };

  return (
    <div className="confirm-backdrop" onKeyDown={(e) => e.key === "Escape" && !busy && (edit ? setEdit(null) : close())}>
      <div ref={dialog} className="confirm-dialog rule-dialog" role="dialog" aria-modal="true" aria-labelledby="environments-title">
        <h2 id="environments-title">Environments</h2>
        <p>
          With an environment chosen, <code>{"{{name}}"}</code> is replaced by its variable's value, once. With a name it doesn't have, nothing is sent; <code>{"{{{{name}}}}"}</code> sends{" "}
          <code>{"{{name}}"}</code> itself, whatever the name. Other braces and payloads are never changed.
        </p>
        <div className="toolbar rule-dialog-row">
          <select className="input" aria-label="Environment to change" value={environment?.name ?? ""} disabled={busy || !all?.environments.length} onChange={(e) => show(e.target.value)}>
            {!environment && <option value="">{chosen ? `${chosen} (missing)` : "No environments yet"}</option>}
            {dialogChoices(all, environment).map((e) => (
              <option key={e.name} value={e.name}>
                {environmentLabel(e)}
                {e.in_use ? " · used by rules" : ""}
              </option>
            ))}
          </select>
          <button className="btn" disabled={busy || !environment} onClick={remove}>
            Remove…
          </button>
          <span className="sep" />
          <input className="input" aria-label="Environment name" disabled={busy} placeholder="name, such as staging" spellCheck={false} value={name} onChange={(e) => setName(e.target.value)} />
          <button className="btn" disabled={busy || !!nameProblem} title={nameProblem ?? undefined} onClick={create}>
            New
          </button>
          <button
            className="btn"
            disabled={busy || !environment || !!environment.problem || !!nameProblem}
            title={environment?.problem ? "It can't be read, so it can't be renamed: remove it" : (nameProblem ?? "Requests in history with its secrets' placeholders name the old one, so they can't be sent again as they are")}
            onClick={rename}
          >
            Rename {environment?.name ?? ""}
          </button>
        </div>
        {environment?.problem && (
          <p className="warn-text" role="status">
            {environment.problem}. Nothing that uses it is sent. Remove it, or open the project with the build that wrote it.
          </p>
        )}
        {environment && !environment.problem && (
          <div className="env-variables">
            {environment.variables.map((v) => (
              <div key={v.name} className="row gap env-variable">
                <span className="mono env-name">{v.name}</span>
                <span className="mono env-value" title={v.secret ? undefined : v.value}>
                  {describeValue(v)}
                </span>
                {v.origin === "mcp" && (
                  <span className="muted small" title="Rules that use it have the Host they write checked on every request, as an agent's rules do">
                    set by an agent
                  </span>
                )}
                {v.problem && <span className="warn-text small">{v.problem}</span>}
                <span className="grow" />
                <button className="btn small" aria-label={`Edit ${v.name}`} disabled={busy} onClick={() => open(draftFrom(v))}>
                  Edit
                </button>
                <button className="btn small" aria-label={`Remove ${v.name}`} disabled={busy} onClick={() => unset(v)}>
                  Remove
                </button>
              </div>
            ))}
            {!environment.variables.length && <p className="muted">No variables yet.</p>}
          </div>
        )}
        {draft ? (
          <VariableFields draft={draft} set={set} disabled={busy} />
        ) : (
          environment &&
          !environment.problem && (
            <button className="btn" disabled={busy} onClick={() => open(NEW_VARIABLE)}>
              Add a variable
            </button>
          )
        )}
        <div className="row gap finding-dialog-actions">
          <div className="toolbar-end">
            {draft && (
              <>
                <button className="btn" disabled={busy} onClick={() => setEdit(null)}>
                  Cancel
                </button>
                <button className="btn primary" disabled={busy || !!problem} title={problem ?? undefined} onClick={save}>
                  Save variable
                </button>
              </>
            )}
            <button className="btn" disabled={busy} onClick={close}>
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

/** The variable being edited. `disabled` while it is saved: what is typed then wouldn't be. */
function VariableFields({ draft, set, disabled }: { draft: VariableDraft; set: (patch: Partial<VariableDraft>) => void; disabled: boolean }) {
  const secret = draft.kind !== "value";
  return (
    <>
      <div className="toolbar rule-dialog-row">
        <input disabled={disabled} className="input mono" aria-label="Variable name" placeholder="name" spellCheck={false} autoFocus value={draft.name} onChange={(e) => set({ name: e.target.value })} />
        <select disabled={disabled} className="input" aria-label="Kind of variable" value={draft.kind} onChange={(e) => set({ kind: e.target.value as VariableDraft["kind"] })}>
          <option value="value">Value</option>
          <option value="env">Secret, from an environment variable</option>
          <option value="stored">Secret, stored in the project</option>
        </select>
        {draft.kind === "value" && (
          <input disabled={disabled} className="input grow mono" aria-label="Value" placeholder="value" spellCheck={false} value={draft.value} onChange={(e) => set({ value: e.target.value })} />
        )}
        {draft.kind === "env" && (
          <input disabled={disabled}
            className="input grow mono"
            aria-label="Environment variable"
            placeholder="BRAINPROXY_SECRET_TOKEN"
            title="Read when a request is sent, from the environment the app was started in. Agents can use only those named BRAINPROXY_SECRET_*."
            spellCheck={false}
            value={draft.env}
            onChange={(e) => set({ env: e.target.value })}
          />
        )}
        {draft.kind === "stored" && (
          <input disabled={disabled}
            className="input grow"
            type="password"
            autoComplete="off"
            aria-label="Secret value"
            placeholder={draft.kept && draft.kept === draft.name.trim() ? "stored; leave empty to keep it" : "kept in the project file, and never shown again"}
            value={draft.secret}
            onChange={(e) => set({ secret: e.target.value })}
          />
        )}
      </div>
      {secret && (
        <div className="toolbar rule-dialog-row">
          <input disabled={disabled}
            className="input grow mono"
            aria-label="Origins the secret may be sent to"
            placeholder="sent only to, such as https://app.example.com"
            title="Its value goes only in requests to these origins. Separate them with spaces."
            spellCheck={false}
            value={draft.origins}
            onChange={(e) => set({ origins: e.target.value })}
          />
          <input disabled={disabled}
            className="input mono"
            aria-label="Header the secret goes in"
            placeholder="only in this header (any)"
            title="Such as Authorization. Without it, the secret may go anywhere in a request to its origins, where a page could show it back."
            spellCheck={false}
            value={draft.header}
            onChange={(e) => set({ header: e.target.value })}
          />
        </div>
      )}
    </>
  );
}
