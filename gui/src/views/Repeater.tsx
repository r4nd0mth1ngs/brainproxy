import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { bodyText, cancelCli, isBinary, MAX_BODY, run, textBytes, withScheme, type HistoryEntry } from "../api";
import { useApp, type RepeaterTab } from "../store";
import { copyAsCurl, CurlDialog } from "../ui/CurlDialog";
import { DataTable, type Column } from "../ui/DataTable";
import { HttpView, normalize } from "../ui/HttpView";
import { splitRaw } from "../ui/message";
import { Split } from "../ui/Split";
import { confirm } from "../ui/Confirm";
import { useActions, useKeyLabel, withKey } from "../ui/useActions.ts";
import { define } from "../ui/actions.ts";
import { beginCall, closeQuestion, endCall, failureText, forgetTab, replayCalls, stopCall, tabSlot, useTabSlot } from "./replayCalls";
import { EnvironmentPicker, useEnvironments } from "./Environments.tsx";
import { firstVariable, groupTargetProblem, previewNote, targetToSend } from "./environments.ts";
import { activeLabels, chosenEnvironment, curlOptions, optionsProblem, requestToSend, sendArgs, sendsAsTyped, sentWithNote } from "./replayOptions";
import { PocDialog } from "./PocDialog";
import type { PocKind, PocSource } from "./poc.ts";
import {
  firstOpenable,
  openable,
  patchOpen,
  plannedTechnique,
  RACE_MAX_HTTP2,
  RACE_MIN,
  raceGroupArgs,
  raceResultForRequest,
  parseGroupRaceCount,
  groupRaceMax,
  racesHttp2,
  raceRows,
  raceSummary,
  sentRequestLine,
  shapeLabel,
  syncNote,
  techniqueLabel,
  type Raced,
  type RaceResult,
  type RaceRow,
} from "./race";
import {
  CONNECTIONS,
  connectionsLabel,
  parseConnections,
  sequenceArgs,
  sequenceProblem,
  sequenceSummary,
  sequenceTag,
  stopText,
  tabOutcome,
  type Connections,
  type SequenceResult,
} from "./sequence";
import { OptionsRow, OptionsToggle, useSendOptions } from "./SendOptions";
import { draftFromRequest } from "./manualFinding";
import { readSummary, type SseRead } from "./sse";
import { BLANK_HANDSHAKE } from "./ws";
import { WsReplayTab } from "./WebSockets";
import { openVerifyDiff, verifyFinding } from "./PayloadCompare.tsx";
import { markRanges } from "./payloadMarks.ts";
import { verdictLine } from "./verifyFinding.ts";

/** `stream` when the response was an event stream, read for a bounded time. */
type SendResult = Pick<HistoryEntry, "id" | "url" | "duration_ms" | "response"> & {
  stream?: SseRead | null;
  /** Why HTTP/3 wasn't used (sent over TCP instead), or an Alt-Svc endpoint the scope refused. */
  http3_notes?: string[];
};

interface Sent {
  raw: string;
  /** What was actually sent (after auto URL-encoding, or with a CRLF head when sent as typed) and how many characters were encoded. */
  sent: string;
  encoded: number;
  /** The tab's options that weren't the default when this was sent (activeLabels). */
  labels: string[];
  result: SendResult | null;
  error: string | null;
  /** A race (`send --race`): its results and the one open in the response pane. */
  race?: Raced;
  /** A group sent in order (`send --sequence`), and where this tab's request was in it. */
  sequence?: { result: SequenceResult; index: number };
}

const BLANK = "GET / HTTP/1.1\nHost: \nUser-Agent: brainproxy\nAccept: */*\n\n";

function responseText(r: SendResult | null): string {
  const resp = r?.response;
  if (!resp) return "";
  return `HTTP/1.1 ${resp.status} ${resp.reason}\n${resp.headers.join("\n")}\n\n${bodyText(resp.body)}`;
}

/** scheme://host from the Host header, for requests typed by hand. */
function guessTarget(raw: string, current: string): string {
  if (current) return current;
  const host = /^host:\s*(\S+)/im.exec(raw)?.[1];
  return host ? `${/:443$/.test(host) ? "https" : "http"}://${host.replace(/:443$/, "")}` : "";
}

export function RepeaterView() {
  const app = useApp();
  const tabs = app.repeater;
  const active = tabs.find((t) => t.key === app.repeaterActive) ?? tabs[tabs.length - 1];
  // The other HTTP tabs in the active tab's group, to race or send in order with it.
  const [grouped, setGrouped] = useState<number[]>([]);
  const [pasting, setPasting] = useState(false);
  const curlButton = useRef<HTMLButtonElement>(null);
  useEffect(() => setGrouped([]), [app.project]);

  const newTab = () => app.sendToRepeater({ raw: BLANK, target: "" });
  const newWsTab = () => app.sendToRepeater({ raw: BLANK_HANDSHAKE, target: "", ws: [], title: `WS ${tabs.length + 1}` });
  const closeTab = async (key: number) => {
    // Closing stops a send still running, which may already have reached the server.
    const q = closeQuestion(key);
    if (q && !(await confirm(q.title, q.message, "Stop and close", "Keep open"))) return;
    forgetTab(key, cancelCli);
    setGrouped((keys) => keys.filter((k) => k !== key));
    app.setRepeater((ts) => ts.filter((t) => t.key !== key));
    if (key === active?.key) {
      const rest = tabs.filter((t) => t.key !== key);
      app.setRepeaterActive(rest[rest.length - 1]?.key ?? 0);
    }
  };

  // Next and previous tab, round the ends.
  const step = (d: number) => {
    const i = tabs.findIndex((t) => t.key === active?.key);
    if (tabs.length > 1) app.setRepeaterActive(tabs[(i + d + tabs.length) % tabs.length].key);
  };
  const noTabs = tabs.length > 1 ? false : "Only one tab is open";
  const inReplay = (f: () => void) => () => {
    app.setTab("repeater");
    f();
  };
  useActions([
    { id: "replay.new", title: "New Replay tab", group: "Replay", keywords: "blank request", run: inReplay(newTab) },
    { id: "replay.newWs", title: "New WebSocket tab in Replay", group: "Replay", keywords: "ws websocket", run: inReplay(newWsTab) },
    { id: "replay.curl", title: "New Replay tab from a cURL command…", group: "Replay", keywords: "paste curl import", run: inReplay(() => setPasting(true)) },
    { id: "replay.close", title: "Close this Replay tab", group: "Replay", where: "repeater", disabled: active ? false : "No tab is open", run: () => active && closeTab(active.key) },
    { id: "replay.next", title: "Next Replay tab", group: "Replay", where: "repeater", keys: "Mod+PageDown", disabled: noTabs, run: () => step(1) },
    { id: "replay.previous", title: "Previous Replay tab", group: "Replay", where: "repeater", keys: "Mod+PageUp", disabled: noTabs, run: () => step(-1) },
  ]);

  return (
    <div className="col fill">
      <div className="subtabs">
        {tabs.map((t) => (
          <span key={t.key} style={{ display: "inline-flex", alignItems: "center" }}>
            {!t.ws && (
              <input
                type="checkbox"
                aria-label={`Include ${t.title} in the group`}
                title="Group this tab with the active tab, to race them or send them in order, using the active tab's options"
                checked={grouped.includes(t.key)}
                onChange={(e) => setGrouped((keys) => e.target.checked ? [...keys, t.key] : keys.filter((k) => k !== t.key))}
              />
            )}
            <button
              className={t.key === active?.key ? "on" : ""}
              title={activeLabels(t.options, t.ws ? "ws" : "http").join(", ") || undefined}
              onClick={() => app.setRepeaterActive(t.key)}
              onAuxClick={(e) => e.button === 1 && closeTab(t.key)}
            >
              {t.title}
              <span
                className="x"
                title="Close"
                onClick={(e) => {
                  e.stopPropagation();
                  closeTab(t.key);
                }}
              >
                ×
              </span>
            </button>
          </span>
        ))}
        <button onClick={newTab} title="New tab">
          +
        </button>
        <button onClick={newWsTab} title="New WebSocket tab">
          + WS
        </button>
        <button ref={curlButton} onClick={() => setPasting(true)} title="New tab from a pasted cURL command">
          + cURL
        </button>
      </div>
      {active ? (
        // key: each tab has its own editor state and send history.
        active.ws ? <WsReplayTab key={active.key} tab={active} /> : <RepeaterTabView key={active.key} tab={active} grouped={grouped} />
      ) : (
        <div className="blank">
          <p>Send a request here from Traffic (right-click → Send to Replay, or double-click), or</p>
          <button className="btn primary" onClick={newTab}>
            Start a blank request
          </button>
          <button className="btn" onClick={newWsTab}>
            Start a WebSocket connection
          </button>
          <button className="btn" onClick={() => setPasting(true)}>
            Paste a cURL command
          </button>
        </div>
      )}
      {pasting && <CurlDialog close={() => setPasting(false)} opener={curlButton} />}
    </div>
  );
}

// Each HTTP tab adds these while it shows; listed (hidden) without one, for Settings › Keyboard.
const SEND = { id: "replay.send", title: "Send the request", group: "Replay", where: "repeater", keys: "Mod+Enter", typing: true } as const;
const STOP = { id: "replay.stop", title: "Stop waiting for the response", group: "Replay", where: "repeater" } as const;
const IN_ORDER: Record<Connections, { id: string; title: string; group: string; where: "repeater"; keywords: string }> = {
  single: { id: "replay.inOrderSingle", title: "Send the group in order over one connection", group: "Replay", where: "repeater", keywords: "sequence keep-alive smuggling group tabs" },
  separate: { id: "replay.inOrderSeparate", title: "Send the group in order over separate connections", group: "Replay", where: "repeater", keywords: "sequence group tabs" },
};
// Proof-of-concept pages of the tab's request (views/PocDialog.tsx): nothing is sent.
const CSRF_POC = { id: "replay.csrfPoc", title: "CSRF proof of concept of this request…", group: "Replay", where: "repeater", keywords: "poc page form" } as const;
const CLICKJACKING_POC = { id: "replay.clickjackingPoc", title: "Clickjacking proof of concept of this request's URL…", group: "Replay", where: "repeater", keywords: "poc page frame" } as const;
define([
  { ...SEND, hidden: true },
  { ...STOP, hidden: true },
  { ...CSRF_POC, hidden: true },
  { ...CLICKJACKING_POC, hidden: true },
  ...CONNECTIONS.map((c) => ({ ...IN_ORDER[c], hidden: true })),
]);

const AUTO_ENCODE = "repeater-auto-encode";
const RACE_COUNT = "repeater-race-count";
const IN_ORDER_OVER = "repeater-in-order-connections";

const RACE_COLUMNS: Column<RaceRow>[] = [
  { key: "idx", label: "#", width: 50, value: (r) => r.idx + 1, align: "right" },
  { key: "status", label: "Status", width: 70, value: (r) => r.status ?? r.error, render: (r) => r.status ?? <span className="error">{r.error}</span> },
  { key: "length", label: "Length", width: 80, value: (r) => r.length, align: "right" },
  { key: "time", label: "Time (ms)", width: 80, value: (r) => r.duration_ms, align: "right" },
  { key: "id", label: "History", width: 70, value: (r) => r.id, render: (r) => (r.id == null ? "" : `#${r.id}`) },
  { key: "differs", label: "", width: 120, value: (r) => (r.differs ? 1 : 0), render: (r) => (r.differs ? <span className="race-differs-tag">differs</span> : "") },
];

function storedAutoEncode(): boolean {
  try {
    return localStorage.getItem(AUTO_ENCODE) !== "off";
  } catch {
    return true;
  }
}

// Send history survives switching tabs (the tab view remounts), keyed by tab; so does a send
// or race in flight, so its result lands in its tab and Stop stays (replayCalls.ts). A race
// can run for a while: coming back to its tab shows it still running.
const sentByTab = tabSlot<{ list: Sent[]; at: number }>({ list: [], at: -1 });

function RepeaterTabView({ tab, grouped }: { tab: RepeaterTab; grouped: number[] }) {
  const app = useApp();
  // Pinned to this project: another may be open by the time a send or race ends.
  const { project } = app;
  const [raw, setRaw] = useState(tab.raw);
  const [target, setTarget] = useState(tab.target);
  const [autoEncode, setAutoEncode] = useState(storedAutoEncode);
  const [options, setOptions] = useSendOptions(tab);
  const [showOptions, setShowOptions] = useState(false);
  const optionsId = useId();
  const [environments, refreshEnvironments] = useEnvironments();
  const environment = chosenEnvironment(options);
  // Something Send would replace, for what is made of the request without replacing it: its
  // values are the CLI's to write in, and a secret's never leaves it.
  const variable = environment ? firstVariable(`${raw}\n${target}`) : undefined;
  const [sent, setSent] = useTabSlot(sentByTab, tab.key);
  const current = sent.list[sent.at];
  // The send in flight, so Stop can cancel it (a long timeout would otherwise hold the tab).
  const [call] = useTabSlot(replayCalls, tab.key);
  const busy = call != null;
  const racing = busy && call.startsWith("replay-race-");
  const sequencing = busy && call.startsWith("replay-sequence-");
  const [inOrderOver, setInOrderOver] = useState<Connections>(() => {
    try {
      return parseConnections(localStorage.getItem(IN_ORDER_OVER));
    } catch {
      return "single";
    }
  });
  const [raceCount, setRaceCount] = useState(() => {
    try {
      return localStorage.getItem(RACE_COUNT) || "20";
    } catch {
      return "20";
    }
  });

  // Keep the edited request in the shared tab list so it survives tab switches. Unchanged
  // tabs return the same array, so React skips the update; a new array every time changed
  // the app state, which re-ran this effect every 300 ms and re-ran other views' effects too.
  // Passed up 300 ms after typing, and at once on unmount or when the tabs are saved on close.
  const { setRepeater, addReplayEditor } = app;
  const edits = useRef({ raw, target });
  edits.current = { raw, target };
  const commit = useCallback(() => {
    const { raw, target } = edits.current;
    setRepeater((ts) => {
      const cur = ts.find((x) => x.key === tab.key);
      if (!cur || (cur.raw === raw && cur.target === target)) return ts;
      return ts.map((x) => (x.key === tab.key ? { ...x, raw, target } : x));
    });
  }, [tab.key, setRepeater]);
  useEffect(() => {
    const t = setTimeout(commit, 300);
    return () => clearTimeout(t);
  }, [raw, target, commit]);
  useEffect(() => {
    const remove = addReplayEditor(commit);
    return () => {
      remove();
      commit();
    };
  }, [addReplayEditor, commit]);

  const send = async () => {
    const to = targetToSend(guessTarget(raw, target), environment);
    if (!to) return app.toast("Set a target (scheme://host[:port]) or a Host header", "error");
    const problem = optionsProblem(options);
    if (problem) return app.toast(problem, "error");
    setTarget(to);
    const { text: sent, encoded } = requestToSend(raw, { binary: tab.binary, autoEncode, options });
    const labels = activeLabels(options, "http");
    const key = tab.key;
    const id = beginCall(key, "replay-send");
    let entry: Sent;
    try {
      const result = await run<SendResult>(sendArgs(to, options), { stdin: textBytes(sent, tab.binary), call: id, project });
      entry = { raw, sent, encoded, labels, result, error: null };
      for (const note of result?.http3_notes ?? []) app.toast(`HTTP/3: ${note}`, "info");
    } catch (e: any) {
      entry = { raw, sent, encoded, labels, result: null, error: failureText(e, "http") };
    }
    // Into the tab's history even if the view was remounted meanwhile; not if the tab closed.
    if (endCall(key, id)) sentByTab.update(key, (s) => ({ list: [...s.list, entry], at: s.list.length }));
  };

  // A finding's payload, found again in the request as edited (payloadMarks.ts).
  const ranges = useMemo(() => markRanges(normalize(raw), tab.marks), [raw, tab.marks]);

  // A tab opened from a finding: the request the scan started from and this tab's request (as
  // Send would send it) go out now, through `findings verify`, and their responses open in Diff.
  const [comparing, setComparing] = useState(false);
  const compare = async () => {
    if (tab.finding == null) return;
    // `findings verify` has no environment: it would send the names as they are.
    if (variable) return app.toast(`Compare with baseline doesn't replace variables (${variable}): write the value in, or choose no environment`, "error");
    const problem = optionsProblem(options);
    if (problem) return app.toast(problem, "error");
    const { text } = requestToSend(raw, { binary: tab.binary, autoEncode, options });
    setComparing(true);
    try {
      const v = await verifyFinding(tab.finding, { stdin: textBytes(text, tab.binary), project });
      if (!v) return;
      app.toast(`Finding #${v.id}: ${verdictLine(v)}`);
      await openVerifyDiff(app, v);
    } catch (e: any) {
      app.toast(e.message, "error");
    } finally {
      setComparing(false);
    }
  };

  // The request as Send would send it (auto URL-encoding, CRLF body), with the tab's options.
  const copyCurl = () => {
    const problem = optionsProblem(options);
    if (problem) return app.toast(problem, "error");
    if (variable) app.toast(`The command has ${variable} as typed: variables aren't replaced in it`);
    copyAsCurl(requestToSend(raw, { binary: tab.binary, autoEncode, options }).text, withScheme(guessTarget(raw, target)), tab.binary, app.toast, curlOptions(options));
  };

  // The request as Send would send it (but for its variables), for a proof-of-concept page;
  // fixed while the dialog is open.
  const [poc, setPoc] = useState<{ kind: PocKind; source: PocSource } | null>(null);
  const openPoc = (kind: PocKind) => {
    if (variable) app.toast(`The page has ${variable} as typed: variables aren't replaced in it`);
    setPoc({ kind, source: { raw: requestToSend(raw, { binary: tab.binary, autoEncode, options }).text, target: withScheme(guessTarget(raw, target)), binary: tab.binary } });
  };

  // The active tab is primary; checked HTTP tabs follow it in tab order.
  const groupTabs = [tab, ...app.repeater.filter((t) => t.key !== tab.key && !t.ws && grouped.includes(t.key))];
  // Sent in order, the same tabs go left to right, wherever the active one is.
  const orderedTabs = app.repeater.filter((t) => groupTabs.some((g) => g.key === t.key));
  const groupLines = groupTabs.map((t) => sentRequestLine(t.key === tab.key ? raw : t.raw, autoEncode && !sendsAsTyped(options)));
  const groupMax = groupRaceMax(groupLines, options.http2);
  const groupHttp2 = groupLines.some((line) => racesHttp2(line, options.http2));
  // The group's requests as they would be sent, with the active tab's options.
  const groupMembers = (tabs = groupTabs) =>
    tabs.map((t) => {
      const source = t.key === tab.key ? raw : t.raw;
      return {
        tab: t,
        raw: source,
        to: targetToSend(guessTarget(source, t.key === tab.key ? target : t.target), environment),
        ...requestToSend(source, { binary: t.binary, autoEncode, options }),
      };
    });
  // Why the group can't go: a tab without a target, or with another origin than the first
  // member's (`what` names the tabs), one already sending, or the options.
  const groupProblem = (members: ReturnType<typeof groupMembers>, what: string): string | null => {
    const to = members[0].to;
    if (!to || members.some((m) => !m.to)) return "Set a target (scheme://host[:port]) or a Host header for every tab";
    const named = environment && groupTargetProblem(members.map((m) => m.to));
    if (named) return named;
    // All one target with a variable: where it goes is known once the CLI replaces it.
    if (!(environment && firstVariable(to))) try {
      const origin = new URL(to).origin;
      const other = members.find((m) => new URL(m.to).origin !== origin);
      if (other) return `${what} must have the same origin: ${origin} and ${new URL(other.to).origin}`;
    } catch {
      return "Set a valid target for every tab";
    }
    if (members.some((m) => replayCalls.get(m.tab.key) != null)) return "A selected tab already has a send running";
    return optionsProblem(options);
  };
  const race = async () => {
    const members = groupMembers();
    const n = parseGroupRaceCount(raceCount, members.map((m) => m.text), options.http2);
    if (n == null) return app.toast(`Race takes ${members.length > 1 ? 1 : RACE_MIN} to ${groupMax} copies per tab`, "error");
    const problem = groupProblem(members, "Race tabs");
    if (problem) return app.toast(problem, "error");
    const to = members[0].to;
    setTarget(to);
    try {
      localStorage.setItem(RACE_COUNT, String(n));
    } catch {
      /* storage unavailable */
    }
    const labels = activeLabels(options, "http");
    const id = beginCall(tab.key, "replay-race");
    for (const member of members.slice(1)) replayCalls.update(member.tab.key, () => id);
    let result: RaceResult | null = null;
    let error: string | null = null;
    try {
      result = await run<RaceResult>(raceGroupArgs(to, n, members.length - 1, options), {
        stdin: textBytes(members[0].text, tab.binary),
        requestFiles: members.slice(1).map((m) => textBytes(m.text, m.tab.binary)),
        call: id,
        project,
      });
    } catch (e: any) {
      error = failureText(e, "race");
      // A failed HTTP/2 connection still reports every member's recorded failure.
      if (Array.isArray(e.data?.results)) result = e.data as RaceResult;
    }
    members.forEach((member, index) => {
      if (!endCall(member.tab.key, id)) return;
      const perTab = result ? raceResultForRequest(result, index) : null;
      const entry: Sent = {
        raw: member.raw, sent: member.text, encoded: member.encoded, labels,
        result: null, error, ...(perTab ? { race: { result: perTab, open: null } } : {}),
      };
      sentByTab.update(member.tab.key, (s) => ({ list: [...s.list, entry], at: s.list.length }));
      if (member.tab.key === tab.key && perTab) {
        const first = firstOpenable(raceRows(perTab));
        if (first != null) openRaced(first, perTab);
      }
    });
  };

  // The group one after another (`send --sequence`), each tab then showing its own request's
  // response, or why it has none (it failed, or the sequence stopped before it).
  const sendInOrder = async (over: Connections) => {
    const tooFew = sequenceProblem(groupTabs.length);
    if (tooFew) return app.toast(tooFew, "error");
    const members = groupMembers(orderedTabs);
    const problem = groupProblem(members, "Tabs sent in order");
    if (problem) return app.toast(problem, "error");
    // The first tab's request goes on stdin with its target; the active tab keeps its own.
    const to = members[0].to;
    setTarget(members.find((m) => m.tab.key === tab.key)?.to ?? target);
    setInOrderOver(over);
    try {
      localStorage.setItem(IN_ORDER_OVER, over);
    } catch {
      /* storage unavailable */
    }
    const labels = activeLabels(options, "http");
    const id = beginCall(tab.key, "replay-sequence");
    for (const member of members) if (member.tab.key !== tab.key) replayCalls.update(member.tab.key, () => id);
    let result: SequenceResult | null = null;
    let error: string | null = null;
    try {
      result = await run<SequenceResult>(sequenceArgs(to, over, members.length - 1, options), {
        stdin: textBytes(members[0].text, members[0].tab.binary),
        requestFiles: members.slice(1).map((m) => textBytes(m.text, m.tab.binary)),
        call: id,
        project,
      });
    } catch (e: any) {
      error = failureText(e, "sequence");
      // A sequence that stopped early still lists every request: what each got, or why not.
      if (Array.isArray(e.data?.results)) result = e.data as SequenceResult;
    }
    const titles = members.map((m) => m.tab.title);
    members.forEach((member, index) => {
      if (!endCall(member.tab.key, id)) return;
      const outcome = result ? tabOutcome(result, index, titles, error ?? undefined) : null;
      const entry: Sent = {
        raw: member.raw, sent: member.text, encoded: member.encoded, labels,
        result: outcome?.result ?? null, error: outcome ? outcome.error : error,
        ...(result ? { sequence: { result, index } } : {}),
      };
      sentByTab.update(member.tab.key, (s) => ({ list: [...s.list, entry], at: s.list.length }));
    });
    // Stopped by the user, the tabs say so; any other stop gets a toast too.
    const stopped = result && result.stopped?.cause !== "cancelled" && stopText(result, titles);
    if (stopped) app.toast(`The group stopped: ${stopped}`, "error");
    if (result?.platform_auth_warning) app.toast(result.platform_auth_warning, "info");
  };

  // Opens one raced response in the response pane (`history show`). The race's entry is found by
  // its result (the list may have grown since), and the response only lands if that row is
  // still the one open in it.
  const openRaced = async (idx: number, result: RaceResult) => {
    const key = tab.key;
    const item = raceRows(result)[idx];
    sentByTab.update(key, (s) => ({ ...s, list: s.list.map((e) => (e.race?.result === result ? { ...e, race: { result, open: idx }, result: null, error: item.error } : e)) }));
    // A failure's row holds only its error, shown already.
    if (!openable(item)) return;
    const patch = (p: Partial<Sent>) => sentByTab.update(key, (s) => ({ ...s, list: patchOpen(s.list, result, idx, p) }));
    try {
      const entry = await run<HistoryEntry>(["history", "show", String(item.id), MAX_BODY], { project });
      patch({ result: entry, error: null });
    } catch (e: any) {
      patch({ error: e.message });
    }
  };

  const go = (d: number) => {
    const at = sent.at + d;
    if (at < 0 || at >= sent.list.length) return;
    setSent((s) => ({ ...s, at }));
    setRaw(sent.list[at].raw);
  };

  // Only while Replay shows (its where), and in the editor too.
  const sendKey = useKeyLabel("replay.send");
  const inOrderDisabled: string | false = busy ? "Sending…" : sequenceProblem(groupTabs.length) ?? false;
  useActions([
    { ...SEND, disabled: busy ? "Sending…" : false, run: send },
    ...CONNECTIONS.map((over) => ({
      ...IN_ORDER[over],
      disabled: inOrderDisabled,
      run: () => sendInOrder(over),
    })),
    { ...CSRF_POC, run: () => openPoc("csrf") },
    { ...CLICKJACKING_POC, run: () => openPoc("clickjacking") },
    {
      ...STOP,
      title: racing ? "Stop the race" : sequencing ? "Stop the group sent in order" : STOP.title,
      disabled: busy ? false : "Nothing is being sent",
      run: () => stopCall(tab.key, cancelCli),
    },
  ]);

  const r = current?.result;
  const note = current ? sentWithNote(current.labels, activeLabels(options, "http")) : null;
  const raced = current?.race;
  const line = sentRequestLine(raw, autoEncode && !sendsAsTyped(options));
  const rows = raced ? raceRows(raced.result) : [];
  const summary = raced ? raceSummary(raced.result) : null;
  const partial = raced ? syncNote(raced.result) : null;
  const response = (
    <HttpView
      title={raced?.open != null ? `Response #${raced.open + 1} of ${rows.length}` : "Response"}
      value={responseText(r ?? null)}
      binary={isBinary(r?.response?.body)}
      placeholder={current?.error ?? (busy ? "Waiting for the response…" : raced ? (raced.open != null ? "Loading the response…" : "Select a response above") : "Send the request to see the response")}
      extra={
        r && (
          <button className="btn small" onClick={() => app.sendToComparer(responseText(r))}>
            To Diff
          </button>
        )
      }
    />
  );
  return (
    <div className="col fill">
      <div className="toolbar">
        <button className="btn primary" disabled={busy} onClick={send} title={withKey("Send", sendKey)}>
          {busy && !racing && !sequencing ? "Sending…" : "Send"}
        </button>
        {busy && (
          <button
            className="btn"
            onClick={() => stopCall(tab.key, cancelCli)}
            title={
              racing
                ? "Stop the race. Its requests may already have reached the server; if they went out, history has every copy as cancelled (on Windows, as sent with no response recorded)."
                : sequencing
                ? "Stop the group sent in order. The request going out may already have reached the server; if it went out, history has it as cancelled (on Windows, as sent with no response recorded). The requests after it aren't sent."
                : "Stop waiting for this request. It may already have reached the server; if it went out, history has it as cancelled (on Windows, as sent with no response recorded)."
            }
          >
            Stop
          </button>
        )}
        <div
          className="race-ctl"
          title={`Send each of ${groupTabs.length} tabs ${raceCount || "N"} times at once, with the active tab's options, to look for race conditions: ${plannedTechnique(line, groupHttp2)}. HTTP/2 (the option, or a request line ending in HTTP/2) uses the single-packet attack (up to ${RACE_MAX_HTTP2}).`}
        >
          <button className="btn" disabled={busy} onClick={race}>
            {racing ? "Racing…" : groupTabs.length > 1 ? `Race ${groupTabs.length} tabs` : "Race"}
          </button>
          <span className="label">×</span>
          <input className="input mono" type="number" aria-label="Race count" min={groupTabs.length > 1 ? 1 : RACE_MIN} max={groupMax} style={{ width: 64 }} value={raceCount} onChange={(e) => setRaceCount(e.target.value)} />
        </div>
        <div
          className="race-ctl"
          title={
            sequenceProblem(groupTabs.length) ??
            `Send the ${groupTabs.length} tabs one after another, left to right, each once the one before is answered, with the active tab's options: over one keep-alive connection (${groupHttp2 ? "HTTP/2, from the option or a request line" : "HTTP/1.1; HTTP/2 with the option or a request line ending in HTTP/2"}), or a new connection each. Stops at the first request that fails, or that the server closes the connection before.`
          }
        >
          <button className="btn" disabled={busy || groupTabs.length < 2} onClick={() => sendInOrder(inOrderOver)}>
            {sequencing ? "Sending in order…" : groupTabs.length > 1 ? `Send ${groupTabs.length} tabs in order` : "Send in order"}
          </button>
          <select className="input" aria-label="Send in order over" value={inOrderOver} disabled={busy} onChange={(e) => setInOrderOver(parseConnections(e.target.value))}>
            {CONNECTIONS.map((c) => (
              <option key={c} value={c}>
                over {connectionsLabel(c)}
              </option>
            ))}
          </select>
        </div>
        <div className="seg">
          <button disabled={sent.at <= 0} onClick={() => go(-1)} title="Previous request">
            ‹
          </button>
          <button disabled={sent.at >= sent.list.length - 1} onClick={() => go(1)} title="Next request">
            ›
          </button>
        </div>
        <span className="label">Target</span>
        <input className="input mono" style={{ width: 300 }} placeholder="https://example.com" value={target} onChange={(e) => setTarget(e.target.value)} />
        <EnvironmentPicker
          all={environments}
          refresh={refreshEnvironments}
          value={options.environment}
          onChange={(name) => setOptions({ environment: name })}
          note={previewNote(environments, environment, [tab.binary ? splitRaw(raw).head : raw, target], targetToSend(guessTarget(raw, target), environment))}
          unavailable={sendsAsTyped(options) ? "Not used while this tab sends as typed (Options)" : undefined}
        />
        <label
          className="check"
          title={
            sendsAsTyped(options)
              ? "Off while this tab sends as typed (Options)"
              : "Before sending, percent-encode characters that aren't valid in a URL (spaces, quotes, <>, #, non-ASCII) in the request line and in form bodies. & = ? / and existing %XX stay as typed."
          }
        >
          <input
            type="checkbox"
            checked={autoEncode && !sendsAsTyped(options)}
            disabled={sendsAsTyped(options)}
            onChange={(e) => {
              setAutoEncode(e.target.checked);
              try {
                localStorage.setItem(AUTO_ENCODE, e.target.checked ? "on" : "off");
              } catch {
                /* storage unavailable */
              }
            }}
          />{" "}
          Auto URL-encode
        </label>
        <button className="btn" onClick={copyCurl} title="Copy this request as a curl command (POSIX shell)">
          Copy as cURL
        </button>
        <button className="btn" onClick={() => openPoc("csrf")} title="A page that sends this request from a visitor's browser (CSRF proof of concept); nothing is sent">
          CSRF PoC…
        </button>
        {tab.finding != null && (
          <button
            className="btn"
            disabled={comparing}
            onClick={compare}
            title={`Send the request finding #${tab.finding}'s scan started from (without the payload) and this request, now, to the finding's target, and open both responses in Diff`}
          >
            {comparing ? "Comparing…" : "Compare with baseline"}
          </button>
        )}
        <OptionsToggle options={options} kind="http" open={showOptions} onToggle={() => setShowOptions(!showOptions)} controls={optionsId} />
        <div className="toolbar-end">
          {note && (
            <span className="tag" title="This step was sent with other options than the tab has now">
              {note}
            </span>
          )}
          <button
            className="btn small"
            onClick={() => app.newFinding(draftFromRequest(current?.sent ?? raw, withScheme(guessTarget(raw, target)), r?.id, r?.url))}
            title="Write up a finding for this request, linked to its last send"
          >
            Create finding…
          </button>
          {!!current?.encoded && (
            <span className="tag" title={`Sent as:\n${current.sent.split("\n")[0]}`}>
              {current.encoded} char{current.encoded === 1 ? "" : "s"} URL-encoded
            </span>
          )}
          {raced && summary && (
            <span className="tag" title={[partial, raced.result.race_id && `History rows tagged race:${raced.result.race_id}`].filter(Boolean).join("\n") || undefined}>
              race ×{raced.result.race} · {techniqueLabel(raced.result.sync)}
              {partial ? " (partial)" : ""}
            </span>
          )}
          {raced && summary && (
            <span className="muted" title={summary.baseline == null ? undefined : `Compared with the most common result: ${shapeLabel(raced.result.results[summary.baseline])} (first at #${summary.baseline + 1})`}>
              {summary.spread == null ? "no responses" : `spread ${summary.spread} ms`} · {summary.differing ? `${summary.differing} differ from the most common` : "all alike"}
              {summary.errors ? ` · ${summary.errors} failed` : ""}
            </span>
          )}
          {current?.sequence && (
            <span className="tag" title={sequenceSummary(current.sequence.result)}>
              {sequenceTag(current.sequence.result, current.sequence.index)}
            </span>
          )}
          {r?.response && (
            <span className="muted">
              {r.response.status} · {r.response.body.length ?? textBytes(bodyText(r.response.body), isBinary(r.response.body)).length} bytes · {r.duration_ms} ms ·{" "}
              {r.id != null ? `history #${r.id}` : "not recorded"}
              {r.stream ? ` · ${readSummary(r.stream)}` : ""}
            </span>
          )}
        </div>
      </div>
      {showOptions && <OptionsRow id={optionsId} options={options} set={setOptions} kind="http" binary={tab.binary} />}
      <Split id="repeater" dir="row">
        <HttpView title="Request" value={raw} onChange={setRaw} binary={tab.binary} ranges={ranges} />
        {raced ? (
          <Split id="repeater-race" dir="col" initial={0.35}>
            <DataTable
              rows={rows}
              columns={RACE_COLUMNS}
              rowKey={(x) => x.idx}
              selected={raced.open}
              onSelect={(x) => openRaced(x.idx, raced.result)}
              rowClass={(x) => (x.differs ? "race-differs" : undefined)}
              initialSort={{ key: "idx", desc: false }}
            />
            {response}
          </Split>
        ) : (
          response
        )}
      </Split>
      {poc && <PocDialog kind={poc.kind} source={poc.source} close={() => setPoc(null)} />}
    </div>
  );
}
