# GUI

`gui/` is an optional desktop app (Tauri 2 + React + TypeScript) on top of the same engine.
The CLI stays the primary interface; the GUI is a workbench for a human working next to it
(or next to an agent driving the CLI or MCP server on the same project file).

## Architecture

```
React UI (gui/src)  --invoke("cli")-->  Tauri shell (gui/src-tauri)  --spawn-->  brainproxy --format json --project P ...
                    \--fetch /api/cli--> Vite dev bridge (npm run dev only) --/
```

- **Every engine call is a CLI invocation** returning the JSON envelope, exactly like
  `mcp serve` runs tools. The GUI has no second code path into the engine: scope checks,
  errors, and output are the CLI's, and anything the GUI can do an agent can do too. The
  one exception is temporary engagements (below): the shell itself creates and deletes
  their folders, because nothing reachable from the CLI or MCP may make a project that
  deletes itself.
- The shell (`src-tauri/src/main.rs`) runs the CLI with `cli(project, args, stdin, env)`.
  The binary is `$BRAINPROXY_BIN`, else a `brainproxy` next to the app executable (bundle
  the sidecar there), else `brainproxy` on PATH.
  - `stdin` is bytes (a number array, `Vec<u8>`), written to the child unchanged; `api.ts`
    sends text as UTF-8. Bodies the CLI returns as base64 are shown one char per byte
    (`bodyText`), and `textBytes(text, true)` turns them back into the same bytes, so
    Replay, intercept forwarding, the Fuzzer, the Decoder, Hex, and byte counts keep binary
    bodies exact.
  - `env` adds variables to the child, only names starting with `BRAINPROXY_SECRET_`, for
    secrets that shouldn't be in argv (visible in `ps`).
  - Every call also gets `BRAINPROXY_CLIENT=gui` (the Vite dev bridge sets it too), so what
    the CLI records, and what the proxy and jobs it starts record, is marked as the app's
    (origin `gui`). Traffic shows it in the **By** column (app, CLI, agent); for a proxy entry
    that is who started the proxy, and hovering it shows the client's address. An agent's
    `intercept forward` or `rules add` against the app's proxy is recorded in the entry's
    `edited_by` and the intercept's `resolved_by`, not in this column.
  - `call` names the call, so `cli_cancel(call)` can stop its process (`cancelCli` in
    `api.ts`); it then fails with kind `cancelled`. For a command that waits on the user,
    such as the browser sign-in. The process gets SIGTERM, so a request it already sent
    is recorded as cancelled, and SIGKILL if it is still running 3 s later. Windows has no
    SIGTERM: the process is killed at once, and a sent request keeps the row written before
    it went out. A process that exits in time answers with its own envelope, marked
    `cancelled: true` (a failure gets kind `cancelled`, with its own in `error.cli_kind`), so
    its message still names the history rows; the dev bridge does the same.
- Value flags are passed as `--flag=value` and free-text positionals after `--`, so values
  starting with `-` aren't read as flags.
- Messages the GUI edits or resends are loaded with `--max-body=2000000`. One larger than
  that arrives truncated; the GUI then refuses to send it to Replay or the Fuzzer and shows
  an intercepted one read-only (forward or drop it as is).
- `npm run dev` also serves the UI to a plain browser: `vite.config.ts` adds `POST /api/cli`
  and `POST /api/cli-cancel` (dev server only; cancelling sends SIGTERM, then SIGKILL after
  3 s). It runs `../target/debug/brainproxy` unless `BRAINPROXY_BIN` is set.
  - The bridge runs any command, with none of the MCP limits, so it answers only a localhost
    Host whose `X-Brainproxy` header is a random token made when the dev server starts. It is
    printed under the server's URLs (`brainproxy dev bridge: open http://127.0.0.1:5173/#bridge=...`);
    open that link. `api.ts` keeps the token for the tab (sessionStorage) and takes it off the
    address bar. The fragment never reaches a server, and no page or file the dev server serves
    holds the token, so an agent that can reach the port through `send` can't learn it.
  - Requests with brainproxy's own `User-Agent` (`brainproxy/...`) are refused as well.
- Live data is polled (`ui/usePoll.ts`, paused while the window is hidden): history every
  1.5 s with `history list --after <last id>` (with a contents search or a query on, the rows each poll
  adds are then searched with `history list --contains TEXT [--ignore-case]` or `--filter QUERY`
  `--after <searched up to>`, so a new row shows only once it is known to match; `views/trafficFilter.ts`), proxy status every 2 s, the intercept queue
  every second while its tab is open, and in Proxy › Event streams the streams every 2 s (`sse list --newest`) and the
  selected stream's new events every second (`sse events ID --after <last id>`; `views/sse.ts`), so an open stream fills in. Polls can overlap; an older one that answers after a
  newer one's answer is dropped, so a slow poll never puts back a stale state (a failed poll
  changes nothing, so an older answer still lands after it). The project is SQLite in WAL mode,
  so the GUI, the proxy, background jobs, and an agent share it safely.
- The app's proxy: every place that starts the proxy (opening a project, the pill, Open
  browser, Settings, Record a login, Access's live restart) goes through `views/proxyPort.ts`,
  which records the pid `proxy start` returned in the store's `proxy` control. Closing the
  project or the window stops the proxy with
  `proxy stop --pid`, which stops it only if that pid is still the one running here, so one a
  shell, an agent or another container started is left alone, even if it started a moment ago. Settings moves the proxy to another port, and Access's
  live restart adds live testing to it, with one `proxy restart`, which holds the project's
  proxy record from the stop to the start, so a `proxy start` from a shell or an agent fails
  instead of getting in between; if the new proxy doesn't come up, the CLI starts the old one
  again where it was. The control keeps the proxy the app's at its new pid (or the pid it went
  back to, from the error's `data`, not its wording) and marks the restart: Open browser,
  Record a login and Start proxy wait for it, and the pill and Access's live restart ask to try
  again. A failed restart reports where the proxy is from a fresh `proxy status`.
- Every start also uses the rest of Settings › Proxy (`views/proxyMode.ts`): who can connect
  (`--listen=127.0.0.1:PORT`, or `0.0.0.0:PORT` after a warning that anyone on the network can
  then use the proxy, with the project's auth profiles, session rules and platform auth),
  `--invisible`, and a `--redirect=ORIGIN` that `engagement check` must allow each time it is
  saved. The port is kept for every project, in the app; the rest in the project file
  (`proxy setup show/set`, one write that replaces the whole setup), so it goes with the file
  (Save as…, a copy) and a file made at the same path starts without it. MCP calls can't save
  every interface, invisible mode or a redirect. Access's live testing, starting a proxy that is off, uses it too.
  On a wildcard address the proxy pill says "open to the network", a project that starts its
  proxy that way when it opens says so in a toast, and Settings › Proxy warns and says other
  devices use this computer's LAN address on that port.
  A running proxy that differs is restarted with them on request with one `proxy restart`, like a
  port move, keeping
  its other options (and an address that already fits, such as `[::1]`).
- The GUI is built on its own (`gui/src-tauri` is its own Cargo workspace, not a member
  of the root one), so the CLI build and CI need no webview or Node.

## Welcome screen

"New engagement" creates a project and its write-once scope in one step: name, project
file location, targets (one per line; pasted URLs are reduced to host[:port]; each line is
checked and shown as a chip), optional exclusions, an explicit note that the scope can't
change later, and an "I have permission to test these targets" check. It runs
`engagement start` on the new file and opens it. Recent and existing projects are below.

### Temporary engagements

"Temporary engagement" (desktop app only) is the same form without the file step. The
project goes in a RAM-backed folder where the OS has one and is deleted when the user
discards it. Only the shell (`src-tauri/src/temp.rs`) creates or deletes these folders: the
CLI has no command for it, so a project a script or agent starts always keeps its file.

- **Where:** `$BRAINPROXY_TEMP_DIR`, else on Linux whichever of `$XDG_RUNTIME_DIR` and
  `/dev/shm` (tmpfs, not read-only) has more room, else the OS temp folder, which is on disk
  (the UI says "in the temp folder" then). Inside it, a per-user `brainproxy-temp-<uid>`
  folder (`0700`; refused if someone else owns it, others can access it, or it is a symlink),
  and one folder per project: `temp.bpdb`, the marker `temp.json` (when it was made, by
  which pid), and `owner.lock`. A project counts as temporary only by this layout, and only
  such folders are ever deleted.
- **Creating:** `temp_create` makes the folder and locks `owner.lock` for this app; the UI
  then runs `project init` and `engagement start` on `<folder>/temp.bpdb` like any project
  (discarding it if the scope is refused). Temporary projects never go in Recent.
- **While open:** the top bar shows a `temp · in memory` / `temp · on disk` badge (click:
  Save as…), and the sidebar and Settings › Project have *Save as…*: `project save --output
  FILE` (refused inside a temp folder, `temp_is_inside`), then discard, then open FILE.
- **Discarding:** Switch project or closing the window asks first (an in-app dialog,
  `ui/Confirm.tsx`, since native ones differ per OS; its `ask` takes typed answers such as a
  saved filter's name, because the macOS webview has no `window.prompt`). `temp_discard` then runs `project stop`
  (proxy, OOB listener, jobs and fuzz runs; it deletes nothing) and, once everything has
  stopped, deletes the folder. If something won't stop, the folder is kept.
- **Leftovers:** the OS releases `owner.lock` when the app exits or crashes, so a folder
  whose lock can be taken belongs to no running app. The welcome screen lists those
  (`temp_leftovers`, which keeps them locked so a second window doesn't offer them too):
  "Unsaved temporary engagement … from <date>" with *Save as…* (save, delete the temporary
  one, open the copy) and *Delete* (asks first). Nothing is deleted unless the user chooses.

## Layout

Top bar: brainproxy, the project and its engagement scope chips; on the right, while an
agent's change that narrowed what the proxy records (`proxy status`'s
`recording_narrowed_by_agent`) hasn't been changed by a person since, a "Recording narrowed by
an agent" pill (when and what in its tooltip; it opens Target › Scope, which shows the same
notice, a *Keep as it is* that reads `scope show` again and, if the flagged changes are still
the ones shown (`sameFlagged`), saves each flagged setting unchanged (`views/recording.ts`
`reviewCommands`), or else reloads the tab and says so without saving, and the latest changes to the proxy scope and the pass-through list from
`scope show`, with every earlier one an agent made or that narrowed recording; the pill reloads that tab even when it is showing, keeping edits not saved yet);
likewise a "Routing changed by an agent" pill for `routing_changed_by_agent` (an agent's change
to upstream proxies, host overrides or client certificates; `reroutedNotice`), whose notice on
the Scope tab has its own *Keep as it is*, which reads `scope show` again in the same way and runs
`connection review`;
then the intercept and proxy pills (the proxy pill starts/stops `proxy start` on the address and with the options
set in Settings › Proxy, 127.0.0.1:8080 by default) and the theme toggle, and **Open browser**: a menu of the
installed browsers (`browser list`) that starts the proxy if needed and runs `browser open`,
a separate browser instance in a per-project profile (`<project>.browsers/<id>`) going through
the proxy, loopback included; Chromium-based browsers trust the brainproxy CA in that profile only (by its key, via
`--ignore-certificate-errors-spki-list`), Firefox gets the proxy prefs and a one-time CA import
note. Traffic hides requests refused as out of scope by default (mostly browser background
calls), and so does the Site map ("In scope only"); the proxy never holds an out-of-scope
request for interception. Tools sit in a grouped, collapsible sidebar, with the clickable
AssertiveInfosec logo above Collapse and on the welcome screen (just the mark when collapsed; links open in the system browser
via tauri-plugin-opener, limited to assertivesolutions.io); tools with several parts have sub-tabs.
Views stay mounted when hidden, so state (selection, edits, Replay tabs) survives switching;
Replay tabs are also kept in the project file (below).

**Command palette and shortcuts** (`ui/actions.ts`, `ui/chords.ts`, `ui/fuzzy.ts`, `ui/useActions.ts`,
`ui/Palette.tsx`, `views/Keyboard.tsx`). One registry holds the app's actions: each view adds its own
while mounted with `useActions` (id, title, group, default chord, where it applies: anywhere, one view,
the message editor or a dialog; whether it may run while typing; hidden or disabled with a reason, read
from the latest render), so a new feature lists itself. ⌘K / Ctrl+K opens the palette: fuzzy matching on
the title (then the group and keywords), arrow keys and Enter, each entry with its shortcut, recently
used first; it lists the actions for anywhere and for the view that shows, Go to for every view, sub-tab
and Settings section, and Recent projects (opening one asks what Switch project asks). An action runs
once the palette has closed, through the same function as its button, so its questions still come up.
A single window keydown handler (`useShortcuts`) runs the bound action for the view that shows, a view's
own before a global one; it does nothing while a modal dialog is open, for a key held down, while
composing (IME), while a right-click menu is open, or while typing in a text field unless the action is
meant to run there (`typing`: any field, or `"editor"`: only a multi-line editor; Forward is neither, so ⌘F stays find
while a held message or the filter is edited, and the button or the palette forwards from there) and the
chord holds Mod or Ctrl, or Alt except on macOS where Option types characters (`mayRunWhileTyping`;
`matches` applies the same rule). The palette runs an action as the registry has it when it runs,
not as its row showed it; tables ignore arrow and page keys with a modifier, so those reach shortcuts. Replay's Send and Stop are defined hidden
(`define`) and each HTTP tab adds the live ones, so Settings lists them with no tab open; views tell the
palette when an action's title or state changes (`actionsChanged`). The editor's encode/decode and the cURL dialog's open are
defined in the registry (`define`) and matched where they happen (`matches`). Chords are written
`Mod+Shift+K`, Mod being ⌘ on macOS and Ctrl elsewhere (Ctrl is the Control key on macOS only);
letters, digits and punctuation are named by `KeyboardEvent.code`, AltGr and the Windows/Super key
make none. Settings › Keyboard lists every bindable action with where it applies, records a new chord,
refuses Esc, plain Tab, plain moving keys and the window's own (copy, paste, undo, quit, ...), finds
conflicts (two actions that one key press can reach: `overlaps`) and offers to take the chord from the
others, clears, resets one or all (after asking). Bindings are per user: only the changes from the
defaults, in local storage (`shortcuts`), like the theme and Recent.

| Group | Tool | Parts | CLI used |
| --- | --- | --- | --- |
| Recon | Overview | Guided scan (below), a new-version card when brainproxy has an update (checked daily unless turned off in Settings › Rules & Updates; download, open installer), rules and checks card (ZAP rule data and Nuclei templates: status and one-click download; at the top while either is missing), issue counts, recent findings, tasks, history stats | `job list`, `query`, `scan active --crawl`, `scan data status/update`, `checks status/update --background`, `update check/download --kind gui` |
| Recon | Site map | Host → path tree with issue dots (crawl/scan/replay a node, copy a request as cURL), *Import API (sends each once)…* (an API definition's operations sent live once each and recorded, below), engagement and proxy scope | `query`, `history show`, `crawl`, `scan active`, `import api` (`--dry-run`, then `--background`), `job status/stop`, `engagement *`, `scope *` |
| Capture | Proxy | Intercept (held queue incl. WebSocket messages, edit, forward/drop, a filter-language query picking what is held, from a saved Traffic query or typed), Traffic (a row recorded before its response came is read again until it has one, for up to a day: `views/trafficPending.ts`; filters, a contents search inside requests and responses (**Aa** toggles match case, **.\*** a regex; it runs to the newest row however many match, and from 10,000 the toolbar says how many are loaded), a query in the filter language, saved filters kept in the project, request/response (an exchange a match-and-replace rule changed has both versions of each: *Before rules*/*Sent*, *Received*/*After rules*), copy as cURL; **Export…** (`views/TrafficExport.tsx`, `views/trafficExport.ts`): what the Traffic filter shows as a HAR file, the whole filter sent as one `--filter` query (with `--contains`, and `--ignore-case` when **Aa** is off and `--regex` when **.\*** is on, for a contents search) so rows not loaded yet are included, up to 5,000 rows (the toast says when more matched), secrets masked unless *Keep secrets as recorded* is confirmed, more values to mask; right-click to scan a request after a confirmation, test it in Access, highlight it and remove the highlight, *Create finding…*, or *CSRF proof of concept…* and *Clickjacking proof of concept…* (`views/PocDialog.tsx`, `views/poc.ts`: the page's HTML shown as text, never rendered, with its warnings, Copy, Save…, and Open in browser… after a confirmation that opening it sends requests outside the scope checks, which writes it to the temporary folder as `brainproxy-poc-*.html`, the only name there the opener may open)), WebSockets (connections: the newest 5,000, then new ones and changes to open ones every 2 s, older pages at the end of the list or with *Load older* (`ConnList` in `views/ws.ts`); messages both ways, payload viewer (binary messages open in Hex), send to Replay: a connection's first 20 text and binary messages it sent (`connectionMessages`), or one message, binary ones with their bytes exactly (`replayMessage` in `views/ws.ts`: hex, or base64 over 16 KB)), Event streams (server-sent event streams, their events as they arrive, data viewer, a TRUNCATED note for one cut at the cap, send to Replay) | `intercept *` (`intercept enable --filter`), `history list/show/note/tag`, `history list --contains [--ignore-case] [--regex]`, `history list --filter`, `history filters list/save --if-revision`, `history export har --filter [--contains [--ignore-case] [--regex]] --limit --output [--force] [--no-redact \| --mask]`, `scan active --history-id [--include-methods] --background`, `checks status`, `ws list --newest`, `ws list --after`, `ws list --state=open --after`, `ws list --newest --before` (older pages), `ws messages` (`--opcode text` and `--opcode binary` for a connection's Send to Replay), `sse list/events/event`, `findings add`, `poc csrf --history-id [--technique] [--auto-submit] [--drop-param] [--output [--force]]`, `poc clickjacking --history-id [--opacity] [--decoy] [--output [--force]]` |
| Attack | Replay | Tabs, raw request editor, response, back/forward through sends; auto URL-encode on send (request line and form bodies: only characters invalid in a URL, structure kept); an **Environment** picker (below); ⌘U / ⌘⇧U encode or decode the selection in any editor; **+ cURL** opens a pasted curl command as a tab and *Copy as cURL* copies the request with the tab's options (both below); Race and Send in order (below); per-tab Options (`views/replayOptions.ts`): HTTP/2, send as typed (`--verbatim`, HTTP/1 only so greyed out with HTTP/2: no Content-Length update, no auto URL-encode, the head's line breaks sent as CRLF and the body as the editor holds it), CRLF body (the GUI writes a text body's line breaks as CRLF; no CLI flag), SNI, timeout, verify TLS, don't record, with the ones that aren't the default as chips on the toolbar; a step sent with other options than the tab now has says which; Stop cancels a send still waiting (`cancelCli`) and says it may have reached the server (history has its row marked cancelled, or on Windows with the pending error, and the rows the CLI names when it answered in time); a send in flight and its result stay with its tab across tab switches (`views/replayCalls.ts`), and closing the tab or the project (or quitting) stops it, after asking. WebSocket tabs (**+ WS**): handshake editor, messages separated by `---` (`--- hex` or `--- base64` starts a binary message written that way, `--- text` a text one, which may then be empty; a message line that would read as a separator is shown and typed with a backslash before it; `views/ws.ts` splits the box, decodes each binary message and passes it to `ws send` as base64, and the box's toolbar counts the messages or names one that doesn't decode, which stops the send before anything goes out), listen time and stop regex, the same options except HTTP/2, as typed and CRLF body, Stop, the conversation with a payload viewer (binary messages as hex and printable ASCII in the list, opening in Hex when the selection moves from a text message to a binary one, and back to Raw the other way; `views/ws.ts` decodes only the start of each payload for the list). *Create finding…* for the request and its last send. *CSRF PoC…* (and the palette's CSRF and clickjacking proof-of-concept actions) opens the proof-of-concept dialog for the request as Send would send it, as in Traffic. A tab opened from a finding highlights its payload in the request editor (`views/payloadMarks.ts`: what the attack changed against the request the scan started from, else the payload as typed, percent-encoded or JSON-escaped; each mark is found again after an edit, or dropped) and has *Compare with baseline* (below). Tabs are kept in the project, and changes made elsewhere (an agent, the command line, another window) are merged in by tab id while Replay is shown (below) | `findings verify ID --request - [--allow-unsafe]` (Compare with baseline), `send --target T [--http2 \| --verbatim] [--sni] [--timeout] [--verify-tls] [--no-store] -` (with `--race N` for Race, `--also @request:I` for a group of tabs, `--sequence single\|separate` for Send in order), `history show` (a raced response), `ws send --target T --input-json [--sni] [--timeout] [--verify-tls] [--no-store]` (handshake and messages on stdin, binary ones as `{"base64": ...}`), `replay tabs list`, `replay tabs list --summary` (every 2 s while Replay is shown), `replay tabs save --if-revision`, `findings add`, `poc csrf --file - --target T`, `poc clickjacking --url`, `environment *` |
| Attack | Fuzzer | §positions§ (manual or auto), attack types, built-in lists (`wordlist:NAME`), lists/numbers/files with processing, generators (brute force, dates, null, case, substitution, bit flip, usernames, copy, extract, OOB tokens while the listener runs; payload model in `views/fuzzPayloads.ts`), grep/extract/status match, an **Environment** picker for the template (below), Discover content preset; live results with baseline and outliers; pause, resume, and resume a stopped or failed run from where it got to; past runs | `wordlists list/show`, `oob status`, `environment *`, `fuzz run --background`, `fuzz status/results/list/stop/pause/resume` |
| Attack | Scans | Tasks (live progress, stop), *Quick checks* (`views/QuickCheckPanel.tsx`, `views/quickChecks.ts`: the feed's checks for current vulnerabilities, all or those ticked, on the listed sites with an optional login, most serious first, searchable, with the feed's *Update*: `checks list brainproxy --tags quick-check`, `checks update --source brainproxy`, `scan active URL... --no-rules --quick-checks [--check-ids=] [--auth=]`), new scan (crawl and audit, audit everything recorded, or specific URLs; downloaded Nuclei templates included by default at high severity and up, adjustable; *Host-header test*, which passes `--host-header-test` for the record (rule 100010 runs in the app either way; through MCP it needs the flag): `views/scanJobs.ts`; *Keep only attack requests that back a finding*, a project setting) or crawl, either with *Run JavaScript (browser)* for single-page apps (greyed out without a Chromium-based browser), passive and active rules (the last passive source can't be switched off; a passive check written as a script is listed as `script:NAME` and switched on and off like the others; a passive scan's toast says when one failed: `views/scriptChecks.ts`; *Add script check…* and the script checks list (`views/ScriptChecks.tsx`) test a file on a history row, add it pinned by the sha256 the test read, name a changed file again, and remove one after a confirmation; under *Active*, *Add active script…* adds a JavaScript active check, marked as one that sends requests, with what it runs once for: its test previews the requests it would send, and sends them only after a preview of that file, row and setting and a confirmation that names the site; the dialog and the switch say that an agent's scan may run it too; each active script is switched on and off in its list, *New scan* and *Policies* tick the ones to run (one that is off, changed or gone says so), and a finished scan lists what each did and whether its findings could be taken as gone: `views/scriptChecks.ts`), saved scan policies (per-rule on/off, strength and threshold; picked in new scan; opt-in rules, marked in the policy and Rules tables, stay off until ticked, ticking one asks first, and new scan lists the ones it leaves out with why: `views/scanPolicy.ts`), a finished scan's skipped rules with the reason | `job *`, `scan active/passive/rules/enable/disable/sources/prune`, `scan script list/test/add [--sha256] [--active]/remove`, `scan script test --active [--send]`, `scan enable/disable active-script:NAME`, `scan active --scripts`, `scan policy save --json` (`scripts`), `scan policy list/show/save/remove`, `scan active --policy`, `scan active --host-header-test`, `crawl`, `crawl --browser`, `scan active --crawl --browser`, `browser list` |
| Attack | Access | Access control across users: start a run (identities from the auth profiles plus an anonymous toggle, an optional owner, and all credentialed history, one site, a tag, a SQL condition, or the requests sent from Traffic), or restart the proxy with live testing; a run picker; the run as a grid of requests by identities, cells coloured by verdict (bypass high/medium/low, public, different, inconclusive, enforced, error) with skipped rows marked, filterable by verdict, rows with an issue only by default, static assets and skip paths hidden behind a box, and what a run left out next to the legend; the project's skip paths edited in place; click a cell to see the owner's baseline and that identity's response (or requests) side by side, or open both in Diff | `auth list`, `authz run --background` (with `--history-id`, and the opt-ins asked for, for requests from Traffic; `--include-static`), `authz list/matrix --all/results`, `authz skip list/set`, `job status/stop`, `history show`, `proxy status/start/restart --authz`, `proxy setup show` (a proxy that is off) |
| Results | Findings | Issues grouped by type and risk (each under its own title where it has one, with its CVSS score), detail, evidence, triage from the keyboard (below); issues rearranged (`views/IssueDialogs.tsx`, `views/issueTools.ts`, `views/cvss.ts`; right-click an issue, *Issue ▾* on a finding, or the palette): *Rename issue…* and *Reset title*, *CVSS rating…* (a CVSS 4.0 vector typed or picked metric by metric, checked as it is typed against the metrics and values the CLI takes, which a test reads from `cvss.rs`; the dialog shows the issue's current score, the CLI scores the vector when it is saved and the toast says the score; an unrated issue's untouched starting vector, which scores 0.0, isn't saved), *Merge into…* (pick the issue its findings move into; it warns when the issues come from different alerts, since an issue with no title of its own is then listed under one of its findings' names, when an emptied issue has its own title or CVSS rating, and when a whole-issue decision or rating will apply to the merged issues' new findings or stop applying; more than 500 issues merge in batches, and when a later batch fails the error says how many were merged and the list is read again to show them) and *Split…* (tick the findings that move to a new issue, with an optional title; at least one stays, at most 2,000 move at once, and the issue is read again just before, so findings moved elsewhere meanwhile aren't split out of their new issue), and with findings ticked (those shown), *Merge their issues…* (keep one of their issues) or *Split off…*; each is a modal dialog, and the list, the issues and the open finding are read again after it, with the issue the findings moved to opened (a moved finding's write-up box waits for its new issue's write-up); the search also finds an issue by its own title; *New finding…* for an issue found by hand (also *Create finding…* from Traffic and Replay), which can be edited in place (*Edit…*, below) and removed again; *Rate…* (`views/RateFindings.tsx`, logic in `views/findingRating.ts`; also **Shift+R**, and *Rate…* in the bar over ticked findings) rates a scanner finding's risk and/or confidence with a reason, in place of the scanner's (one finding sends only the parts changed, or both when only the reason changed, which keeps the scanner's rating as the person's; several start with each part *as it is* and send what is picked; findings added by hand are left out, as they have their own risk), optionally for its whole issue and the findings a later scan adds (the parts then start from the issue's own rating and are sent as picked, since `findings rate --issue` stores what it is sent), or clears the rating (a batch that fails stops there, and the toast counts only the batches that went through); a rated finding is tagged *rated* in the list (the scanner's rating in its tooltip), shows *rated · scanner said …* by its risk and a *Rating* line (who, when, why, and the scanner's risk and confidence), and an issue rated as a whole says so with *End it*; the risk chips count the rating; *Ticket ▾* copies a finding written up for GitHub (Markdown) or Jira (its `{noformat}` description) and records the link of a ticket filed for it; *Repro pack…* saves `findings repro`'s JSON; *Compare with/without payload* (below); *Suppress…* on a scanner's finding (`views/Suppressions.tsx`, `views/suppression.ts`) adds a suppression rule started from its alert, host and port (the scheme's default too, so a rule made on one service doesn't hide another's findings), path (as the CLI matches it: percent-encoded, without `;name=value` path parameters) and parameter, with a reason, and says how many findings it marked and when the finding it came from stays as it was (someone triaged it); the toolbar's *Suppression rules* (also in the palette) shows how many rules there are and how many findings they hold, and lists each rule with what it matches, its reason, who added it and its findings, with *Remove…* (and *Also open its findings again*); a suppressed finding says which rule marked it, or that the rule was removed since; *Re-rate future findings…* on a scanner's finding (`views/AlertFilters.tsx`, `views/alertFilter.ts`; also in the palette) adds an alert filter started from its alert, host and port, path and parameter, where the host can be cleared for any host and a URL regex and parameter regex added, with the risk and/or confidence it gives and a reason, and says how many findings it re-rated and why the finding it came from kept its rating when it did (someone rated it, it is triaged, or an older filter rated it first); *Alert filters…* in the palette lists each filter with what it matches, what it gives, its reason, who added it and how many findings still have its rating, with *Remove…* (and *Give its findings the scanner's rating back*); a finding a filter rated says *Rated by filter N* in its *Rating* line, with a link to the filters, and the list's *rated* tag says the filter; **Report…** (`views/ReportBuilder.tsx`, `views/reportSpec.ts`): audience, sections, branding (with or without the closing "Made with brainproxy" line) and format (HTML, PDF, Word, Markdown, JSON, CSV, SARIF, DefectDojo) with a live HTML preview (the report goes by issue: a section per issue under its own title, with one proof exchange and a table of the places it was found), which findings (triage state, minimum risk and confidence, source, a host with findings), secrets masked unless *Quote secrets as recorded* is confirmed, more values to mask, drafts in or out, *Say who recorded and triaged each finding (internal)* (`--provenance`, off by default: which client, and each agent's trail, are for an internal review), how many findings the report holds when the limit cuts it and how many its state filter leaves out, by state and by who set it (a person, an agent, the scanner; from `report json`'s `summary.left_out`), saved layouts (save, load, delete after a confirmation), and the executive summary (write, clear, *Mark reviewed* for the text on screen) | `findings list --all --limit --offset` (in pages), `findings show/mark/add/edit/remove/timeline/trail`, `findings mark ID... --state` (bulk, in batches of 500), `findings mark ID --note`, `findings mark ID --state --note --if-state` (accepting a suggestion), `findings dismiss ID --event EVENT_ID` (dismissing one), `query` (once, the suggestions an older build dismissed in localStorage that still wait), `findings rate ID... [--risk] [--confidence] --reason` and `findings rate ID... --clear` (in batches of 500), `findings rate --issue ID ... [--clear]`, `findings retest ID [--allow-unsafe]`, `findings issues --state --limit` (titles, CVSS ratings and whole-issue decisions, read on their own 30-second poll, at once after an issue is changed or rated here and when the list names an issue they lack; a failed read keeps the last ones and doesn't hold up the list), `findings issue show/narrative/review`, `findings suppress add --alert= --host= [--path-prefix=] [--param=] --reason=`, `findings suppress list`, `findings suppress remove ID [--reopen]`, `findings filter add --alert= [--host=] [--path-prefix=] [--url-regex=] [--param=] [--param-regex=] [--risk=] [--confidence=] --reason=`, `findings filter list`, `findings filter remove ID [--unrate]`, `findings issue title ID -- T` ("" resets it), `findings issue cvss ID -- VECTOR` ("" removes it), `findings issue merge INTO FROM...`, `findings issue split ID... [--title=T]`, `history show`, `findings edit ID --input-json [--replace-text] --if-revision REV`, `findings verify ID [--allow-unsafe]`, `findings ticket --to github\|jira [--record URL]`, `findings repro --output --force`, `report KIND --output --force` and `report html --max-evidence` (the preview), both `--limit 500` (with `--risk/--confidence/--state/--source/--host`, `--mask` or `--no-redact`, `--drafts`, `--provenance`), `report json --limit 1 --no-evidence` (what is left out), `report-profile list/save/remove`, `report-summary show/set --file=-/review`, `query` (the hosts with findings) |
| Results | Callbacks | OOB listener start/stop, payload generator, interactions with raw detail | `oob start/stop/status/payload/poll` |
| Tools | Codec | Stacked encode/decode/hash steps, including gzip, zlib, and raw deflate (Brotli decodes only). **Smart decode** finds the layers (URL, Base64, hex, HTML, JWT, gzip, zlib) and puts them in as steps to check or change, stopping at JSON; its note says if the 8-layer limit or a decompression bomb stopped it | `encode`, `decode`, `hash`; Smart decode: `decode auto -` (its `steps` and `stopped`) |
| Tools | Diff | Items sent from other tools or pasted; line/word/byte diff side by side or unified | client-side diff; `diff A B` for two history entries |
| | Settings | Auth profiles (including platform auth: Basic, Digest, NTLM; a TOTP secret for one-time codes; with macros built from Traffic or pasted raw requests, a step's request edited in the message editor with `{{name}}` put in for an earlier step's value, edited in place (*Edit…*: steps reordered, taken out, added from Traffic or pasted, their requests edited, extractors, the name), and session rules; *Record a login* also records the page's steps for a login only a browser can repeat, asks for the TOTP secret when a code was typed, and with *The login uses a passkey* puts a virtual authenticator in the recording browser, see `views/recordLogin.ts`; a recorded profile shows its browser steps and passkeys, never a key), match & replace (`views/MatchReplace.tsx`, `views/matchReplace.ts`: the **Environment** the rules use (below), structured locations, what a rule applies to, a host condition, a Content-Type condition on a response rule, a replacement that is text or a script file (chosen with the file dialog, added after a confirmation that names it, listed as `script NAME` with why it is not applied when its file changed), a *Whole request (script)* location whose script may change, block or answer a request (the tester shows what it did and its answer; Traffic marks an answered row `200*` with a *script answer* tag and a note over the response, and a blocked one *blocked*; Findings tags a finding raised from a script's answer *script answer* and says so over it), a tester that sends nothing and says when a script failed, *Edit…* (or a double-click) to change a rule in place, copy as JSON and import, which names the scripts the rules would run; a *Response preset* picker (`views/rulePresets.ts`) adds a preset's ready-made rules, says beside each whether it is added already (one added from the CLI with `--host` has rules of its own and counts as not added), and its rules show in the table as any other), intercept options, proxy (status, start, the port, who can connect, invisible mode and a redirect the app uses, and restarting with them, setup for browsers/curl/shell), connections (upstream proxies, host overrides, client certificates, TLS pass-through, check a target's route), TLS/CA (create, copy and regenerate the CA; *Install in system trust store…* asks first in a dialog that says what it changes on this OS, checks with `ca export` that the CA is still the one shown, then runs `ca install-system` on Windows (the user's Trusted Root store, after Windows' own warning) and Linux (needs root; the dialog also shows the `sudo` commands to run instead), gives the command to run on macOS, where the CLI can't, and shows how to take this CA out again by its thumbprint, since the CLI has no remove; see `views/systemTrust.ts`), rule data and *Checks and feed tools* (`views/FeedTools.tsx`, `views/feedTools.ts`: check template files or a folder, verify a feed folder, make a signing key with a save dialog, sign a folder; it says that a feed signed with your own key won't verify, since the keys a build trusts are compiled in), project, keyboard (shortcuts, above), open source licenses (credits and NOTICE) | `auth *` (incl. `auth record start [--passkey \| --passkeys-from]`, `auth record finish [--save]` with `BRAINPROXY_SECRET_TOTP`, `auth add --keep-password --keep-totp --keep-recorded` (an edit that leaves the password empty keeps the stored one), `auth macro add/run/remove` (a step given as text as `--step ORIGIN=FILE`, its file staged privately for the call), `auth macro show` and `auth macro edit --step step:N --extract --rename --if-revision REV` (Edit…), `auth rule add/remove`, `query` for the Traffic picker), `rules *` (incl. `rules test`, `rules import -`, `rules edit ID --if-revision REV`, `rules presets list/add`), `environment *` (Match & replace), `intercept status/set` (intercept options), `proxy status/start/stop/restart` (incl. `--invisible`, `--redirect`), `proxy setup show/set`, `engagement check` (the redirect), `connection *`, `ca init/export/install-system`, `checks status/update`, `checks validate --limit -- PATH...`, `checks feed verify -- DIR`, `checks feed keygen --out`, `checks feed sign --key -- DIR` (checks and feed tools), `scan data *`, `project info`, `project save` (temporary engagements), `engagement show` |

### Guided scan

Until a project has an active scan, the Overview opens with a four-step guided scan for
people who don't work with HTTP: the website (prefilled only from recorded traffic, and
checked with one GET before moving on, with a plain explanation if it doesn't answer or is
out of scope), login (none, or an existing auth profile, with a pointer to Settings), depth
(Quick: medium strength, crawl depth 3, 150 pages; Standard: high, 5, 500; Thorough:
insane, 8, 1500; Standard and Thorough also attack cookies (`--cookies`), URL path segments (`--url-path`) and, at their strengths, parameter and header names (`--inject-names`); once the Nuclei templates are downloaded, Standard adds those of high
severity and Thorough those of medium and above, both plus the end-of-life checks via
`--check-include-tags eol`, and every depth runs the installed quick checks; Thorough also crawls with JavaScript in a hidden browser
(`--browser`) when `browser list` finds a Chromium-based one, and says so on its card and
in the review), a saved scan policy when the project has one (`--policy`: its rules,
strength and thresholds, while the depth still sets the crawl), speed (Gentle `-c 3`, Normal, Fast `-c 30`),
and a review with warnings about replayed POST requests, attacked page addresses (at
Standard and Thorough) and real attack traffic. It runs
`scan active URL --crawl ... --background`, shows progress as "exploring" then "testing",
and ends with counts per risk level explained in plain words and a link to Findings. "I'll
set it up myself" hides it for that project.

The first step also links to the API flow (`views/ApiWizard.tsx`, with its logic in
`views/apiScan.ts`), which shares the slot and `WizardProgress`. Its file picker takes a `.har`
too (format `har`, "HAR file"); the wizard has no controls for `--keep-static` or
`--keep-credentials`, so a HAR goes in with its static assets and recorded credentials left out. It previews with `import api
SOURCE --dry-run` (with `--graphql` for a GraphQL endpoint, and `--environment FILE` once a
Postman environment is chosen), then asks for the server (the endpoint, for a GraphQL schema file)
and Postman variables, optional authentication (API key or bearer token via `auth add
--header-env|--query-key`, with the value passed as `BRAINPROXY_SECRET_API_KEY`; OAuth 2 via
`views/ApiAuthExtras.tsx`, `auth add --oauth-* --oauth-store-secrets` with the secrets in
`BRAINPROXY_SECRET_OAUTH_*` and `BRAINPROXY_SECRET_PASSWORD`, prefilled from the definition's `oauth`,
then `auth login` or `auth oauth authorize` (which *Cancel* stops), and the profile removed again
if no token comes; entering other credentials offers to remove the profile saved before; a
query key goes only to the origins it was saved for (`--key-origin`), so a server on another
origin sets it aside (`afterServerChange`): the Authentication step and the review (`PlanFacts`,
in a scan and an import alike) say so, the scan or import can't start until it's saved again or another choice is made, either of which offers to
remove the old profile once (kept, it's there to use again with its own server), and going back
to a server it covers before then, or choosing an API key again there (`chooseMode`), brings it
back; loading another definition, *Test a website instead* and *I'll set it up myself* offer to
remove each profile saved in the wizard that nothing would use any more (`leftBehind`); an
existing profile, where one holding a query
key saved in the wizard for other origins is said to run without the key (`profileKeyText`), on
that step and in the review; optional signing via `SignerBuilder` (HMAC, private key, JWT or AWS SigV4,
prefilled from a collection's `aws`) or a collection's pre-request script, shown with
`--show-scripts` before it can be chosen, with text-direction and invisible characters flagged
and written out, and a session rule), and the operations to send
(GraphQL mutations are opt-in, as MUTATION), and offers a one-request check (`import api --only N
--auth P`, which may use a GraphQL query). It runs `scan active --api SOURCE --expect-sha256 ...
[--expect-environment-sha256 ...] --only ... --background`.

*Import API (sends each once)…* in the Site map toolbar is the same flow with `mode="import"`, for
an API to work on by hand (it is not offline: each ticked operation goes to the target once): the
same definition, server, authentication and operations steps (destructive methods and GraphQL
mutations opt-in in the same way), then a review in place of depth and speed. It runs `import api
--expect-sha256 ... [--expect-environment-sha256 ...] --only ... [--include-methods ...] [--auth P]
--background -- SOURCE`, which sends each ticked operation once, in scope, and records it as history
source `import`; nothing is attacked. Its own progress card (`job status`, *Stop*) ends with how
many requests were recorded, any rejected (401/403), unanswered or out-of-scope operations, what the
passive checks found, and links to the Site map and Proxy › Traffic (shown filtered to source
`import`, `openTraffic` in `store.tsx`; a definition fetched from a URL is there too, its rows
holding the response head only, so the GUI never reads a document from history: the wizard works
from `import api --dry-run`'s output). *Hide* shows the map while the job runs, with a *Show* link
in the toolbar. The Site map keeps the job id per project, so the card comes back after a reload; a
remembered id that is gone or names another kind of job (the project file replaced since) is
forgotten. *Stop* is disabled while the job stops. One import runs at a time. The guided API scan's
first step links to it too (`openApiImport`), with the definition typed so far and the *GraphQL
endpoint* tick; that never replaces a running import, and replaces one being set up only after
asking. While `import api` is starting, the wizard can't be cancelled or replaced, so the job it
starts is always the one shown. Since an import sends as the crawl tool, its signer check looks for
a session rule that applies to crawls rather than scans, and says so when the check goes out
unsigned.

### Race

**Race ×N** next to Send in Replay (`views/race.ts`) runs `send --target T --race N [options] -`
with the tab's request, prepared exactly as Send prepares it (auto URL-encode, as typed, CRLF
body, binary bodies), and the tab's options as Send passes them (`--http2`, `--verbatim`,
`--sni`, `--timeout`, `--verify-tls`, `--no-store`; the app passes `--no-store` only when the
person ticked Don't record, and MCP refuses it). N is 2 to 1000, or up to 100 with HTTP/2 on or
a request line ending in `HTTP/2`, since `send` then uses HTTP/2 and the single-packet attack;
otherwise it is last-byte sync over HTTP/1.1. It runs under a call id (`beginCall`), so **Stop**
and closing the tab or project cancel it like a send; the CLI wrote every copy's row, with the
race's tags, before sending, so they stay grouped and are marked cancelled (on Windows, where
the CLI is killed, they keep the pending error). The toolbar names the
technique the CLI reports (and when a single-packet race couldn't put every final frame in one
packet), the spread between the fastest and slowest response, and how many differ. The response
side lists each request's status (or error), length, time since the release and history id
(failures are recorded too); rows whose status or length differ from the most common response's
are highlighted, as is every failure (when nothing came back, the most common error is the
baseline). Selecting a row opens that response (`history show ID`); the first response is opened
when the race ends. The CLI tags every row with the race (`race:ID`, `race-sync:...`,
`race-pos:I/N`, `race-partial`) and refuses a last-byte race the open-file limit has no room
for. A race is one step in ‹ › like a send. Send history and the running send or race are kept
per tab outside the tab's view (`views/replayCalls.ts`), so a race that ends after the user
switched tabs still lands in its tab. The send, race and `history show` run against the project
they started in: closing the project stops a race still running and drops its result, and the
next project's tabs start empty.

To race different requests, tick the checkboxes beside other HTTP tab titles and click
**Race G tabs** in the active tab. The active tab is always primary; checked tabs follow in
tab order. WebSocket tabs cannot join. All targets must have the same origin (scheme, host,
port); mismatches are refused before sending. The active tab's options and request preparation
settings apply to all members, including auto URL-encode, CRLF bodies and binary handling.
N is copies per tab, so G tabs produce G*N requests; N=1 is allowed for a group. All copies
of the primary precede copies of the next tab. The total limit is 1000 (100 when HTTP/2 is
selected or any member has an HTTP/2 request line), also subject to the file descriptor budget.

The primary request remains on stdin; `raceGroupArgs` adds repeatable `--also` inputs for
the others. The Tauri shell and Vite bridge stage byte-preserving files in a private temporary
directory and remove them when the CLI exits, including cancellation or spawn failure. Raw
requests stay out of argv. The whole group runs as one existing cancellable CLI call, shared
by participating tabs: **Stop** in any of them stops it. Closing a participating tab also
stops it. `results[].request` maps responses back to the originating tab; each receives its
own race step and compares its own copies, while all rows retain the shared race ID and
full-group `race-pos:I/N` tags. Switching tabs preserves the call and results as for a
single-tab race.

### Send in order

**Send G tabs in order** next to Race (`views/sequence.ts`) sends the same group, the active tab
and the ticked HTTP tabs, in tab order (left to right; a race's primary is the active tab, but
here the leftmost tab goes first), one after another with `send --target T --sequence
single|separate [options] --also @request:I... -`: each request once the one before is answered,
over one keep-alive connection (HTTP/2 with the option or a request line ending in `HTTP/2`) or
a new connection each, as the select beside it says (kept in local storage). It needs at least
one ticked tab, and the group is prepared and checked as a race group is (one origin, every tab
with a target, none already sending, the active tab's options and request preparation). The
requests go as for a race group: the primary on stdin, the others staged as files by the shell,
and the call shared by the tabs, so **Stop** in any of them stops it (`stoppedText("sequence")`).
Each tab gets one step with its own request's response from `results[].request` (`tabOutcome`),
the same shape as a send's, so the response pane shows it with no `history show`. A sequence
that stops fails with the whole result in `error.data`: a tab whose request failed shows its
error, a tab it didn't reach says where and why it stopped, naming the tabs (`stopText`), and a
toast says so too. Stopped with **Stop**, the tabs already answered keep their responses, the
tab whose request was going out shows the stopped text, and there is no toast. When the
target has platform credentials, which a sequence doesn't answer, the CLI's
`platform_auth_warning` is a toast. The toolbar tags the step with its place and the connections
(`sequenceTag`), its tooltip how far the group got and its `sequence:ID` tag. The palette
lists both choices (*Send the group in order over one connection* / *over separate
connections*, `replay.inOrderSingle` and `replay.inOrderSeparate`), defined hidden like Send and
Stop so Settings › Keyboard lists them.

### Environments

Replay, the Fuzzer and Settings › Match & replace have the same picker (`EnvironmentPicker` in
`views/Environments.tsx`, logic in `views/environments.ts`). The CLI does the replacing; the
app says beforehand what it will do. MANUAL.md ("Environments") has the rules.

- **Which:** `environment list` is read every 5 seconds while the view shows and after each
  change, so changes made elsewhere are seen. Replay keeps the choice with the tab
  (`options.environment`, sent as `--environment` by `send`, a race and a group sent in order), the
  Fuzzer for its next attacks (`fuzz run --environment`). In Match & replace it is the
  one in use (`environment use NAME`, or `--none`), for a running proxy too. One that was renamed or
  removed elsewhere stays chosen as *(missing)*, and sending with it fails. One an agent changed last says so,
  and one that can't be read (its `problem`) is listed as *(can't be read)*: the note says nothing will be
  sent with it, and Manage… shows why and offers only Remove.
- **What it will do:** `previewNote` finds the names in the request and target as the CLI does (in
  a fuzz template, position by position) and shows, in this order: a secret that can't be used (its
  `problem`, a target that isn't one of its origins, or a payload position), names the environment
  doesn't have (nothing will be sent), or what will be replaced. A secret's header and place are left to the CLI. In a binary
  tab only the head is read. Rules show why one isn't applied (a name the environment doesn't have, a secret that can't be used), from `rules list`
  (`skipped`), which is read again when an environment changes; `rulesNote`
  does the same for the rule being written.
- **Encoding:** auto URL-encode would turn `{{name}}` into `%7B%7Bname%7D%7D`, which is no variable.
  `requestToSend` keeps every name, so the CLI replaces or refuses it, encodes `{{{{name}}}}` as the
  `{{name}}` it stands for, and encodes other braces as it always did. With none chosen nothing is
  different. A target that starts with a variable gets no `https://` in front (`targetToSend`), since its value
  may have a scheme.
- **Not replaced:** a tab that sends as typed greys the picker out and passes no
  `--environment`. *Copy as cURL* and the proof-of-concept pages hold the names, and a toast
  says so. *Compare with baseline* refuses a request with any, as `findings verify` takes no
  environment. WebSocket tabs have no picker. A race and a group sent in order go to
  the first tab's target, so when any tab's has a variable, all must be the same (`groupTargetProblem`).
  When a Fuzzer target starts with a variable, an empty Host header has to be filled in (`emptyHostProblem`);
  otherwise the app fills one in from the target, in the head only (`fillHost` in `ui/message.ts`).
- **Manage…** runs `environment create`, `rename`, `remove` (after a confirmation), `set` and
  `unset`. A secret is either read from an environment variable the app was started with or stored in the project.
  Its value is typed in a password field, passed to `environment set --store-secret` in `BRAINPROXY_SECRET_VARIABLE`
  rather than as an argument, and never read back: the app shows dots, its source, and where
  it may go. Editing one with the field left empty keeps the value, under the same name. A variable being edited is
  saved to the environment it was opened in, or not at all if that was renamed or removed meanwhile. Escape first cancels the edit, then closes the dialog, whose focus comes back to it when what had it goes away. One just made or renamed is shown in the picker before the list is read again (`dialogChoices`). A variable an agent set last says so. Removing a stored secret asks
  first.

### With and without the payload

*Compare with/without payload* in a finding's detail (findings with an attack:
`views/PayloadCompare.tsx`, `views/verifyFinding.ts`) runs `findings verify ID`: the request the
scan started from and the attack go out again, now, and a strip shows each one's status,
length, time and whether the evidence is in the response, what differs in words, and which
request stood in for the baseline when the scan didn't record one. For a JWT finding on a
forged token the strip has three rows (the valid token, the forged one, and the request
without a token) and says whether the finding was reproduced instead of what differs, since the
forged token is meant to get the valid one's answer. *Diff responses* opens the
two responses in Diff (without the payload as A). A request that may change data is sent only
after a confirmation (`--allow-unsafe`), as for a retest. *Send to Replay* opens the attack
with its payload highlighted, and the tab remembers the finding: *Compare with baseline* there
sends the tab's request as Send would (auto URL-encoding, CRLF body) on stdin
(`findings verify ID --request -`), to the finding's target, says what differs in a toast and
opens both responses in Diff.

Cross-tool actions go through `store.tsx`: `sendToRepeater`, `sendToFuzzer`,
`sendToComparer` (right-click a history row, or buttons in Intercept and Findings),
`sendToAccess` (Traffic's *Test access control…*: Access opens its new-run form set to those
history ids) and `showJob` (opens Scans › Tasks on a job, e.g. from the toast after Traffic's
*Scan this request…* or *Find hidden parameters…*, which runs `params --history-id`). The arguments, which rows can be scanned (not one with no response),
and the questions asked before a scan or before Access replays a POST, a GraphQL mutation
(read from the recorded request, as the scanner reads it; a persisted query sent without its
document counts as one, and so does a compressed body at a GraphQL endpoint, which the view
doesn't decode) or a logout-like path (authz's
default `--exclude`), are built in `views/trafficActions.ts`. So are the opt-ins the CLI refuses
a named request without (`scanOptIns`: `--include-methods` with MUTATION and the method, when the scan doesn't attack it by default;
`authzOptIns`: the same, though POST too, a mutation's method as well as MUTATION (a truncated
request is only guessed to be one), and `--exclude=^$` for a logout): `scanArgs` and `runArgs` add them
only when told the question was answered yes. The Site map's *Active scan this request* asks
the same question and adds the same opt-in (`scanConfirm`, `scanOptIns`). Also `openApiImport`, `openTraffic`, and
`newFinding`, which opens Findings with the *New finding* form prefilled with a URL, method
and history entry. The table selects one row at a
time, so these act on one request. A greyed-out menu item shows why under its label
(`MenuItem.hint`); it stays focusable, with `aria-disabled`.

### cURL

`ui/curl.ts` converts between curl commands and raw requests in the UI, with no CLI call: a
paste only opens a tab, and sending it is Replay's `send` as usual, so the scope applies. An
agent sends the same kind of request with `send --url URL -X ... -H ... -d ...`; neither
direction is a CLI command or an MCP tool.

- **Paste** (**+ cURL** in Replay): reads POSIX shell quoting (`'…'`, `"…"`, `$'…'`, `\` line
  breaks), Windows cmd as Chrome's *Copy as cURL (cmd)* writes it (`^` escapes and line
  breaks), and the `printf` forms *Copy as cURL* writes (`"$(printf '…')"` only inside double
  quotes; unquoted, a shell would split what it prints). It follows curl's rules for the method
  (POST with data, GET with `-G`, HEAD with `-I`), joins several `-d` with `&`, builds `-F`
  fields as multipart, turns `-u` into Basic auth (an `--oauth2-bearer` token wins over it, as
  in curl), and keeps curl's own `Host` and `Accept` headers unless the command replaces or
  removes them (it adds no `User-Agent`). A `-H` is read only as `Name: value` (or
  `Name:value`), `Name:` (removes curl's own header) or `Name;` (an empty one), with `Name` a
  token and nothing between it and the `:` or `;`; each replaces curl's header of that name
  and goes in as curl sends it (`Name: value` as written, spaces kept; `Name;` as `Name:`),
  and a command that sets `Host` more than once is refused. Any other form (`Name : x`,
  `Name;x: y`, a space before the name) is refused, as curl reads those by rules of its own;
  write it in one of the three forms and edit the header in the tab. `-G` and `--url-query`
  add `&` only after a query that has something in it. Long options take a value after `=`
  (`--data=x`), as curl 8.16 and later do. `--http2` on an `http://` URL stays HTTP/1.1, as curl only asks such a server to
  upgrade. A URL with a space or control character is refused, as curl refuses it. A URL that
  curl's globbing makes several requests of (`{a,b}`, `[1-3]`) is refused unless the command
  has `-g`; then the brackets are sent as they are. Options that don't change the request
  (`-k`, `-s`, `-L`, `-o`, timeouts) are ignored. A proxy, `--resolve`, `--connect-to`, a Unix
  socket and client certificates are left out: the dialog lists them before the tab opens, as
  the request may then go elsewhere than curl's would, and **Open anyway** opens it. Anything
  that reads a file (`-d @file`, `-F f=@file`, `-b file`, `-T`, `-K`), shell variables or
  command substitution, a NUL byte in an argument, challenge auth (`--digest`, `--ntlm`) and
  unknown options are refused with the reason, so nothing that changes the request is dropped
  silently.
- **Copy as cURL** (Replay, and right-click a request in Traffic or the Site map): a POSIX
  shell command with every value in single quotes. A `'` or `\` is written outside the quotes
  (`\'`, `\\`), and control, bidi and non-UTF-8 bytes as `"$(printf '\NNN')"`, so a header or
  body from the target can't run anything in sh, dash, bash, zsh or fish. So do format
  characters (`\p{Cf}`: bidi controls, zero-width characters, the soft hyphen, tag characters),
  which a terminal doesn't show. A plain-text body goes in `--data-raw` (which never reads a
  file, even for a body starting with `@`); any other body (NUL, control or non-UTF-8 bytes)
  goes through `printf '…' | curl … --data-binary @-`.
  The command goes to the tab's target, like Send: an absolute URL in the request line goes in
  `--request-target`. It adds `--http2` for an HTTP/2 request, `--http1.1` for an HTTP/1.1 one
  to an `https://` target (curl would negotiate HTTP/2 there) and `--http1.0` for HTTP/1.0,
  `--globoff` for `[]{}` in the URL, `--path-as-is` for `..` segments, `--request-target` for a
  target a URL can't hold, and empty `-H 'Name:'` to remove the headers curl would add (`Host`
  too, when the request has none). Each header line goes in `-H` as recorded, as curl sends a
  `-H` line as written: spaces after the colon and at the end stay, and so does a space before
  the colon (`Transfer-Encoding : chunked`), which curl doesn't read as its own header; that one
  gets a note, as pasting the command back is refused. An empty header goes as `-H 'Name;'`
  (curl sends `Name:`, with a note when spaces are lost). A header whose name isn't a token (an
  `@`, which curl would read as a file, `;`, a control byte) is left out with a note. Notes
  also say when curl sends something else: only the first of several `Host` headers, its own
  `Content-Length` (the body's) in place of a different one, a body chunked again under
  `Transfer-Encoding: chunked`, or, over HTTP/2, no `Connection`, `Keep-Alive`,
  `Proxy-Connection`, `Transfer-Encoding`, `Upgrade` or `TE` other than `trailers`. A request
  with a `Transfer-Encoding` or a spaced `Content-Length` and no `Content-Length` of its own is
  copied with `-H 'Content-Length:'`, so curl adds none. When the copy holds `Authorization`,
  `Cookie` or an API key header, the toast says so. Replay copies what Send would send (auto
  URL-encoding included). A `--data-raw` body over 128 KB gets a warning (Linux limits one
  argument to that size); a body over 2 MB is refused.

### Replay tabs in the project

`store.tsx` keeps Replay's tabs in the project file through `replay tabs list` and `replay
tabs save` (JSON on stdin, replacing the saved set; stored under one key of the `meta`
table with a format version `v` and a revision `rev` that every save raises), with the
logic in `views/replayTabs.ts`:

- **What is kept:** each tab's title, target, request (or handshake and messages), options,
  and for a tab opened from a finding the highlighted payload (`marks`: text and where it
  was) and the finding's id, so *Compare with baseline* and the highlight come back with it.
- **Opening:** the saved tabs are read when the project opens, with new keys, and the saved
  active tab is shown. Tabs sent to Replay while they load stay, after them. Nothing is saved
  until the read succeeds, so a failed read (a toast says so) never replaces the saved set.
  A project opened again waits for the save from closing it before reading, so it never
  loads the set from before and later saves over the newer one.
- **Saving:** one second after the tabs stop changing (the editors pass their text up after
  300 ms), on the CLI in the background, so typing never waits. One save runs at a time and
  an unchanged set isn't sent again. Closing the project or the window takes the editor's
  last keystrokes and saves what is waiting; so does *Save as…*, before it copies the file.
  A temporary project being discarded isn't saved.
- **Ids:** every open tab has an `id` (`withIds` in `store.tsx`'s `setRepeater` gives a new
  tab, or a copy of one, its own), saved with it; the CLI makes one for a tab saved without,
  and lists tabs an older build saved without ids as `i0`, `i1`, ... by place.
- **Saved elsewhere:** each save passes `--if-revision` with the revision the app last read
  or wrote. If the set was saved elsewhere meanwhile (an agent, the command line, another
  window), the save fails with a conflict; the app then reads the set, merges it with its
  tabs and saves the result. While Replay is shown the app also reads the revision every 2 s
  (`list --summary`, only while the window is visible), and when the window comes back to the
  front, and reads and merges the set when it moved. The merge (`mergeTabs`) is three-way, by
  id, against the set as last read or saved: a tab added elsewhere is added at the end; a tab
  changed or removed elsewhere is changed or removed here if it is unchanged here since;
  changed on both sides, the app's stays and is saved over the other; changed here and
  removed elsewhere, it is kept and saved again; a tab the app closed stays closed. A toast
  says what came from elsewhere (`mergeNote`). Checks and saves run one at a time.
- **Newer format:** a set with a higher `v` than this build writes is shown, but the app
  doesn't save it (a toast says so), and `replay tabs save` refuses to save over it, since
  the newer fields would be lost. A tab of a kind this build doesn't know isn't opened, nor
  a message of a kind it doesn't know. Format 2 added binary WebSocket messages and 3 tab
  ids; the CLI writes the lowest a set needs, so 0.10.0 and older, which don't keep ids,
  show a set this build saved but don't save over it (and can't put back a tab closed
  elsewhere).
- **What:** per tab its kind, title, target, the request (or handshake and messages: a
  string for a text message, `{"hex": ...}` or `{"base64": ...}` for a binary one, as typed,
  so half-typed hex is kept and checked only when sent), the
  binary flag, a WebSocket tab's Listen (at most 86400 s, as `ws send --wait`) and
  Until (now kept when switching tabs too), and its send options (`options`: `http2`,
  `verbatim`, `crlfBody`, `sni`, `timeout`, `verifyTls`, `environment` (its name); `savedOptions` in
  `views/replayOptions.ts`). Never Don't record: `replay tabs save` refuses `noStore`, so a
  reopened or agent-prepared tab can't make a person's send unrecorded. The CLI checks the
  rest as the flags are: a timeout above 0 and at most a day, an SNI that is a TLS server
  name (its scope is checked when it is sent); the app leaves out an SNI or timeout that
  isn't valid yet rather than failing the save. Never responses or the send history. Text goes
  as typed, auth placeholders included, and so do live `Cookie` or `Authorization` values in
  a request sent over from history: `replay tabs list` returns them in full. Use `«auth:…»`
  placeholders in tabs that are kept.
- **Failures:** a refused save (over 500 tabs or 16 MB) is a toast, shown once per distinct
  error; the tabs stay open, and the next change or closing tries again. *Save as…* stops
  there and leaves the temporary project open (copying it would leave those tabs behind);
  switching project asks before closing without them.
- **Agents:** `replay_tabs_save` is an MCP tool that only adds tabs there (`append`; not
  destructive, sends nothing), so an agent can prepare tabs for a person to review and send
  but can't replace or clear theirs. `replay_tabs_list` is read-only and its output is
  marked untrusted, since requests often come from the target's traffic; `summary` and
  `index` page through a set larger than the server's output cap.

### Triage

Findings is worked through from the keyboard (`views/findingsTriage.ts`, registered with
`useActions` so the palette and Settings › Keyboard list and rebind them): **J** / **K** open the
next or previous finding the list shows (its group opens and it scrolls into view), and **C**
confirmed, **F** false positive, **A** accepted risk, **Shift+F** fixed, **R** retest pending
and **O** open mark the open finding (`findings mark ID --state`) and then open the next one
(the previous one at the end of the list), worked out before the mark so *Hide closed* taking
the marked one away doesn't lose the place. **Shift+R** opens *Rate…* for the open finding
(`views/findingRating.ts`): its risk and confidence as you see them, with a reason. The keys
apply only in Findings and not while typing in the note, write-up or search. The buttons mark
without moving on. The risk toggles and the state buttons are named groups whose pressed button
says so (`aria-pressed`), a group row says whether it is open (`aria-expanded`), and the open
finding is `aria-current`.

The list is read in pages of 5,000 (`findings list --all --state ... --limit --offset`, until
`truncated` is false; `loadAll` in `views/findingsPages.ts`), each finding kept once if one
added meanwhile shifts a page, up to 50,000; past that the toolbar says how many of the `total`
it shows. The risk chips count the findings the list would show with that risk on: the same search,
source, host, *Hide closed* and scan comparison (`inView`, `riskCounts` in
`views/findingsFilter.ts`); the toolbar gives issues and findings. The open finding follows the
list's 5-second poll: its state, note, timeline, write-up and request are read again
(`findings show`, `findings timeline`, `findings issue show`), so a change from an agent, a
rescan, a retest or a bulk mark shows without opening it again. A note typed for a finding and
a write-up typed for an issue are kept while other findings are opened, until saved
(`draftOf`, `withDraft`, `dropDraft` in `views/findingsTriage.ts`); the list tags a finding with
an *unsaved note*. They last as long as the window. The report preview holds the same findings
as the saved report (`--limit 500`, `REPORT_LIMIT` in `views/reportSpec.ts`).

The request pane marks where the finding is (`findingRanges` in `views/payloadMarks.ts`): an
active finding's payload, found as Replay finds it (what the attack changed against the request
the scan started from, read with `history show`, else the payload as typed, percent-encoded or
JSON-escaped), else the name of the parameter it was found in (a query or form field, a JSON
key, a header or a cookie). The pane's title says which is marked; the response pane searches
for the evidence, as before.

An agent can't change a state or note a person set; it suggests one (`findings mark ID
--suggest`, a `suggested` event). The open finding shows each suggestion still waiting in a
dashed box above its write-up, with who made it and when, and the timeline shows suggestions in
italics. **Accept** applies it as the person's own decision: `findings mark ID --state S
--note=N --if-state SHOWN`, where SHOWN is the state on screen, so a change made meanwhile is
refused (kind `conflict`) rather than overwritten; replacing a note the finding already has asks
first. **Dismiss** runs `findings dismiss ID --event EVENT_ID`, which puts a `dismissed` event on
the finding's timeline and changes nothing else, so the suggestion stops waiting on every
machine and for the command line. A suggestion stops waiting once the finding's state or note
changed after it, or it was dismissed (`pendingSuggestions`, `dismissArgs` and `acceptCommand`
in `views/findingsTriage.ts`). Older builds remembered dismissals in the window's localStorage;
when a project opens, the ids kept there that still wait are dismissed in the project once
(`moveDismissed`, a `query` and then `findings dismiss` for each) and the key is removed.

### New finding

The form (`views/NewFinding.tsx`, logic in `views/manualFinding.ts`) runs `findings add`: title,
risk, confidence, method and URL (or only history entries, whose first gives both), parameter,
CWE, history entries, description, solution and evidence. The method, URL, description,
solution and evidence go on stdin as JSON (`--input-json`), so a token in a URL from Traffic
or in the evidence stays out of the process list; the rest are arguments. From Replay, an unsent request's URL is its request line
on the target's scheme, host and port, with the path as written (`%2e%2e` is not resolved).
Nothing is sent. When the description or solution differs from the one findings of the same
title share, `findings add` refuses; the form then shows a checkbox to replace it
(`--replace-text`, which keeps the earlier text). A warning (outside the scope, a linked history
entry on another host or port, or a replaced description or solution) shows with the
confirmation. Risk and confidence are named groups whose picked button is pressed
(`aria-pressed`), the method and URL inputs have their own labels, and Tab stays inside the dialog (`ui/dialogFocus.ts`, shared with the confirmation
dialog), with focus going back to where it was when it closes. Findings added by hand are
grouped by title, tagged *by hand* (*via MCP* for one an agent added, by its `origin`:
`addedBy` in `views/manualFinding.ts`), show *Added by hand* (or *Added via MCP (an agent)*)
and their history entries instead of a rule, and have *Remove* (`findings remove`, after asking). A removed finding is kept with state
`removed`, which the list leaves out. The scan comparison leaves them out, since no scan looks
for them.

### Editing in place

A finding added by hand, a match-and-replace rule and a macro each have *Edit…*, a modal
dialog (`aria-modal`) that opens with the record as it is and saves only what changed, with
the revision it was opened at (`--if-revision`), so a change made meanwhile elsewhere (an
agent, the command line, another window) is never overwritten: the edit fails and says so.
The record keeps its id (a rule its number, a macro its name unless renamed) and its place in the list.

- **Finding** (Findings › *Edit…*, `views/NewFinding.tsx` with `edit`, logic in
  `formFromFinding` and `findingEditArgs` of `views/manualFinding.ts`): the New finding form,
  filled in. It runs `findings edit ID` with the fields that changed; the URL, method and texts
  go on stdin (`--input-json`). The dialog says the description and solution are shared by
  every finding with the title, and a changed one is saved with `--replace-text` (the earlier
  text is kept in `replaced_texts`). Under a new title they would replace the write-up of the
  findings it joins, so then `findings edit` is asked first, and the dialog offers to replace
  it when it refuses, as New finding does. The finding keeps its state, note and who added it; the
  edit is on its timeline (*Edited: risk "high" → "critical"; …*, `editedText` in
  `views/findingsFilter.ts`). A removed finding has no *Edit…*.
- **Rule** (Settings › Match & replace › *Edit…* or a double-click, `EditRule` in
  `views/MatchReplace.tsx`, logic in `draftFromRule`, `editArgs` and `editRunsNewScript` of
  `views/matchReplace.ts`): the editor's fields (shared with the row that adds a rule). It runs
  `rules edit ID` with the flags that changed, what the editor greys out left out. A new
  script file is asked about first, as for a new rule. A rule saved as a Host-header test stays
  one (`--host-header-test` goes with the edit). A conflict reads the rules again and closes the
  dialog, with a toast. Whether a rule is on stays with its checkbox.
- **Macro** (Settings › Auth profiles › a macro's *Edit…*, `MacroEditor` in
  `views/SessionHandling.tsx`, logic in `macroEditor`, `macroEditArgs`, `macroEditProblem`,
  `editedStep`, `varsBefore` and `insertVar` of `views/sessionRules.ts`): reads `auth macro
  show`, then shows its name and lists the steps (move up or down, take out, add from Traffic
  with the picker *New macro* uses, or *Add a raw request*) and the extractors, each on a step
  that it follows as the step moves. A step's *Edit request* opens its request in the message
  editor Replay uses (`ui/HttpView.tsx`), with the origin it goes to (a pasted request's follows
  its Host header until one is typed) and a button per value it can use (`{{csrf}}` for an
  earlier step's extractor, `{{username}}`, `{{password}}`), put in at the caret (at the end
  before the request is clicked), changing no other byte. A step saved unchanged (line endings
  aside) stays what it was; an edited one is marked *edited*, a pasted one *pasted*. A save the
  CLI warns about (a step's Host the scope doesn't list) says so in a toast. It runs `auth macro edit` with
  every step (`--step step:N` for one of its own, a history id for a new one, `ORIGIN=FILE` for
  one given as text, its bytes staged as a private file for the call, as Replay's race group
  members are), every extractor (or `--no-extract`), and `--rename` when the name changed. *New
  macro* (`MacroBuilder`) takes Traffic rows and pasted requests the same way, each with *Edit
  request*, and runs `auth macro add`. The dev bridge stages request files as the Tauri shell
  does (`src/requestFiles.ts`, `src-tauri/src/race_files.rs`).

## Look

The Assertive Infosec design language (from their website's design tokens): a magenta-violet
accent and gradient (`oklch(0.58 0.24 320)` to `oklch(0.6 0.15 300)`), violet-tinted
surfaces, Geist and Geist Mono (bundled from @fontsource, OFL), rounded controls; severity
colours only for findings. Dark and light themes are CSS variables in `styles.css`. No UI framework: the
table (`ui/DataTable.tsx`, virtualized, sortable, resizable columns, keyboard), split
panes (`ui/Split.tsx`, sizes remembered), message view (`ui/HttpView.tsx`, Raw with
highlighting and an overlay editor, Pretty for JSON/forms, Hex, search), and context menu
(`ui/Menu.tsx`) are small local components. Responses also get Render (`ui/render.ts`): HTML
in a `sandbox=""` srcdoc iframe with an injected `default-src 'none'` CSP (no scripts, forms
or network requests; `data:` images and inline styles only), images from the body bytes,
anything above 5 MB only after a click.

## Develop

```sh
cargo build                      # the CLI the GUI runs
cd gui && npm install
npm run dev                      # UI in a browser: open the #bridge= link it prints (dev bridge)
cargo tauri dev                  # desktop window (from gui/)
npm run check                    # TypeScript
npm test                         # unit tests (node --test, e.g. ui/urlencode.test.ts)
npm run test:native              # Linux: the built app under WebDriver (tauri-driver), below
```

`gui/e2e/native.mjs` drives the native window: tauri-driver starts the debug app
(`npx tauri build --debug --no-bundle`; `APP` names another) and forwards WebDriver to
WebKitWebDriver; a small client over `fetch` makes a project with one request recorded
against a local server (the CLI from `BRAINPROXY_BIN`), opens it from Welcome with the proxy
left off, checks that the shell rendered and that Traffic shows the row, and saves a
screenshot of the window's webview (`SCREENSHOT`, default `e2e/native.png`). CI's `gui-native`
job runs it under xvfb on Linux and uploads the screenshot; macOS has no WebDriver for
WKWebView.

## Release

CI (`.github/workflows/ci.yml`) type-checks and builds the frontend on every push
(`gui-check`). On `v*` tags, and on manual runs (`workflow_dispatch`, artifacts only), the
`gui` job bundles the app with the CLI inside as a Tauri sidecar: it builds `brainproxy`
for the target, copies it to `gui/src-tauri/binaries/brainproxy-<triple>`, and runs
`tauri build --config '{"bundle":{"externalBin":["binaries/brainproxy"]}}'` (the sidecar
is only configured there, so local dev needs no binary in place). Tauri installs it next
to the app executable as `brainproxy`, where the shell looks first. Assets:

| Asset | Platform |
| --- | --- |
| `brainproxy-gui-<version>-macos-arm64.dmg` | macOS, Apple silicon |
| `brainproxy-gui-<version>-linux-x86_64.deb`, `.AppImage` | Linux x86_64 (needs WebKitGTK 4.1) |
| `brainproxy-gui-<version>-windows-x86_64-setup.exe`, `.msi` | Windows 10 and 11, x86_64 |

`<version>` is Cargo.toml's (`brainproxy-gui-0.3.9-macos-arm64.dmg`). The updater looks for
the tag's version in the names, so the `check` job fails a tag that doesn't match Cargo.toml. Each asset has a `.sha256`, and
the `checksums` job adds one `SHA256SUMS` for the whole release. Downloads keep the asset
name, so the opener scope `$DOWNLOAD/brainproxy-gui-*` covers them. The macOS app is not signed or notarized: after copying it to
Applications, open it once, then choose System Settings → Privacy & Security → Open Anyway, or run
`xattr -dr com.apple.quarantine /Applications/brainproxy.app`.

The same bundle locally (macOS):

```sh
T=aarch64-apple-darwin
cargo build --release --target $T -p brainproxy
mkdir -p gui/src-tauri/binaries && cp target/$T/release/brainproxy gui/src-tauri/binaries/brainproxy-$T
cd gui && npx tauri build --target $T --config '{"bundle":{"externalBin":["binaries/brainproxy"]}}'
```

### Dev packages

`make dev-deb` (Linux) and `make dev-macos` (macOS) build the app from the working tree as a
separate product, **brainproxy-dev**, that installs beside a release without replacing or
breaking it. Each checks what it needs first (a git checkout, the Rust target, Node.js 23.6+
and npm, and WebKitGTK 4.1 and librsvg on Linux; macOS itself and the Xcode command line tools
for the Mac), runs `npm ci` when `gui/package-lock.json` changed (not through a symlinked
`gui/node_modules`, which it uses as it is), builds the CLI sidecar, and
bundles with `gui/src-tauri/tauri.dev.conf.json` merged over `tauri.conf.json` (plus the
version). The release config and the CI job are unchanged.

```sh
make help                        # all targets
make dev-version                 # 0.8.0-dev.20261110170142.g6e3fad0 (.dirty with changes or untracked files)
make dev-deb                     # -> dist/brainproxy-gui-<dev version>-linux-x86_64.deb (+ .sha256)
make dev-macos                   # -> dist/brainproxy-gui-<dev version>-macos-arm64.dmg (+ .sha256)
```

`DEB_TARGET` / `MAC_TARGET` pick another Rust target and `DIST` another output folder; the build
output goes where Cargo says (`target/`, or `$CARGO_TARGET_DIR`). The version is
`<Cargo.toml version>-dev.<commit time, UTC>.g<commit>`: valid semver for Tauri, and as a
Debian version a build of a later-committed commit upgrades an earlier one (two commits in the
same second order by hash; a rebuild of one commit reinstalls). The app shows it (Settings,
update check), so you can tell which commit is installed. On the Mac, `Info.plist` keeps
Apple's numeric forms: `CFBundleShortVersionString` is Cargo.toml's version and
`CFBundleVersion` the commit time.

| | Release | Dev |
| --- | --- | --- |
| Debian package | `brainproxy` | `brainproxy-dev` |
| GUI binary | `/usr/bin/brainproxy-gui` | `/usr/bin/brainproxy-gui-dev` |
| CLI (sidecar) | `/usr/bin/brainproxy` | `/usr/bin/brainproxy-dev` |
| Menu entry, icons | `brainproxy.desktop`, `hicolor/*/apps/brainproxy-gui.png` | `brainproxy-dev.desktop`, `hicolor/*/apps/brainproxy-gui-dev.png` |
| macOS app | `/Applications/brainproxy.app` | `/Applications/brainproxy-dev.app` |
| Identifier (app data, macOS bundle id) | `dev.brainproxy.gui` | `dev.brainproxy.gui-dev` |
| Window title, icon | brainproxy, purple | brainproxy (dev), orange with DEV |
| Temporary engagements | `brainproxy-temp-<uid>` | `brainproxy-dev-temp-<uid>` |
| CLI home (CA, checks, rule data) | `~/.local/share/brainproxy` | the same |

The app finds its CLI next to its own executable under the sidecar's name in the config it
was built with (`bundle.externalBin`: `binaries/brainproxy` for a release,
`binaries/brainproxy-dev` from `tauri.dev.conf.json`; `brainproxy` when there is none, as in
`cargo tauri dev`), so the dev app runs the dev CLI (never the release's `brainproxy` beside
it) and names its temp folder after it. Its own identifier gives it its own webview storage,
so Recent, theme and update settings are its own too.

The CLI home is shared on purpose: one interception CA to trust, and one set of your checks,
Nuclei templates and rule data. A release validates updated rule data and falls back to its
built-in copy, and leaves out check files it can't parse. Updates into the home (`scan data
update`, `checks update`, and the feed, which an app with daily update checks on updates when
it opens) take
`<home>/.update.lock`, so two apps opened together update one after the other instead of
swapping each other's staging folders. Project files are not in the home,
so this choice doesn't protect them either way: a dev build with a newer project schema
migrates any project you open in it, and the release then refuses that project as newer than
it supports. Open a copy in the dev app if you'll still need it in the release. Pass
`--home` / `$BRAINPROXY_HOME` to the dev CLI for a separate home. The update check compares
the release part of the version, so a dev app offers the next release, which installs as
`brainproxy` beside it.

The macOS app is ad-hoc signed (`signingIdentity: "-"`, as the release config), **not**
signed with a Developer ID and **not** notarised, so it only runs on a Mac that allows it: a
`.dmg` you built yourself isn't quarantined, but one copied from elsewhere needs Open Anyway
or `xattr -dr com.apple.quarantine /Applications/brainproxy-dev.app`. A `.dmg` (what CI ships)
rather than a `.pkg`: dragging `brainproxy-dev.app` into Applications sits beside
`brainproxy.app` because the bundle names differ, while a `.pkg` would add an installer
receipt and need an administrator, for nothing gained. Delete the app to remove it.

`tauri.dev.conf.json` repeats the release's `app.windows` entry (a merged config replaces
arrays whole), so change both when the window changes. The icons are in
`gui/src-tauri/icons/dev/` (`npx tauri icon icons/dev/icon.png -o <dir>` regenerates them).

## Known gaps

- The Fuzzer sends the raw request on stdin (`fuzz run --background --target=... -`); the
  background run gets it through a file next to the project that it deletes once read. An
  empty `Host:` is filled from the target. List payloads go inline as `list:a,b,...`.
- `fuzz results --after IDX` pages by attack index, which can skip rows finished out of
  order; the GUI refetches everything when a run ends.
- The filter box in Proxy › Intercept is for while intercept is on, like its checkboxes;
  Settings › Intercept options sets it (with `intercept set`) whether it is on or off. The
  saved queries it offers are read with `history filters list` (Query mode ones only).
- Replay's WebSocket tabs show one run at a time (each run is in Proxy › WebSockets).
- In the browser build (`npm run dev`) closing the tab can lose the last second of edits to
  Replay's tabs. A Replay tab changed here and elsewhere at once keeps the app's version.
- Proxy › WebSockets refreshes open connections it has loaded by asking for the open ones
  from the oldest of them, and reads at most 20 that closed again per poll; more wait for the
  next. Messages are fetched incrementally. Send to Replay and Copy payload refuse messages
  over 2 MB.
- `auth add` replaces the whole profile, so editing one with a stored password needs it
  typed again; `--login-request` only takes a file.
- A literal auth password goes to `auth add` in `BRAINPROXY_SECRET_PASSWORD`, not argv. The
  login body is a template (`{{password}}` is filled at login), so it stays an argument.
- A macro's Traffic picker lists the 500 most recent entries; an older one is pasted as a raw
  request. A step's request is edited as text: a Traffic row with a binary body can be a step
  as it is, but *Edit request* refuses it. *New macro profile* starts a profile with no login
  from its first macro, since `auth add` refuses a profile with nothing to do.
- Findings › *Split…* reads the issue again just before it splits, but a finding moved to
  another issue between that read and the split is still split out of its new issue:
  `findings issue split` takes the findings, not the issue they come from. A split moves at most
  2,000 findings and a merge runs in batches of 500 issues (Windows' command-line limit).
- Traffic's Query mode runs `history list --filter` through the same paging as the contents
  search. A query the CLI refuses as invalid input isn't tried again until the text changes
  (`failPage(..., invalid)`; a contents regex that doesn't compile likewise); the toolbar
  shows the parser's message. Saved filters are loaded
  with `history filters list` when the project opens and saved whole with `history filters
  save --if-revision REV`. Loading, the move from localStorage and saves run one at a time in a
  queue, each call naming the project it was made for, and an answer older than the revision
  shown is dropped. A conflict (an agent added one, or another window saved) reads them again
  and applies the same change to what is saved now, once (`saveChange`), unless that change would
  replace or delete a filter of that name saved differently meanwhile: then the newer set is
  shown and the user is told to save again. Filters an
  older build kept in localStorage are merged into the project's (`mergeLocal`: an equal one is
  already there, a different one under a taken name becomes "NAME (this computer)", names cut to
  the 100 characters the project keeps), then
  removed from localStorage. A note or highlight changed from Traffic runs a query that uses
  `tag` or `note` again from the start (`usesEditableFields`, `rerun`: rows it hasn't reached yet
  keep showing as before, so the table doesn't empty), since rows already searched may now match
  or not; edits made elsewhere aren't seen until the query changes.
- Traffic's contents search keeps the ids of every row it matched, oldest first, and needs the
  rows themselves from the live poll, which holds every history row. Its **Aa** toggle (match
  case, on by default) off adds `--ignore-case`, Unicode full case folding; with **.\*** on it
  is the regex's `(?i)`, which folds one character to one (`ß` doesn't match `SS`). A saved
  filter keeps **Aa** and **.\*** only on a contents search; a set holding **Aa** off is
  format 2 and one holding **.\*** on format 3, which older builds list and apply (literally,
  case-sensitively) but refuse to save over. Only a new text, a different single source or a
  change to **Aa** or **.\*** starts a new search, and the CLI call still running for the old
  one is stopped (`cancelCli`); the checkboxes and several sources are applied to the matches
  in the app. Whitespace-only text doesn't search. A failed search is tried again after 2 s,
  doubling up to a minute.
- The native window is screenshot-tested on Linux only (`npm run test:native` in CI, the
  webview without the window's title bar); on macOS and Windows only the browser build
  (`npm run dev`) was.
