// Scans › Quick checks: brainproxy's own checks for the vulnerabilities that matter now, each a
// few requests per site, run on their own. Guided and New scans include them.

import { useEffect, useState } from "react";
import { run, withScheme } from "../api";
import { useApp } from "../store";
import { usePoll } from "../ui/usePoll";
import type { ChecksStatus } from "./Updates";
import { loadSuggestions } from "./Scanner";
import { findQuickChecks, isExploited, QUICK_CHECKS_LIST, QUICK_CHECKS_UPDATE, quickScanArgs, sortQuickChecks, type QuickCheck } from "./quickChecks.ts";

export function QuickChecks({ active, onLaunched }: { active: boolean; onLaunched: (id: number) => void }) {
  const app = useApp();
  const [status, refreshStatus] = usePoll<ChecksStatus>(() => run(["checks", "status"]), 60000, active);
  const feed = status?.brainproxy;
  const [list, refreshList] = usePoll<{ checks: QuickCheck[] }>(() => run(QUICK_CHECKS_LIST), 60000, active && !!feed);
  const [auth] = usePoll<{ profiles: { name: string }[] }>(() => run(["auth", "list"]), 30000, active);
  const [sites, setSites] = useState("");
  const [profile, setProfile] = useState("");
  const [search, setSearch] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [busy, setBusy] = useState<"" | "update" | "start">("");

  useEffect(() => {
    loadSuggestions()
      .then((h) => setSites((s) => s || h.origins.join("\n")))
      .catch(() => {});
  }, []);

  const all = sortQuickChecks(list?.checks ?? []);
  // One the feed has since dropped isn't run.
  const chosen = picked.filter((id) => all.some((c) => c.id === id));
  const urls = sites.split(/[\n,]/).map((s) => s.trim()).filter(Boolean).map(withScheme);
  const toggle = (id: string) => setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]));

  const update = async () => {
    setBusy("update");
    try {
      const m = await run<{ changes?: { added: string[]; changed: string[] } }>(QUICK_CHECKS_UPDATE);
      const news = (m.changes?.added.length ?? 0) + (m.changes?.changed.length ?? 0);
      app.toast(news ? `${news} new or updated checks, signature verified.` : "The checks are up to date.");
      refreshStatus();
      refreshList();
    } catch (e: any) {
      app.toast(e.message, "error");
    }
    setBusy("");
  };

  const start = async () => {
    setBusy("start");
    try {
      const d = await run<{ job: number }>(quickScanArgs(urls, chosen, profile));
      app.toast(`Quick checks started (job ${d.job})`);
      onLaunched(d.job);
    } catch (e: any) {
      app.toast(e.message, "error");
    }
    setBusy("");
  };

  return (
    <div className="detail sc-form">
      <div className="row gap">
        <div className="grow">
          <h2>Quick checks</h2>
          <p className="muted small">
            brainproxy's own checks for vulnerabilities that matter now: a few requests per site, inside the engagement
            scope, and none exploits the flaw. Guided and new scans include them. New ones arrive with the daily update,
            without a new app version.
            {feed && ` Last updated ${new Date(feed.updated_unix * 1000).toLocaleDateString()}.`}
          </p>
        </div>
        <button className="btn small" disabled={busy !== ""} onClick={update}>
          {busy === "update" ? "Downloading…" : feed ? "Update" : "Download"}
        </button>
      </div>
      {status && !feed && <p className="muted">The checks aren't installed yet. Download them to start.</p>}
      {feed && (
        <>
          <label className="sc-field">
            <span className="label">Sites to check</span>
            <textarea className="input mono sc-urls" value={sites} placeholder="https://app.test" onChange={(e) => setSites(e.target.value)} />
          </label>
          <div className="row gap">
            <label className="sc-field">
              <span className="label">Login</span>
              <select className="input" value={profile} onChange={(e) => setProfile(e.target.value)}>
                <option value="">none</option>
                {auth?.profiles.map((p) => (
                  <option key={p.name} value={p.name}>
                    {p.name}
                  </option>
                ))}
              </select>
            </label>
            <span className="grow" />
            <button className="btn primary" disabled={busy !== "" || !urls.length || !all.length} onClick={start}>
              {chosen.length ? `Run ${chosen.length} selected` : `Run all ${all.length}`}
            </button>
          </div>
          <input className="input" value={search} placeholder="Find a check: product or CVE" aria-label="Find a check" onChange={(e) => setSearch(e.target.value)} />
          {findQuickChecks(all, search).map((c) => (
            <label key={c.id} className="check" title={c.id}>
              <input type="checkbox" checked={picked.includes(c.id)} onChange={() => toggle(c.id)} />
              <span className={`risk risk-${c.severity}`}>{c.severity}</span> {c.name}
              {isExploited(c) && (
                <span className="chip warn" title="In CISA's catalogue of vulnerabilities known to be exploited">
                  exploited
                </span>
              )}
            </label>
          ))}
        </>
      )}
    </div>
  );
}
