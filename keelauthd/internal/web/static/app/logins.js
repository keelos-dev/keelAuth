// Logins: the login record (docs/08): who tried to log in, at which door, from where, and
// how it ended; on top, who waits now after too many failures, with a button to let them
// in again. #/logins/<account> shows one account's.
import { useEffect, useState } from "preact/hooks";
import { api, html } from "./api.js";
import { fmtTime, t, tr } from "./i18n.js";
import { ask, FormDialog, Spinner, toast } from "./ui.js";

const fail = (e) => toast(e.message, 8000);
const enc = encodeURIComponent;
const doors = ["web", "verify", "self", "ldap", "oidc"];
export const doorName = (d) => tr("logins.door." + d, d);
const whyText = (w) => tr("logins.why." + w, w);
// waitText: seconds as "4 min" / "50 s"
export const waitText = (s) => (s >= 90 ? t("logins.min", Math.ceil(s / 60)) : t("logins.sec", s));

// unlock: let an account, an address or an SSO application in again (all doors).
export async function unlock(key) {
  if (!await ask(t("logins.unlockq", key))) return false;
  try { await api("DELETE", "v1/lockouts?key=" + enc(key)); toast(t("logins.unlocked", key)); return true; } catch (e) { fail(e); return false; }
}

function Lockouts({ list, onChange }) {
  if (!list.length) return null;
  return html`<div class="card"><div class="row-head"><h3>${t("logins.locked")} <span class="muted small">${list.length}</span></h3></div>
    <div class="table-wrap"><table class="data plain">
      <thead><tr><th>${t("logins.who")}</th><th>${t("logins.door")}</th><th>${t("logins.left")}</th><th></th></tr></thead>
      <tbody>${list.map((l) => html`<tr><td class="nowrap"><b>${l.key}</b> <span class="badge">${t("logins.kind." + l.kind)}</span></td>
        <td>${doorName(l.entry === "web" ? "webs" : l.entry)}</td><td class="nowrap">${waitText(l.seconds)} <span class="muted small">${fmtTime(l.until)}</span></td>
        <td class="nowrap"><button class="btn" onClick=${async () => { if (await unlock(l.key)) onChange(); }}>${t("logins.unlock")}</button></td></tr>`)}</tbody></table></div>
    <p class="muted small">${t("logins.lockednote")}</p></div>`;
}

// KeepDialog: how many days the record is kept (the setting login_keep).
function KeepDialog({ keep, onClose, onDone }) {
  const [k, setK] = useState(keep);
  const save = async () => { await api("PUT", "v1/settings", { login_keep: Number(k) }); onDone(); };
  return html`<${FormDialog} title=${t("logins.keep")} submit=${t("save")} onSubmit=${save} onClose=${onClose}>
    <label>${t("logins.keepn")}<input type="number" min="30" max="3650" required value=${k} onInput=${(e) => setK(e.target.value)} /></label>
    <p class="muted small">${t("logins.keepnote")}</p>
  <//>`;
}

export function Logins({ sub }) {
  const name = sub ? decodeURIComponent(sub) : ""; // one account's record
  const [rows, setRows] = useState(null);
  const [more, setMore] = useState(false);
  const [keep, setKeep] = useState(90);
  const [dlg, setDlg] = useState(false);
  const [locks, setLocks] = useState([]);
  const [q, setQ] = useState("");
  const [ok, setOk] = useState("");
  const [door, setDoor] = useState("");
  const query = (before) => "v1/logins?limit=100" + (name ? "&name=" + enc(name) : q.trim() ? "&q=" + enc(q.trim()) : "") + (ok ? "&ok=" + ok : "") + (door ? "&entry=" + door : "") + (before ? "&before=" + enc(before) : "");
  const load = () => {
    api("GET", query()).then((x) => { setRows(x.logins || []); setMore(!!x.more); setKeep(x.keep_days || 90); }).catch(fail);
    api("GET", "v1/lockouts").then((x) => setLocks(x.lockouts || [])).catch(() => {});
  };
  const older = () => api("GET", query(rows[rows.length - 1].t)).then((x) => { setRows([...rows, ...(x.logins || [])]); setMore(!!x.more); }).catch(fail);
  useEffect(() => { const id = setTimeout(load, q ? 300 : 0); return () => clearTimeout(id); }, [name, q, ok, door]);
  if (!rows) return html`<${Spinner} />`;
  return html`<${Lockouts} list=${name ? locks.filter((l) => l.key === name) : locks} onChange=${load} />
    <div class="card"><div class="row-head"><h3>${name ? t("logins.of", name) : t("nav.logins")}</h3>
      <div class="actions">${name && html`<a class="btn" href="#/logins">${t("logins.everyone")}</a>`}<button class="btn" onClick=${load}>${t("logins.refresh")}</button></div></div>
    <div class="aud-bar">${!name && html`<input type="search" placeholder=${t("logins.search")} value=${q} onInput=${(e) => setQ(e.target.value)} />`}
      <label>${t("logins.result")}<select value=${ok} onChange=${(e) => setOk(e.target.value)}>
        <option value="">${t("users.all")}</option><option value="false">${t("logins.failed")}</option><option value="true">${t("logins.ok")}</option></select></label>
      <label>${t("logins.door")}<select value=${door} onChange=${(e) => setDoor(e.target.value)}>
        <option value="">${t("users.all")}</option>${doors.map((d) => html`<option value=${d}>${doorName(d)}</option>`)}</select></label></div>
    ${rows.length === 0 && html`<p class="muted">${t("logins.none")}</p>`}
    ${rows.length > 0 && html`<div class="table-wrap tall"><table class="data plain">
      <thead><tr><th>${t("logins.time")}</th><th>${t("users.name")}</th><th>${t("logins.result")}</th><th>${t("logins.door")}</th><th>${t("logins.from")}</th><th>${t("logins.via")}</th></tr></thead>
      <tbody>${rows.map((e) => html`<tr><td class="nowrap">${fmtTime(e.t)}</td>
        <td class="nowrap">${e.name ? (name ? e.name : html`<a href=${"#/logins/" + enc(e.name)}>${e.name}</a>`) : html`<span class="muted">${t("logins.noname")}</span>`}</td>
        <td class="nowrap">${e.ok ? html`<span class="badge ok">${t("logins.ok")}</span>` : html`<span class="badge" style="color:var(--danger);border-color:var(--danger)">${whyText(e.why)}</span>`}</td>
        <td class="nowrap">${doorName(e.entry)}</td><td class="mono nowrap">${e.client || e.from || "–"}</td><td class="nowrap">${e.via === "phone" ? t("logins.byphone") : e.via || "–"}${e.client && e.from ? html` <span class="muted small mono">${e.from}</span>` : ""}</td></tr>`)}</tbody></table></div>`}
    ${more && html`<div class="actions"><button class="btn" onClick=${older}>${t("logins.older")}</button></div>`}
    <p class="muted small">${t("logins.note", keep)} <a href="#" onClick=${(e) => { e.preventDefault(); setDlg(true); }}>${t("logins.keep")}</a></p>
    ${dlg && html`<${KeepDialog} keep=${keep} onClose=${() => setDlg(false)} onDone=${() => { setDlg(false); load(); }} />`}</div>`;
}
