// Users: the list; adding, editing, a new password: dialogs. A password keelAuth makes is shown
// once (Shown).
import { useEffect, useState } from "preact/hooks";
import { api, html } from "./api.js";
import { fmtTime, pwRules, t } from "./i18n.js";
import { ask, Dialog, FormDialog, Spinner, toast } from "./ui.js";
import { Phones } from "./phones.js";
import { Totp } from "./totp.js";
import { ADImport } from "./adimport.js";
import { InitialPasswords } from "./initialpw.js";
import { unlock, waitText } from "./logins.js";
import { featCell, featOptions, FeatureFields, featText, optTitle } from "./features.js";

// usePwPolicy: the password rules in force (status.password_policy), for hints and minlength.
export function usePwPolicy() {
  const [pol, setPol] = useState(null);
  useEffect(() => { api("GET", "v1/status").then((x) => setPol(x.password_policy || null)).catch(() => {}); }, []);
  return pol;
}
export const pwMin = (p) => String(p && p.min_length ? p.min_length : 15);

const fail = (e) => toast(e.message, 8000);
const enc = encodeURIComponent;
export const namePattern = "[a-z][a-z0-9_\\-]{0,31}";
// an account's name may also have inner dots (first.last, keelauthd ValidUserName; groups may not)
export const userNamePattern = "(?=.{1,32}$)[a-z][a-z0-9_\\-]*(\\.[a-z0-9_\\-]+)*";

// Shown: something to hand on that is shown only now (a password, a secret, a token).
export function Shown({ title, rows, note, onClose }) {
  const copy = (v) => { try { navigator.clipboard.writeText(v); toast(t("copied")); } catch (_) { /* no clipboard */ } };
  return html`<${Dialog} title=${title} onClose=${onClose}><div class="stack">
    <table class="kv-table once"><tbody>${rows.map(([k, v]) => html`<tr><th>${k}</th><td><span class="mono">${v}</span>
      <button type="button" class="copy" onClick=${() => copy(v)}>${t("copy")}</button></td></tr>`)}</tbody></table>
    <p class="warn small">${note || t("shown.once")}</p>
    <div class="actions"><button type="button" class="primary" onClick=${onClose}>${t("dlg.done")}</button></div></div><//>`;
}

// svcLabel: what a service (GET v1/consumers) is called.
export const svcLabel = (c) => c.kind === "smb" ? t("users.acc.smb") : c.kind === "ldap" ? t("users.acc.ldap") : c.kind === "wifi" ? t("users.acc.wifi") : c.kind === "meeting" ? t("users.acc.meeting") : c.kind === "oidc" ? t("users.acc.oidc", c.name) : c.name;
// Services: what the account has now and through what (GET v1/users "services"): its group,
// "every account", or a ticked mail domain. An account with a mailbox only shows just that.
const viaText = (v) => (v === "*" ? t("users.svc.all") : v === "tick" ? t("users.svc.tick") : t("users.svc.group", v));
function UserServices({ user }) {
  const sv = user.services || [];
  return html`<fieldset class="hn-g"><legend>${t("users.services")}</legend>
    ${sv.length === 0 ? html`<span class="muted small">${t("users.svc.none")}</span>` : html`<ul class="svc-list">${sv.map((x) => html`<li><b>${svcLabel(x)}</b> <span class="muted small">${viaText(x.via)}</span></li>`)}</ul>`}
    <span class="muted small">${t("users.svc.hint")}</span></fieldset>`;
}

// gives: the services a group gives its members (a service belongs to a group; whoever is in
// the group has it).
export const gives = (consumers, group) => (consumers || []).filter((c) => c.group === group).map(svcLabel);

// GroupPicks: a check box per group, with what being in it gives.
function GroupPicks({ groups, consumers, value, onChange }) {
  if (!groups.length) return null;
  return html`<fieldset class="hn-g"><legend>${t("users.groups")}</legend><div>
    ${groups.map((g) => { const gv = gives(consumers, g.name); return html`<label class="check"><input type="checkbox" checked=${value.includes(g.name)}
      onChange=${(e) => { const on = e.target.checked; onChange((cur) => (on ? [...cur, g.name] : cur.filter((x) => x !== g.name))); }} /> ${g.name}${gv.length ? html` <span class="muted small">${gv.join(", ")}</span>` : ""}</label>`; })}</div>
    <span class="muted small">${t("users.grouphint")}</span></fieldset>`;
}

// MailPicks: the mail domains keelMail offers, one mailbox <name>@<domain> per tick.
function MailPicks({ domains, name, value, onChange }) {
  if (!domains || !domains.length) return null;
  return html`<fieldset class="hn-g"><legend>${t("users.mailboxes")}</legend><div>
    ${domains.map((d) => html`<label class="check"><input type="checkbox" checked=${value.includes(d)}
      onChange=${(e) => { const on = e.target.checked; onChange((cur) => (on ? [...cur, d] : cur.filter((x) => x !== d))); }} /> ${(name || "…") + "@" + d}</label>`)}</div>
    <span class="muted small">${t("users.mailboxeshint")}</span></fieldset>`;
}

function NewUser({ groups, consumers, domains, features, onClose, onDone }) {
  const pol = usePwPolicy();
  const [f, setF] = useState({ name: "", display_name: "", mail: "", password: "", auto: true, must_change: true, groups: [], mail_domains: [], features: {} });
  const set = (k) => (e) => { const v = e.target.type === "checkbox" ? e.target.checked : e.target.value; setF((f) => ({ ...f, [k]: v })); };
  const save = async () => {
    const body = { name: f.name.trim(), display_name: f.display_name.trim(), mail: f.mail.trim(), must_change: f.must_change, groups: f.groups, mail_domains: f.mail_domains };
    if (Object.keys(f.features).length) body.features = f.features;
    if (!f.auto) body.password = f.password;
    onDone(await api("POST", "v1/users", body));
  };
  return html`<${FormDialog} title=${t("users.new")} submit=${t("users.add")} onSubmit=${save} onClose=${onClose}>
    <label>${t("users.name")}<input type="text" required pattern=${userNamePattern} spellcheck="false" autocapitalize="off" value=${f.name} onInput=${set("name")} />
      <span class="muted small">${t("users.namehint")}</span></label>
    <label>${t("users.display")}<input type="text" value=${f.display_name} onInput=${set("display_name")} /></label>
    <label>${t("users.mail")}<input type="text" inputmode="email" value=${f.mail} onInput=${set("mail")} /></label>
    <${MailPicks} domains=${domains} name=${f.name.trim()} value=${f.mail_domains} onChange=${(up) => setF((f) => ({ ...f, mail_domains: up(f.mail_domains) }))} />
    <label class="check"><input type="checkbox" checked=${f.auto} onChange=${set("auto")} /> ${t("users.autopw")}</label>
    ${!f.auto && html`<label>${t("users.password")}<input type="password" autocomplete="new-password" minlength=${pwMin(pol)} required value=${f.password} onInput=${set("password")} />
      <span class="muted small">${pwRules(pol)}</span></label>`}
    <label class="check"><input type="checkbox" checked=${f.must_change} onChange=${set("must_change")} /> ${t("users.mustchange")}</label>
    <${GroupPicks} groups=${groups} consumers=${consumers} value=${f.groups} onChange=${(up) => setF((f) => ({ ...f, groups: up(f.groups) }))} />
    <${FeatureFields} features=${features} value=${f.features} onChange=${(up) => setF((f) => ({ ...f, features: up(f.features) }))} />
  <//>`;
}

function EditUser({ user, groups, consumers, domains, features, onClose, onDone }) {
  const [f, setF] = useState({ display_name: user.display_name, mail: user.mail, groups: user.groups, must_change: user.must_change, mail_domains: user.mail_domains || [],
    features: JSON.parse(JSON.stringify(user.features || {})) });
  const set = (k) => (e) => { const v = e.target.type === "checkbox" ? e.target.checked : e.target.value; setF((f) => ({ ...f, [k]: v })); };
  // Only what was changed here is sent. The list this dialog was opened from may be old: the
  // person may have replaced the initial password since, and a must_change sent back as it
  // was read would ask them for a new password again.
  const [was] = useState(() => JSON.stringify(f));
  const save = async () => {
    const before = JSON.parse(was), body = {};
    for (const k of Object.keys(f)) if (JSON.stringify(f[k]) !== JSON.stringify(before[k])) body[k] = f[k];
    if (Object.keys(body).length) await api("PATCH", "v1/users/" + enc(user.name), body);
    onDone();
  };
  return html`<${FormDialog} title=${t("users.edit", user.name)} submit=${t("save")} onSubmit=${save} onClose=${onClose}>
    <label>${t("users.display")}<input type="text" value=${f.display_name} onInput=${set("display_name")} /></label>
    <label>${t("users.mail")}<input type="text" inputmode="email" value=${f.mail} onInput=${set("mail")} /></label>
    <${MailPicks} domains=${domains} name=${user.name} value=${f.mail_domains} onChange=${(up) => setF((f) => ({ ...f, mail_domains: up(f.mail_domains) }))} />
    <${GroupPicks} groups=${groups} consumers=${consumers} value=${f.groups} onChange=${(up) => setF((f) => ({ ...f, groups: up(f.groups) }))} />
    <${UserServices} user=${user} />
    <label class="check"><input type="checkbox" checked=${f.must_change} onChange=${set("must_change")} /> ${t("users.mustchange")}</label>
    <${FeatureFields} features=${features} value=${f.features} onChange=${(up) => setF((f) => ({ ...f, features: up(f.features) }))} />
    <${Phones} user=${user.name} />
    <${Totp} user=${user.name} />
  <//>`;
}

function ResetPassword({ user, onClose, onDone }) {
  const pol = usePwPolicy();
  const [auto, setAuto] = useState(true);
  const [pw, setPw] = useState("");
  const [must, setMust] = useState(true);
  const save = async () => {
    const r = await api("POST", "v1/users/" + enc(user.name) + "/password", auto ? { must_change: must } : { password: pw, must_change: must });
    onDone(r.password);
  };
  return html`<${FormDialog} title=${t("users.resettitle", user.name)} submit=${t("users.reset")} onSubmit=${save} onClose=${onClose}>
    <p class="muted small">${t("users.resetnote")}</p>
    <label class="check"><input type="checkbox" checked=${auto} onChange=${(e) => setAuto(e.target.checked)} /> ${t("users.autopw")}</label>
    ${!auto && html`<label>${t("users.password")}<input type="password" autocomplete="new-password" minlength=${pwMin(pol)} required value=${pw} onInput=${(e) => setPw(e.target.value)} />
      <span class="muted small">${pwRules(pol)}</span></label>`}
    <label class="check"><input type="checkbox" checked=${must} onChange=${(e) => setMust(e.target.checked)} /> ${t("users.mustchange")}</label>
  <//>`;
}

function Flags({ u }) {
  return html`${!u.enabled && html`<span class="badge" style="color:var(--danger);border-color:var(--danger)">${t("users.disabled")}</span> `}
    ${u.locked_seconds > 0 && html`<span class="badge" style="color:var(--danger);border-color:var(--danger)">${t("users.locked", waitText(u.locked_seconds))}</span> `}
    ${u.admin && html`<span class="badge ok">${t("users.admin")}</span> `}
    ${u.must_change && html`<span class="badge">${t("users.mustshort")}</span> `}
    ${!u.has_nt && u.enabled && html`<span class="badge" title=${t("users.nonttip")} style="color:var(--warn);border-color:var(--warn)">${t("users.nont")}</span>`}`;
}

export function Users() {
  const [us, setUs] = useState(null);
  const [groups, setGroups] = useState([]);
  const [consumers, setConsumers] = useState([]);
  const [domains, setDomains] = useState([]);
  const [dlg, setDlg] = useState(null);
  const [totpOn, setTotpOn] = useState(false); // the totp module: the list says who has set up an authenticator
  const [features, setFeatures] = useState([]); // the feature modules (features.js)
  const [q, setQ] = useState(""); // the search box: name, display name, mail, the feature modules' values
  const [pick, setPick] = useState({}); // a choice column's filter: "module.field" -> code, "-" = accounts without one
  const load = () => Promise.all([api("GET", "v1/users"), api("GET", "v1/groups"), api("GET", "v1/consumers").catch(() => ({})), api("GET", "v1/totp").catch(() => ({})),
    api("GET", "v1/features").catch(() => ({}))])
    .then(([u, g, c, tp, fs]) => { setUs(u.users || []); setGroups(g.groups || []); setConsumers(c.consumers || []); setDomains(c.mail_domains_ticked || []); setTotpOn(!!tp.enabled); setFeatures(fs.features || []); }).catch(fail);
  useEffect(() => { load(); }, []);
  if (!us) return html`<${Spinner} />`;
  const close = () => setDlg(null);
  const toggle = async (u) => {
    if (u.enabled && !await ask(t("users.disableq", u.name))) return;
    try { await api("PATCH", "v1/users/" + enc(u.name), { enabled: !u.enabled }); load(); } catch (e) { fail(e); }
  };
  const del = async (u) => {
    if (!await ask(t("users.deleteq", u.name))) return;
    try { await api("DELETE", "v1/users/" + enc(u.name)); load(); } catch (e) { fail(e); }
  };
  // the one-row feature modules that are on: their "list" fields are columns, all their values are searched
  const one = features.filter((f) => f.enabled && !f.rows);
  const cols = one.flatMap((f) => f.fields.filter((fd) => fd.list).map((fd) => ({ f, fd, key: f.name + "." + fd.name })));
  const text = q.trim().toLowerCase();
  const shown = us.filter((u) => {
    for (const c of cols) {
      const want = pick[c.key];
      if (!want) continue;
      const v = ((u.features || {})[c.f.name] || {})[c.fd.name] || "";
      if (want === "-" ? v !== "" : v !== want) return false;
    }
    if (!text) return true;
    const hay = [u.name, u.display_name, u.mail, ...(u.addresses || []), ...one.flatMap((f) => f.fields.map((fd) => featCell(u, f, fd)))];
    return hay.some((h) => h && String(h).toLowerCase().includes(text));
  });
  const filtering = !!text || cols.some((c) => pick[c.key]);
  return html`<div class="card"><div class="row-head"><h3>${t("nav.users")} <span class="muted small">${filtering ? shown.length + " / " + us.length : us.length}</span></h3>
      <div class="actions">${us.some((u) => u.must_change) && html`<button class="btn" onClick=${() => setDlg({ kind: "remake" })}>${t("users.remake")}</button>`}
        <button class="btn" onClick=${() => setDlg({ kind: "adimport" })}>${t("users.adimport")}</button>
        <button class="primary" onClick=${() => setDlg({ kind: "new" })}>${t("users.new")}</button></div></div>
    ${us.length > 0 && html`<div class="aud-bar"><input type="search" placeholder=${t("users.search")} value=${q} onInput=${(e) => setQ(e.target.value)} />
      ${cols.filter((c) => c.fd.type === "choice").map((c) => html`<label>${featText(c.fd.title)}
        <select value=${pick[c.key] || ""} onChange=${(e) => setPick((p) => ({ ...p, [c.key]: e.target.value }))}>
          <option value="">${t("users.all")}</option>
          ${featOptions(c.f, c.fd).map((o) => html`<option value=${o.code}>${optTitle(o)}</option>`)}
          <option value="-">${t("users.unset")}</option></select></label>`)}</div>`}
    ${us.length === 0 && html`<p class="muted">${t("users.none")}</p>`}
    ${us.length > 0 && shown.length === 0 && html`<p class="muted">${t("users.nomatch")}</p>`}
    ${shown.length > 0 && html`<div class="table-wrap tall"><table class="data plain">
      <thead><tr><th>${t("users.name")}</th><th>${t("users.display")}</th>${cols.map((c) => html`<th>${featText(c.fd.title)}</th>`)}<th>${t("users.mail")}</th><th>${t("users.groups")}</th><th>${t("users.services")}</th><th>${t("users.setat")}</th><th>${t("users.lastlogin")}</th>${totpOn && html`<th>${t("users.totp")}</th>`}<th></th></tr></thead>
      <tbody>${shown.map((u) => html`<tr class=${u.enabled ? "" : "stale"}><td class="nowrap"><b>${u.name}</b> <${Flags} u=${u} /></td><td>${u.display_name}</td>${cols.map((c) => html`<td class="nowrap">${featCell(u, c.f, c.fd) || "–"}</td>`)}<td>${[u.mail, ...(u.addresses || [])].filter(Boolean).join(", ")}</td>
        <td>${u.groups.join(", ") || "–"}</td><td>${(u.services || []).map((x) => html`<span class="badge" title=${svcLabel(x) + " · " + viaText(x.via)}>${x.name}</span> `)}${(u.services || []).length === 0 ? "–" : ""}</td><td>${u.password_set_at ? fmtTime(u.password_set_at) : "–"}</td>
        <td class="nowrap"><a href=${"#/logins/" + enc(u.name)} title=${u.last_fail ? t("users.lastfail", fmtTime(u.last_fail.t)) : ""}>${u.last_login ? fmtTime(u.last_login.t) : "–"}</a></td>
        ${totpOn && html`<td>${u.totp ? fmtTime(u.totp_set_at) : html`<span class="warn">${t("users.nototp")}</span>`}</td>`}
        <td class="nowrap">${u.locked_seconds > 0 && html`<button class="btn" onClick=${async () => { if (await unlock(u.name)) load(); }}>${t("logins.unlock")}</button> `}<button class="btn" onClick=${() => setDlg({ kind: "edit", user: u })}>${t("edit")}</button>
          <button class="btn" onClick=${() => setDlg({ kind: "reset", user: u })}>${t("users.reset")}</button>
          <button class="btn" onClick=${() => toggle(u)}>${u.enabled ? t("users.disable") : t("users.enable")}</button>
          <button class="btn danger" onClick=${() => del(u)}>${t("delete")}</button></td></tr>`)}</tbody></table></div>`}
    <p class="muted small">${t("users.note")}</p>
    ${dlg && dlg.kind === "new" && html`<${NewUser} groups=${groups} consumers=${consumers} domains=${domains} features=${features} onClose=${close}
      onDone=${(u) => { load(); setTimeout(() => setDlg(u.password ? { kind: "shown", user: u, pw: u.password } : null)); }} />`}
    ${dlg && dlg.kind === "remake" && html`<${InitialPasswords} users=${us} onClose=${close} onChanged=${load} />`}
    ${dlg && dlg.kind === "adimport" && html`<${ADImport} onClose=${close} onChanged=${load} />`}
    ${dlg && dlg.kind === "edit" && html`<${EditUser} user=${dlg.user} groups=${groups} consumers=${consumers} domains=${domains} features=${features} onClose=${close} onDone=${load} />`}
    ${dlg && dlg.kind === "reset" && html`<${ResetPassword} user=${dlg.user} onClose=${close}
      onDone=${(pw) => { load(); setTimeout(() => setDlg(pw ? { kind: "shown", user: dlg.user, pw } : null)); if (!pw) toast(t("users.pwset")); }} />`}
    ${dlg && dlg.kind === "shown" && html`<${Shown} title=${t("users.pwfor", dlg.user.name)} rows=${[[t("users.name"), dlg.user.name], [t("users.password"), dlg.pw]]}
      note=${t("users.pwonce")} onClose=${() => { close(); load(); }} />`}
  </div>`;
}
