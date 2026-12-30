// kit: the pieces of keel's page that other products' own pages share: sizes (gib, fsize, mib,
// Bar, KV), toast, loadCSS, Spinner/Reveal, ask/askText and Dialog/FormDialog, with kit.css for
// their looks. The one source is keelOS's keel/internal/web/static/app/kit.js; a product with a
// page of its own carries a copy that its build checks against this one (its tools/kit/sync.sh
// brings a new one). Change it here only, and keep it free of anything keel-only and of product
// names: it may import only preact/hooks, ./api.js (html) and ./i18n.js (t: dlg.ok, dlg.cancel,
// dlg.close, loading).
import { html } from "./api.js";
import { useEffect, useRef, useState } from "preact/hooks";
import { t } from "./i18n.js";

// errText: how FormDialog shows an error (keel: times in the browser's zone, setErrText).
let errText = (s) => s;
export function setErrText(f) { errText = f; }

// gib: a size in GiB; below 1 GiB in MiB (or KiB), so that a small amount does not read "0.0 GiB" (user 2026-10-03).
export function gib(bytes) {
  if (!bytes && bytes !== 0) return "–";
  if (bytes === 0) return "0 GiB";
  if (bytes < 2 ** 30) return fsize(bytes);
  const g = bytes / 2 ** 30;
  return g >= 1024 ? (g / 1024).toFixed(2) + " TiB" : g >= 10 ? g.toFixed(0) + " GiB" : g.toFixed(1) + " GiB";
}

// fsize: a file's or a small amount's size in the unit that fits (358 KiB, 12 MiB); from 1 GiB up as gib().
export function fsize(bytes) {
  if (!bytes && bytes !== 0) return "–";
  if (bytes >= 2 ** 30) return gib(bytes);
  if (bytes >= 2 ** 20) { const m = bytes / 2 ** 20; return (m >= 10 ? m.toFixed(0) : m.toFixed(1)) + " MiB"; }
  if (bytes >= 1024) return (bytes / 1024).toFixed(0) + " KiB";
  return bytes + " B";
}

export function mib(n) { return n >= 1024 && n % 1024 === 0 ? n / 1024 + " GiB" : n + " MiB"; }

export function Bar({ pct }) {
  if (pct === undefined || !isFinite(pct)) return null;
  return html`<div class="bar"><i style=${{ width: Math.min(100, Math.max(0, pct)).toFixed(0) + "%" }}></i></div>`;
}

export function KV({ k, v, pct }) {
  return html`<div class="kv"><div class="k">${k}</div><div class="v">${v}</div><${Bar} pct=${pct} /></div>`;
}

let toastTimer = 0;
export function toast(msg, ms) {
  let el = document.getElementById("toast");
  if (!el) {
    el = document.createElement("div");
    el.id = "toast";
    el.className = "toast";
    document.body.append(el);
  }
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, ms || 3500);
}

// loadCSS adds a stylesheet once.
export function loadCSS(href) {
  if (document.querySelector('link[href="' + href + '"]')) return;
  const l = document.createElement("link");
  l.rel = "stylesheet";
  l.href = href;
  document.head.append(l);
}

// Spinner: shown while a page loads; it appears only after 200 ms, so a quick answer does not
// flash it. One at a time (user 2026-10-26: "一次只能有一个转圈", docs/32 "页面框架先出"): every
// spinner of the page joins a queue and only the first in page order turns; the others are an
// empty mark until the one before them goes, then the next takes over at once. A spinner in an
// open dialog or in a row of buttons (.actions) is the answer to what the user just did: it
// always shows.
const spinQueue = new Set();
let spinOwner = null;
function spinPick() {
  let first = null;
  for (const s of spinQueue) {
    if (!s.el || !s.el.isConnected) continue;
    if (!first || (first.el.compareDocumentPosition(s.el) & Node.DOCUMENT_POSITION_PRECEDING)) first = s;
  }
  if (first === spinOwner) return;
  const old = spinOwner;
  spinOwner = first;
  if (old) old.bump();
  if (first) first.bump();
}
// Reveal: wraps what comes in place of a Spinner; it opens instead of appearing at full height
// (style.css .reveal). One child element.
export function Reveal({ children }) {
  return html`<div class="reveal">${children}</div>`;
}

export function Spinner({ small }) {
  const [on, setOn] = useState(false);
  const [, setN] = useState(0);
  const me = useRef(null);
  if (!me.current) me.current = { el: null, own: false, bump: () => setN((x) => x + 1) };
  useEffect(() => {
    const s = me.current;
    s.own = !!(s.el && s.el.closest("dialog, .actions")); // not queued
    if (!s.own) { spinQueue.add(s); spinPick(); }
    const id = setTimeout(() => setOn(true), 200);
    return () => {
      clearTimeout(id);
      if (spinQueue.delete(s) && spinOwner === s) { spinOwner = null; spinPick(); }
    };
  }, []);
  const ref = (el) => { if (el) me.current.el = el; };
  if (!on || (!me.current.own && spinOwner !== me.current)) return html`<span ref=${ref} class="spin-mark"></span>`;
  return html`<div ref=${ref} class=${"spin-wrap" + (small ? " small" : "")} role="status" aria-live="polite"><span class="spinner"></span><span class="muted small">${t("loading")}</span></div>`;
}

// ask / askText: the page's own confirm and prompt (user 2026-10-01: no browser popups for
// questions). A modal <dialog> with the question, OK and Cancel (Esc = Cancel); askText adds a
// text field. They resolve to true/false and to the text/null, like confirm() and prompt().
function dialogBox(message, withText, value) {
  return new Promise((resolve) => {
    const d = document.createElement("dialog");
    d.className = "ask";
    const p = document.createElement("p");
    p.textContent = message;
    p.style.whiteSpace = "pre-wrap";
    d.appendChild(p);
    let input = null;
    if (withText) {
      input = document.createElement("input");
      input.type = "text";
      input.autocomplete = "off";
      input.value = value || "";
      d.appendChild(input);
    }
    const row = document.createElement("div");
    row.className = "actions";
    const cancel = document.createElement("button");
    cancel.className = "btn";
    cancel.textContent = t("dlg.cancel");
    const ok = document.createElement("button");
    ok.className = "primary";
    ok.textContent = t("dlg.ok");
    row.append(cancel, ok);
    d.appendChild(row);
    let done = false;
    const finish = (v) => { if (done) return; done = true; d.close(); d.remove(); resolve(v); };
    cancel.onclick = () => finish(withText ? null : false);
    ok.onclick = () => finish(withText ? input.value : true);
    d.addEventListener("cancel", (e) => { e.preventDefault(); finish(withText ? null : false); });
    if (input) input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); ok.click(); } });
    document.body.appendChild(d);
    d.showModal();
    (input || ok).focus();
  });
}
// Dialog moves and resizes (user 2026-12-21, "like Synology's windows"): drag the title bar to
// move it, drag an edge or a corner to resize it, double-click the title bar for its first place
// and size again. The size it was given is kept per dialog (sizeKey, else the title when it is
// text) in localStorage and comes back the next time it opens; the place does not. Narrow
// screens (phones) keep the fixed dialog. Moving or resizing "pins" it: from then on it sits at
// a left/top of its own instead of the centre (and the market's --dlg-shift cascade).
const DLG_SIZES = "keel.dlg.size", DLG_KEEP = 60, DLG_MIN_W = 280, DLG_MIN_H = 140;
const dlgFixed = () => !window.matchMedia("(min-width: 640px)").matches;
const clamp = (v, lo, hi) => Math.max(lo, Math.min(v, hi));
function dlgSizes() {
  try { return JSON.parse(localStorage.getItem(DLG_SIZES) || "{}") || {}; } catch { return {}; }
}
function dlgSize(key, size) { // size undefined: read it; null: forget it; {w, h}: keep it
  if (!key) return null;
  const all = dlgSizes();
  if (size === undefined) return all[key] || null;
  delete all[key];
  if (size) {
    all[key] = size;
    const ks = Object.keys(all); // the oldest go first (insertion order)
    for (const k of ks.slice(0, Math.max(0, ks.length - DLG_KEEP))) delete all[k];
  }
  try { localStorage.setItem(DLG_SIZES, JSON.stringify(all)); } catch { /* private mode, full */ }
  return size;
}
function dlgPin(d) {
  if (d.dataset.pinned) return;
  const r = d.getBoundingClientRect();
  Object.assign(d.style, { margin: "0", inset: `${r.top}px auto auto ${r.left}px`, transform: "none" });
  d.dataset.pinned = "1";
}
function dlgUnpin(d) {
  for (const k of ["margin", "inset", "transform", "width", "height", "maxWidth", "maxHeight"]) d.style[k] = "";
  delete d.dataset.pinned;
}
// dlgTrack follows one pointer from its pointerdown on e.currentTarget until it is let go.
function dlgTrack(e, move, end) {
  e.preventDefault();
  const el = e.currentTarget;
  el.setPointerCapture(e.pointerId);
  const up = () => {
    el.removeEventListener("pointermove", move);
    el.removeEventListener("pointerup", up);
    el.removeEventListener("pointercancel", up);
    if (end) end();
  };
  el.addEventListener("pointermove", move);
  el.addEventListener("pointerup", up);
  el.addEventListener("pointercancel", up);
}
const DLG_EDGES = ["n", "s", "e", "w", "ne", "nw", "se", "sw"];

// Dialog: a modal <dialog> with a title; closing it (Esc, a button) calls onClose. The pages
// show lists; whatever adds or edits something opens in one (user 2026-10-03: adding is rare,
// its form does not belong on the page).
// wide: a dialog that shows something to read (a config, a log) rather than a form.
// The × at the right of the title closes it like Esc and the form's Cancel (user 2026-10-07:
// "关闭放右上"); a dialog that only shows something has no Close button at the bottom. The
// header stays put, the body scrolls. busy: the × is off (FormDialog while its submit runs).
// sizeKey: under what the size it is given is kept (default: the title, when it is text).
export function Dialog({ title, children, onClose, wide, busy, sizeKey }) {
  const ref = useRef(null);
  const busyRef = useRef(false);
  busyRef.current = !!busy;
  const key = sizeKey || (typeof title === "string" ? title : "");
  useEffect(() => {
    const d = ref.current;
    const s = !dlgFixed() && dlgSize(key);
    if (s) Object.assign(d.style, { width: Math.min(s.w, innerWidth - 32) + "px", height: Math.min(s.h, innerHeight - 32) + "px" });
    d.showModal();
    // showModal focuses the first control, now the ×: the form's first field instead (as before),
    // or the control marked data-focus (the upgrade's "switch now")
    const x = d.querySelector(".dlg-x");
    if (document.activeElement === x) {
      const first = d.querySelector(".dlg-body [data-focus]:not(:disabled)") ||
        d.querySelector(".dlg-body :is(input, select, textarea, button, a[href]):not(:disabled):not([type=hidden])");
      if (first) first.focus(); else { x.blur(); d.focus(); }
    }
    const f = () => onClose();
    const esc = (e) => { if (busyRef.current) e.preventDefault(); }; // Esc waits like the buttons
    const keep = () => { // the browser window got smaller: a pinned dialog's title bar stays in it
      if (!d.dataset.pinned) return;
      const r = d.getBoundingClientRect();
      d.style.inset = `${clamp(r.top, 0, innerHeight - 36)}px auto auto ${clamp(r.left, 100 - r.width, innerWidth - 100)}px`;
    };
    d.addEventListener("close", f);
    d.addEventListener("cancel", esc);
    addEventListener("resize", keep);
    return () => { d.removeEventListener("close", f); d.removeEventListener("cancel", esc); removeEventListener("resize", keep); };
  }, []);
  const move = (e) => {
    if (e.button !== 0 || e.target.closest(".dlg-x") || dlgFixed()) return;
    const d = ref.current;
    dlgPin(d);
    const r = d.getBoundingClientRect(), x0 = e.clientX, y0 = e.clientY;
    dlgTrack(e, (ev) => {
      const left = clamp(r.left + ev.clientX - x0, 100 - r.width, innerWidth - 100);
      const top = clamp(r.top + ev.clientY - y0, 0, innerHeight - 36);
      d.style.inset = `${top}px auto auto ${left}px`;
    });
  };
  const resize = (e) => {
    if (e.button !== 0 || dlgFixed()) return;
    const dir = e.currentTarget.dataset.dir, d = ref.current;
    dlgPin(d);
    const r = d.getBoundingClientRect(), x0 = e.clientX, y0 = e.clientY;
    Object.assign(d.style, { maxWidth: "none", maxHeight: "none" });
    dlgTrack(e, (ev) => {
      const dx = ev.clientX - x0, dy = ev.clientY - y0;
      let left = r.left, top = r.top, w = r.width, h = r.height;
      if (dir.includes("e")) w = clamp(r.width + dx, DLG_MIN_W, innerWidth - r.left);
      if (dir.includes("s")) h = clamp(r.height + dy, DLG_MIN_H, innerHeight - r.top);
      if (dir.includes("w")) { w = clamp(r.width - dx, DLG_MIN_W, r.right); left = r.right - w; }
      if (dir.includes("n")) { h = clamp(r.height - dy, DLG_MIN_H, r.bottom); top = r.bottom - h; }
      Object.assign(d.style, { inset: `${top}px auto auto ${left}px`, width: w + "px", height: h + "px" });
    }, () => dlgSize(key, { w: Math.round(d.offsetWidth), h: Math.round(d.offsetHeight) }));
  };
  const reset = (e) => {
    if (e.target.closest(".dlg-x") || dlgFixed()) return;
    dlgUnpin(ref.current);
    dlgSize(key, null);
  };
  return html`<dialog ref=${ref} tabindex="-1" class=${"form-dialog" + (wide ? " wide" : "")}>
    <div class="dlg-head" onPointerDown=${move} onDblClick=${reset}><h3>${title}</h3><button type="button" class="dlg-x" title=${t("dlg.close")} aria-label=${t("dlg.close")}
      disabled=${!!busy} onClick=${() => onClose()}>×</button></div>
    <div class="dlg-body">${children}</div>
    ${DLG_EDGES.map((dir) => html`<div class="dlg-rs" data-dir=${dir} aria-hidden="true" onPointerDown=${resize}></div>`)}</dialog>`;
}

// FormDialog: a Dialog around a form with its two buttons. submit is the label of the button
// that runs onSubmit (async); while it runs the buttons are off; when it throws, the message
// shows in the dialog, which stays open; otherwise the dialog closes. disabled: the form is
// not ready (nothing chosen yet); danger: the button is a destructive one; wide: as Dialog's.
export function FormDialog({ title, submit, danger, disabled, wide, onSubmit, onClose, children }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const go = async (ev) => {
    ev.preventDefault();
    setErr("");
    setBusy(true);
    try { await onSubmit(); } catch (e) { setErr(errText(e.message || String(e))); setBusy(false); return; }
    onClose();
  };
  return html`<${Dialog} title=${title} onClose=${onClose} wide=${wide} busy=${busy}><form class="stack" onSubmit=${go}>
    ${children}
    ${err && html`<p class="error">${err}</p>`}
    <div class="actions dlg-actions"><button type="submit" class=${danger ? "btn danger" : "primary"} disabled=${busy || !!disabled}>${submit || t("dlg.ok")}</button>
      <button type="button" disabled=${busy} onClick=${onClose}>${t("dlg.cancel")}</button>${busy && html`<${Spinner} small=${true} />`}</div>
  </form><//>`;
}

export const ask = (message) => dialogBox(message, false);
export const askText = (message, value) => dialogBox(message, true, value);
