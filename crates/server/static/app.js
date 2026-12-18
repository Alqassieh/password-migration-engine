// The read-only status page. Every value from the API reaches the page through textContent only.
"use strict";

const KEY = "pme-admin-token";
const POLL_MS = 5000;
const MAX_RETRY_MS = 30000;
const ENTER = "Enter the admin token";
const $ = (id) => document.getElementById(id);

// Session storage can throw (disabled, private mode): the page then works without remembering the token.
function load() { try { return sessionStorage.getItem(KEY); } catch (_) { return null; } }
function save(t) { try { sessionStorage.setItem(KEY, t); } catch (_) { /* kept in memory only */ } }
function drop() { try { sessionStorage.removeItem(KEY); } catch (_) { /* nothing was stored */ } }

let token = load();
let timer = null, busy = false, failures = 0, blockedUntil = 0;

function say(message, kind) { $("state").textContent = message; $("state").dataset.kind = kind; }

// The one timer: a poll, a retry or a countdown step. Never more than one is pending.
function later(fn, ms) { clearTimeout(timer); timer = setTimeout(() => { timer = null; fn(); }, ms); }

const isNum = (v) => typeof v === "number" && Number.isFinite(v);
const num = (v) => (isNum(v) ? v.toLocaleString() : "–");
const when = (ts) => (ts === 0 ? "not recorded" : isNum(ts) ? new Date(ts * 1000).toLocaleString() : "–"); // imports carry ts 0
const label = (kind) => { const s = String(kind).replace(/_/g, " "); return s.charAt(0).toUpperCase() + s.slice(1); };
const show = (id, value) => { $(id).textContent = value; };

function cell(tr, value, title) {
  const td = tr.appendChild(document.createElement("td"));
  td.textContent = value;
  if (title !== undefined) td.title = title;
  return td;
}

function render(d) {
  const a = d.accounts || {};
  show("server-time", when(d.server_time));
  $("server-time").title = String(d.server_time);
  show("updated", new Date().toLocaleTimeString());
  const pct = isNum(d.migrated_percent) ? d.migrated_percent : 0;
  show("percent", pct.toFixed(1) + "%");
  $("progress").value = pct;
  $("progress").textContent = pct.toFixed(1) + "%";
  for (const s of ["total", "md5", "wrapped", "migrated", "expired"]) show("n-" + s, num(a[s]));
  const g = d.gate || {}, audit = d.audit || {};
  const figures = { "in-flight": g.in_flight, capacity: g.capacity, shed: d.shed_count, "audit-total": audit.total };
  for (const [id, v] of Object.entries(figures)) show(id, num(v));
  const kinds = Object.entries(audit.by_kind || {});
  const max = Math.max(1, ...kinds.map(([, n]) => (isNum(n) ? n : 0)));
  $("kinds").replaceChildren(...kinds.map(([kind, n]) => {
    const tr = document.createElement("tr");
    if (!n) tr.className = "zero";
    cell(tr, label(kind), String(kind));
    cell(tr, num(n)).className = "n";
    const bar = cell(tr, "").appendChild(document.createElement("progress"));
    Object.assign(bar, { max, value: isNum(n) ? n : 0 });
    bar.setAttribute("aria-hidden", "true");
    return tr;
  }));
  const events = Array.isArray(d.recent) ? d.recent : [];
  $("events").replaceChildren(...events.map((e) => {
    const tr = document.createElement("tr");
    const cells = [[when(e.ts), String(e.ts)], [label(e.kind), String(e.kind)], [e.username ?? "–"], [e.ip ?? "–"], [e.state ?? "–"]];
    for (const [v, title] of cells) cell(tr, v, title);
    return tr;
  }));
  $("no-events").hidden = events.length > 0;
}

function connected(on) { $("connect").hidden = on; $("dash").hidden = !on; }

function forget(message, kind) {
  token = null; drop(); stop();
  $("kinds").replaceChildren(); $("events").replaceChildren();
  connected(false);
  say(message, kind);
  $("token").focus();
}

function stop() { clearTimeout(timer); timer = null; failures = 0; }

function countdown() {
  const left = Math.ceil((blockedUntil - Date.now()) / 1000);
  if (left <= 0) { blockedUntil = 0; poll(); return; }
  say(`Too many attempts, wait ${left} s`, "warn");
  later(countdown, 1000);
}

function unavailable() {
  failures += 1;
  $("dash").classList.add("stale");
  const wait = Math.min(MAX_RETRY_MS, POLL_MS * 2 ** (failures - 1));
  say(`Server unavailable. Retrying in ${wait / 1000} s.`, "error");
  later(poll, wait);
}

// One request at a time; the next one is scheduled only when this one has finished.
async function poll() {
  if (!token || busy || document.hidden) return;
  if (Date.now() < blockedUntil) { countdown(); return; }
  const sent = token;
  busy = true;
  if ($("dash").hidden) say("Loading", "busy");
  let res = null, body = null;
  try {
    res = await fetch("/admin/status", { cache: "no-store", credentials: "omit", headers: { Authorization: "Bearer " + sent } });
    if (res.status === 200) body = await res.json();
  } catch (_) { body = null; }
  busy = false;
  if (token !== sent) { poll(); return; } // forgotten or replaced while the request ran
  if (body && typeof body === "object") {
    failures = 0;
    render(body);
    connected(true);
    $("dash").classList.remove("stale");
    say("Connected. Refreshes every 5 s.", "ok");
    later(poll, POLL_MS);
  } else if (res && res.status === 401) {
    forget("Unauthorized: the token was refused", "error");
  } else if (res && res.status === 429) {
    const n = Number.parseInt(res.headers.get("Retry-After") ?? "", 10);
    blockedUntil = Date.now() + (n > 0 && n <= 3600 ? n : 5) * 1000;
    countdown();
  } else {
    unavailable();
  }
}

$("connect").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const value = $("token").value.trim();
  $("token").value = ""; // the typed token is not kept in the page
  if (!value) return;
  token = value; save(value); stop();
  poll();
});

$("forget").addEventListener("click", () => forget(ENTER, "idle"));

// Paused while the tab is hidden; a pending timer still fires, finds the tab hidden and stops.
document.addEventListener("visibilitychange", () => { if (!document.hidden && token && timer === null && !busy) poll(); });

if (token) poll(); else say(ENTER, "idle");
