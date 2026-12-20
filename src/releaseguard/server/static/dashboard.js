// ReleaseGuard dashboard. All server data is written with textContent (never innerHTML),
// so names and audit details can't inject markup.
"use strict";

const state = { token: sessionStorage.getItem("rg_token"), user: sessionStorage.getItem("rg_user") };

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}

function row(cells) {
  const tr = document.createElement("tr");
  for (const c of cells) tr.appendChild(c instanceof Node ? c : el("td", c));
  return tr;
}

function emptyRow(tbody, cols, text) {
  const td = el("td", text, "empty");
  td.colSpan = cols;
  tbody.replaceChildren(row([td]));
}

async function api(path, options = {}) {
  const headers = options.headers || {};
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  const res = await fetch(path, { ...options, headers });
  if (res.status === 401 && state.token) signOut();
  return res;
}

function signOut() {
  state.token = state.user = null;
  sessionStorage.removeItem("rg_token");
  sessionStorage.removeItem("rg_user");
  renderSession();
}

function renderSession() {
  document.getElementById("who").textContent = state.user ? `Signed in as ${state.user}` : "Not signed in";
  document.getElementById("logout").hidden = !state.token;
}

function needLogin(show) {
  document.getElementById("login-box").hidden = !show;
}

// --- tabs ---------------------------------------------------------------------------

const loaders = { releases: loadReleases, crls: loadCrls, publish: showPublish, audit: loadAudit };
let current = "releases";

function showTab(name) {
  current = name;
  for (const b of document.querySelectorAll("nav button")) b.classList.toggle("active", b.dataset.tab === name);
  for (const s of document.querySelectorAll(".tab")) s.hidden = s.id !== `tab-${name}`;
  needLogin(false);
  loaders[name]();
}

async function loadReleases() {
  const body = document.getElementById("releases-body");
  const res = await api("/releases");
  const items = res.ok ? await res.json() : [];
  if (!items.length) return emptyRow(body, 7, "No releases published yet.");
  body.replaceChildren(...items.map((r) => {
    const link = el("a", "download");
    link.href = `/releases/${encodeURIComponent(r.name)}/${encodeURIComponent(r.version)}/artifact`;
    const linkCell = el("td");
    linkCell.appendChild(link);
    return row([r.name, r.version, r.publisher, r.approver, el("td", r.sha256, "mono"),
                r.published_at.replace("T", " ").slice(0, 19), linkCell]);
  }));
}

async function loadCrls() {
  const body = document.getElementById("crls-body");
  const res = await api("/crls/status");
  const items = res.ok ? await res.json() : [];
  if (!items.length) return emptyRow(body, 5, "No CRLs uploaded. Clients will refuse every update until there are.");
  const now = Date.now();
  body.replaceChildren(...items.map((c) => {
    const next = Date.parse(c.next_update);
    const hours = (next - now) / 3.6e6;
    const status = hours < 0 ? el("td", "STALE: clients will refuse updates", "bad")
      : hours < 48 ? el("td", `expires in ${Math.round(hours)} h, republish soon`, "warn")
      : el("td", "current", "ok");
    return row([c.issuer, c.crl_number, c.revoked, c.next_update.replace("T", " ").slice(0, 19), status]);
  }));
}

function showPublish() {
  if (!state.token) needLogin(true);
}

async function loadAudit() {
  const body = document.getElementById("audit-body");
  const badge = document.getElementById("audit-status");
  if (!state.token) {
    needLogin(true);
    badge.textContent = "Sign in as an admin to see the audit log.";
    badge.className = "badge";
    return emptyRow(body, 6, "");
  }
  const [logRes, verRes] = await Promise.all([api("/audit?limit=200"), api("/audit/verify")]);
  if (logRes.status === 403) {
    badge.textContent = "Only admins can read the audit log.";
    badge.className = "badge bad";
    return emptyRow(body, 6, "");
  }
  if (verRes.ok) {
    const v = await verRes.json();
    badge.textContent = v.ok
      ? `Chain verified: all ${v.entries} entries intact and signed`
      : `TAMPERING DETECTED at entry ${v.bad_entry}: ${v.problem}`;
    badge.className = `badge ${v.ok ? "ok" : "bad"}`;
  }
  const items = logRes.ok ? await logRes.json() : [];
  if (!items.length) return emptyRow(body, 6, "Log is empty.");
  body.replaceChildren(...items.map((e) => row([
    e.id, e.timestamp.replace("T", " ").slice(0, 19), e.actor,
    el("td", e.action, e.action.endsWith("rejected") || e.action.endsWith("failed") ? "bad" : ""),
    el("td", e.details, "mono"), el("td", e.entry_hash.slice(0, 16) + "…", "mono"),
  ])));
}

// --- forms --------------------------------------------------------------------------

document.getElementById("login-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const form = new FormData(ev.target);
  const err = document.getElementById("login-error");
  err.textContent = "";
  const res = await fetch("/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: form.get("username"), password: form.get("password") }),
  });
  if (!res.ok) {
    err.textContent = "Wrong username or password.";
    return;
  }
  const data = await res.json();
  state.token = data.access_token;
  state.user = String(form.get("username"));
  sessionStorage.setItem("rg_token", state.token);
  sessionStorage.setItem("rg_user", state.user);
  ev.target.reset();
  renderSession();
  showTab(current);
});

document.getElementById("publish-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const out = document.getElementById("publish-result");
  out.textContent = "Checking…";
  out.className = "";
  const res = await api("/releases", { method: "POST", body: new FormData(ev.target) });
  const data = await res.json().catch(() => ({}));
  if (res.status === 201) {
    out.textContent = `Published ${data.name} ${data.version} (publisher ${data.publisher}, approver ${data.approver}).`;
    out.className = "ok";
    ev.target.reset();
  } else if (res.status === 401) {
    out.textContent = "Please sign in first.";
    out.className = "error";
    needLogin(true);
  } else {
    out.textContent = typeof data.detail === "string" ? data.detail : `Upload failed (${res.status}).`;
    out.className = "error";
  }
});

document.getElementById("logout").addEventListener("click", () => { signOut(); showTab(current); });
for (const b of document.querySelectorAll("nav button")) b.addEventListener("click", () => showTab(b.dataset.tab));

renderSession();
showTab("releases");
