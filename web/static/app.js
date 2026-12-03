// ckproxy web interface. Everything shown from the server goes in through
// textContent, never as HTML.
"use strict";

const $ = (id) => document.getElementById(id);
let session = null;
let view = null;
let timer = null;
let poolsState = null;
const VIEWS = ["status", "miners", "pools", "logs"];

// ---------------------------------------------------------------------------
// Helpers

function el(tag, attrs, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k in e && typeof v !== "string") e[k] = v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}

class ApiError extends Error {
  constructor(status, body) {
    super((body && body.error) || "Request failed (" + status + ")");
    this.status = status;
    this.body = body;
  }
}

async function api(method, path, body) {
  const opts = { method, credentials: "same-origin", headers: { "X-Requested-By": "ckproxy-web" } };
  if (method === "POST") {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body || {});
  }
  let resp;
  try {
    resp = await fetch(path, opts);
  } catch (e) {
    throw new ApiError(0, { error: "Cannot reach the ckproxy web service" });
  }
  let data = null;
  try {
    data = await resp.json();
  } catch (e) {
    data = null;
  }
  if (resp.status === 401) {
    showLogin();
  }
  if (!resp.ok) throw new ApiError(resp.status, data);
  return data;
}

function hashrate(dsps) {
  if (typeof dsps !== "number" || !isFinite(dsps)) return "-";
  let h = dsps * 4294967296;
  const units = ["H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s"];
  let i = 0;
  while (h >= 1000 && i < units.length - 1) {
    h /= 1000;
    i++;
  }
  return h.toFixed(h < 10 ? 2 : h < 100 ? 1 : 0) + " " + units[i];
}

function number(n) {
  if (typeof n !== "number" || !isFinite(n)) return "-";
  if (Math.abs(n) >= 1e6) {
    const units = ["", "k", "M", "G", "T", "P", "E"];
    let i = 0;
    while (Math.abs(n) >= 1000 && i < units.length - 1) {
      n /= 1000;
      i++;
    }
    return n.toFixed(2) + units[i];
  }
  return Math.round(n).toLocaleString();
}

function duration(seconds) {
  if (typeof seconds !== "number" || !isFinite(seconds) || seconds < 0) return "-";
  seconds = Math.floor(seconds);
  const d = Math.floor(seconds / 86400), h = Math.floor(seconds / 3600) % 24;
  const m = Math.floor(seconds / 60) % 60, s = seconds % 60;
  if (d) return d + "d " + h + "h";
  if (h) return h + "h " + m + "m";
  if (m) return m + "m " + s + "s";
  return s + "s";
}

function si(n) {
  if (typeof n !== "number" || !isFinite(n)) return "-";
  const units = ["", "k", "M", "G", "T", "P", "E"];
  let i = 0;
  while (Math.abs(n) >= 1000 && i < units.length - 1) {
    n /= 1000;
    i++;
  }
  return n.toFixed(2) + (units[i] ? " " + units[i] : "");
}

function btc(sats) {
  if (typeof sats !== "number" || !isFinite(sats)) return "-";
  return Math.floor(sats / 1e8) + "." + String(sats % 1e8).padStart(8, "0") + " BTC";
}

function milliseconds(ms) {
  if (typeof ms !== "number" || !isFinite(ms)) return "-";
  return (ms < 10 ? ms.toFixed(1) : Math.round(ms)) + " ms";
}

// An address shortened as its first 8 and last 6 characters, in groups of 4
function shortAddress(a) {
  const group = (s) => s.match(/.{1,4}/g).join(" ");
  return a.length <= 20 ? group(a) : group(a.slice(0, 8)) + "..." + group(a.slice(-6));
}

function ago(when, now) {
  if (!when) return "never";
  return duration(now - when) + " ago";
}

function setRows(table, rows, empty, cols) {
  const tbody = table.tBodies[0];
  tbody.replaceChildren();
  if (!rows.length) {
    tbody.append(el("tr", {}, el("td", { class: "muted", colSpan: cols }, empty)));
    return;
  }
  for (const r of rows) tbody.append(r);
}

// ---------------------------------------------------------------------------
// Banners

function renderBanners(status) {
  const box = $("banners");
  box.replaceChildren();
  if (!status) return;
  if (status.up === false) {
    box.append(el("div", { class: "banner bad" }, "ckproxy is not running. ",
      "It may be restarting; this page keeps checking."));
  }
  if (status.cert_warning) box.append(el("div", { class: "banner warn" }, status.cert_warning));
  if (status.changed) {
    const c = status.changed;
    box.append(el("div", { class: "banner warn" },
      "Pools changed at " + new Date(c.time * 1000).toLocaleString() + " from " + c.source + ". ",
      "If that was not you, check the pools now.",
      el("button", { type: "button", class: "small-button", onclick: acknowledge }, "Acknowledge")));
  }
}

async function acknowledge() {
  try {
    await api("POST", "/api/changes/ack", {});
  } catch (e) {
    return;
  }
  refresh();
}

function renderMode(mode) {
  const parts = [mode.internet ? "Internet access" : "Local network only"];
  parts.push(mode.token ? "token required" : "no token");
  if (mode.tls) parts.push("HTTPS");
  $("mode").textContent = parts.join(" · ");
  $("mode").className = "mode " + (mode.internet ? "internet" : "lan");
}

// ---------------------------------------------------------------------------
// Login

function showLogin() {
  stopTimer();
  view = null;
  $("nav").hidden = true;
  $("logout").hidden = true;
  $("banners").replaceChildren();
  for (const v of document.querySelectorAll(".view")) v.hidden = v.id !== "view-login";
  $("login-token").focus();
  // The session may have ended because the access settings changed
  fetch("/api/session", { credentials: "same-origin" }).then((r) => r.json()).then((s) => {
    session = s;
    renderMode(s.mode);
  }).catch(() => {});
}

async function login(token) {
  $("login-error").hidden = true;
  try {
    await api("POST", "/api/login", { token });
  } catch (e) {
    $("login-error").textContent = e.message;
    $("login-error").hidden = false;
    return false;
  }
  $("login-token").value = "";
  await start();
  return true;
}

// ---------------------------------------------------------------------------
// Views

function stopTimer() {
  if (timer) clearInterval(timer);
  timer = null;
}

function show(name) {
  view = name;
  stopTimer();
  for (const v of document.querySelectorAll(".view")) v.hidden = v.id !== "view-" + name;
  for (const t of document.querySelectorAll(".tab")) t.classList.toggle("active", t.dataset.view === name);
  if (location.hash !== "#" + name) history.replaceState(null, "", "/#" + name);
  if (name === "pools") {
    loadPools();
    // The banner still follows ckproxy while editing
    timer = setInterval(refreshStatus, 10000);
    refreshStatus();
  } else if (name === "logs") {
    loadLogs();
    refreshStatus();
  } else {
    refresh();
    timer = setInterval(refresh, 5000);
  }
}

function refresh() {
  if (view === "miners") return Promise.all([refreshStatus(), refreshMiners()]);
  return refreshStatus();
}

async function refreshStatus() {
  let s;
  try {
    s = await api("GET", "/api/status");
  } catch (e) {
    if (e.status !== 401) renderBanners({ up: false });
    return;
  }
  renderBanners(s);
  renderMode(s.mode);
  if (view === "status") renderStatus(s);
}

function renderStatus(s) {
  const p = s.poolstats || {};
  for (const k of ["1", "5", "60", "1440", "10080"]) $("hr" + k).textContent = hashrate(p["dsps" + k]);
  $("accepted").textContent = number(p.accepted);
  $("rejected").textContent = number(p.rejected);
  $("workers").textContent = s.up ? number(p.workers) + " / " + number(p.users) : "-";
  $("uptime").textContent = p.start ? duration(s.now - p.start) : "-";

  const note = $("upstream-note");
  note.hidden = !s.error;
  note.textContent = s.error || "";
  const info = s.poolinfo || {};
  const rows = (s.upstreams || []).map((u, i) => {
    let state = u.active ? "In use" : u.disabled ? "Disabled" : u.alive ? "Standby" : "Down";
    let latency = "-";
    if (u.active && info.latency && info.latency.url === u.url)
      latency = info.latency.ms === null ? "No connect" : milliseconds(info.latency.ms);
    const cls = u.active ? "good" : u.alive ? "" : "bad";
    // The key gets its own line, so show the url without it
    const pool = el("td", { class: "url" }, u.key ? u.url.slice(0, -(u.key.length + 1)) : u.url);
    if (u.key) pool.append(el("div", { class: "key" }, "Authority key " + u.key));
    return el("tr", {},
      el("td", {}, String(i + 1)),
      pool,
      el("td", {}, el("span", { class: "proto " + u.protocol.toLowerCase() }, u.protocol)),
      el("td", {}, el("span", { class: "state " + cls }, state)),
      el("td", {}, latency),
      el("td", { class: "url" }, u.auth || ""),
      el("td", {}, number(u.diff)),
      el("td", {}, number(u.accepted)),
      el("td", {}, number(u.rejected)));
  });
  setRows($("upstreams"), rows, s.up ? "No upstream pool connected yet" : "ckproxy is not running", 9);
  const active = (s.upstreams || []).find((u) => u.active);
  renderBlock(s.up ? info : {}, active ? active.url : null);
  $("fetched").textContent = s.fetched ? "Updated " + new Date(s.fetched * 1000).toLocaleTimeString() : "";
}

function renderBlock(info, activeUrl) {
  // Only a job read from the pool in use, not one from before a switch
  const b = info.block && info.block.url === activeUrl ? info.block : null;
  const note = $("block-note");
  $("block").hidden = !b;
  note.hidden = !!b;
  note.textContent = (info.block && !b) || !info.block_error ? "Waiting for a job from ckproxy"
                                                             : info.block_error;
  if (!b) return;
  $("block-height").textContent = b.height === null ? "-" : String(b.height);
  $("block-diff").textContent = si(b.difficulty);
  $("block-scriptsig").textContent = b.scriptsig;
  $("block-value").textContent = btc(b.value);
  const outs = b.outputs.map((o) => {
    let label;
    if (o.address) {
      // In full, in groups of 4 that copy without the gaps; shortened on
      // narrow screens
      const groups = o.address.match(/.{1,4}/g).map((g) => el("span", { class: "g" }, g));
      label = el("span", { class: "mono" + (o.ours ? " ours" : ""), title: o.address },
                 el("span", { class: "addr-full" }, groups),
                 el("span", { class: "addr-short" }, shortAddress(o.address)),
                 o.ours ? " \u2605" : "");
    } else if (o.op_return !== undefined) {
      label = el("span", { class: "mono muted" }, "OP_RETURN: " + o.op_return);
    } else {
      label = el("span", { class: "mono muted", title: o.script }, "Script " + o.script.slice(0, 16) + "...");
    }
    return el("div", { class: "output" }, label,
              el("span", { class: "amount" }, o.value || o.address ? btc(o.value) : ""));
  });
  $("block-outputs").replaceChildren(...outs);
}

async function refreshMiners() {
  let m;
  try {
    m = await api("GET", "/api/miners");
  } catch (e) {
    return;
  }
  const now = m.now;
  const workers = [...m.workers].sort((a, b) => (b.dsps5 || 0) - (a.dsps5 || 0)).map((w) =>
    el("tr", { class: w.idle ? "idle" : "" },
      el("td", { class: "url" }, w.worker || ""),
      el("td", {}, hashrate(w.dsps1)),
      el("td", {}, hashrate(w.dsps5)),
      el("td", {}, hashrate(w.dsps60)),
      el("td", {}, hashrate(w.dsps1440)),
      el("td", {}, number(w.bestdiff)),
      el("td", {}, ago(w.lastshare, now))));
  setRows($("workers-table"), workers, "No workers", 7);
  const clients = [...m.clients].sort((a, b) => a.id - b.id).map((c) =>
    el("tr", { class: c.idle ? "idle" : "" },
      el("td", {}, String(c.id)),
      el("td", { class: "url" }, c.workername || ""),
      el("td", {}, c.address || ""),
      el("td", { class: "url" }, c.useragent || ""),
      el("td", {}, number(c.diff)),
      el("td", {}, hashrate(c.dsps1)),
      el("td", {}, ago(c.lastshare, now))));
  setRows($("clients-table"), clients, "No miners connected", 7);
}

async function loadLogs() {
  try {
    const l = await api("GET", "/api/logs");
    $("logs-path").textContent = l.path;
    const pre = $("logs-text");
    pre.textContent = l.text;
    pre.scrollTop = pre.scrollHeight;
  } catch (e) {
    $("logs-text").textContent = e.message;
  }
}

// ---------------------------------------------------------------------------
// Pool editor

async function loadPools() {
  $("pools-message").textContent = "";
  $("pools-message").className = "";
  try {
    const p = await api("GET", "/api/pools");
    poolsState = {
      version: p.version,
      listen: p.listen,
      pools: p.pools.map((x, i) => ({ url: x.url, auth: x.auth, pass: "", hasPass: x.has_pass, orig: i })),
    };
    $("pools-path").textContent = "Editing " + p.path;
  } catch (e) {
    poolsState = null;
    $("pool-list").replaceChildren(el("p", { class: "error" }, e.message));
    return;
  }
  const port = $("listen-port");
  port.value = poolsState.listen.port || "";
  port.disabled = !poolsState.listen.editable;
  $("listen-note").textContent = poolsState.listen.editable ? "" :
    "Set up by hand in ckproxy.conf: " + (poolsState.listen.urls || []).join(", ");
  renderPools();
}

function renderPools(errors) {
  const list = $("pool-list");
  list.replaceChildren();
  poolsState.pools.forEach((p, i) => {
    const result = el("div", { class: "pool-result" });
    const err = errors && errors[i];
    if (err) result.append(el("span", { class: "error" }, err));
    const url = el("input", { type: "text", value: p.url, spellcheck: "false", placeholder: "host:port or host:port/AUTHORITYKEY",
      oninput: (e) => { p.url = e.target.value.trim(); } });
    const auth = el("input", { type: "text", value: p.auth, spellcheck: "false", placeholder: "Bitcoin address or username",
      oninput: (e) => { p.auth = e.target.value.trim(); } });
    const pass = el("input", { type: "password", value: p.pass, autocomplete: "new-password",
      placeholder: p.hasPass && p.orig !== null ? "unchanged" : "x",
      oninput: (e) => { p.pass = e.target.value; } });
    const test = el("button", { type: "button", onclick: () => testPool(p, result, test) }, "Test");
    list.append(el("div", { class: "pool" + (err ? " invalid" : "") },
      el("div", { class: "pool-num" }, String(i + 1)),
      el("div", { class: "pool-fields" },
        el("label", {}, "URL", url),
        el("div", { class: "pair" },
          el("label", {}, "Username", auth),
          el("label", {}, "Password", pass)),
        result),
      el("div", { class: "pool-buttons" },
        el("button", { type: "button", title: "Move up", disabled: i === 0, onclick: () => move(i, -1) }, "↑"),
        el("button", { type: "button", title: "Move down", disabled: i === poolsState.pools.length - 1,
          onclick: () => move(i, 1) }, "↓"),
        test,
        el("button", { type: "button", class: "danger-text", disabled: poolsState.pools.length === 1,
          onclick: () => { poolsState.pools.splice(i, 1); renderPools(); } }, "Remove"))));
  });
}

function move(i, d) {
  const p = poolsState.pools;
  [p[i], p[i + d]] = [p[i + d], p[i]];
  renderPools();
}

async function testPool(p, result, button) {
  button.disabled = true;
  result.replaceChildren(el("span", { class: "muted" }, "Testing " + p.url + "…"));
  try {
    const r = await api("POST", "/api/pooltest", { url: p.url });
    result.replaceChildren(el("span", { class: r.ok ? "good" : "error" }, r.message));
  } catch (e) {
    result.replaceChildren(el("span", { class: "error" }, e.message));
  } finally {
    button.disabled = false;
  }
}

function editedPools() {
  return poolsState.pools.map((p) => ({
    url: p.url,
    auth: p.auth,
    // An empty password field keeps the stored one
    pass: p.pass === "" ? null : p.pass,
    orig: p.orig,
  }));
}

function listenPort() {
  const v = $("listen-port").value;
  return v === "" ? null : Number(v);
}

async function reviewPools() {
  const msg = $("pools-message");
  msg.textContent = "";
  msg.className = "";
  const body = { pools: editedPools(), listen_port: listenPort() };
  let check;
  try {
    check = await api("POST", "/api/pools/check", body);
  } catch (e) {
    msg.textContent = e.message;
    msg.className = "error";
    return;
  }
  if (!check.ok) {
    renderPools(check.errors);
    msg.textContent = "Fix the pools marked in red first.";
    msg.className = "error";
    return;
  }
  renderPools();
  const list = $("confirm-pools");
  list.replaceChildren(...poolsState.pools.map((p, i) => {
    const info = check.pools[i];
    const item = el("li", {},
      el("span", { class: "proto " + info.protocol.toLowerCase() }, info.protocol), " ",
      el("span", { class: "url" }, info.host + ":" + info.port), " as ",
      el("span", { class: "url" }, p.auth));
    if (info.key) {
      item.append(el("div", { class: "key" }, "Authority key ", el("strong", {}, info.key)),
        el("div", { class: "muted small" }, "Check this matches the key the pool publishes."));
    }
    return item;
  }));
  $("confirm-warnings").replaceChildren(...check.warnings.map((w) => el("p", { class: "warning strong" }, w)));
  const lp = $("confirm-listen");
  const port = listenPort();
  lp.hidden = port === null || port === poolsState.listen.port;
  lp.textContent = "Miners must be reconfigured to connect to port " + port + " instead of " +
    poolsState.listen.port + ".";
  const dialog = $("confirm");
  dialog.returnValue = "";
  dialog.showModal();
  dialog.addEventListener("close", async () => {
    if (dialog.returnValue === "save") await savePools(body);
  }, { once: true });
}

async function savePools(body) {
  const msg = $("pools-message");
  const save = $("pools-save");
  save.disabled = true;
  msg.className = "muted";
  msg.textContent = "Saving and restarting ckproxy… this takes up to half a minute.";
  try {
    const r = await api("POST", "/api/pools", Object.assign({ version: poolsState.version }, body));
    await loadPools();
    msg.textContent = r.message;
    msg.className = "good";
  } catch (e) {
    msg.replaceChildren(e.message);
    if (e.body && e.body.detail) msg.append(el("pre", { class: "detail" }, e.body.detail));
    if (e.body && e.body.errors) renderPools(e.body.errors);
    msg.className = "error";
  } finally {
    save.disabled = false;
    refreshStatus();
  }
}

// ---------------------------------------------------------------------------
// Start up

async function start() {
  try {
    session = await api("GET", "/api/session");
  } catch (e) {
    document.body.append(el("p", { class: "banner bad" }, e.message));
    return;
  }
  renderMode(session.mode);
  if (!session.authenticated) return showLogin();
  $("nav").hidden = false;
  $("logout").hidden = !session.token_required;
  const want = location.hash.slice(1);
  show(VIEWS.includes(want) ? want : "status");
}

document.addEventListener("DOMContentLoaded", async () => {
  for (const t of document.querySelectorAll(".tab")) t.addEventListener("click", () => show(t.dataset.view));
  $("login-form").addEventListener("submit", (e) => {
    e.preventDefault();
    login($("login-token").value.trim());
  });
  $("logout").addEventListener("click", async () => {
    try {
      await api("POST", "/api/logout", {});
    } catch (e) { /* the cookie is cleared either way */ }
    showLogin();
  });
  $("pool-add").addEventListener("click", () => {
    poolsState.pools.push({ url: "", auth: poolsState.pools.length ? poolsState.pools[0].auth : "",
      pass: "", hasPass: false, orig: null });
    renderPools();
  });
  $("pools-reload").addEventListener("click", loadPools);
  $("pools-save").addEventListener("click", reviewPools);
  $("logs-refresh").addEventListener("click", loadLogs);
  window.addEventListener("hashchange", () => {
    const want = location.hash.slice(1);
    if (session && session.authenticated && want !== view && VIEWS.includes(want)) show(want);
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && view && view !== "pools" && view !== "logs" && session && session.authenticated) refresh();
  });

  // Pairing link: /pair#TOKEN. The fragment never reaches the server or a
  // Referer header; take it out of the address bar and history at once.
  if (location.pathname === "/pair") {
    const token = decodeURIComponent(location.hash.slice(1));
    history.replaceState(null, "", "/");
    if (token) {
      try {
        await api("POST", "/api/login", { token });
      } catch (e) {
        await start();
        if (!$("view-login").hidden) {
          $("login-error").textContent = "The pairing link did not work: " + e.message;
          $("login-error").hidden = false;
        }
        return;
      }
    }
  }
  start();
});
