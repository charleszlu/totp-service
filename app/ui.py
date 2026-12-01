"""Browser UI for managing seeds and reading codes.

The page is served without authentication because it contains no data:
every API call it makes still needs the API token, which the user types
into the page. The token is kept only in the tab's session storage.
Seeds are sent to the service when added and are never shown back;
the list displays current codes only.
"""

PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TOTP codes</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: system-ui, sans-serif; margin: 0 auto; max-width: 640px; padding: 16px; }
  h1 { font-size: 20px; }
  h2 { font-size: 16px; margin-top: 28px; }
  label { display: block; font-size: 13px; margin: 10px 0 4px; }
  input, select { width: 100%; box-sizing: border-box; padding: 8px; font-size: 15px; }
  button { padding: 8px 14px; font-size: 14px; cursor: pointer; margin-top: 12px; }
  .row { display: flex; gap: 12px; }
  .row > div { flex: 1; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; }
  td, th { text-align: left; padding: 8px 4px; border-bottom: 1px solid #8884; }
  .code { font-family: ui-monospace, monospace; font-size: 22px; letter-spacing: 2px; }
  .secs { opacity: 0.7; font-size: 13px; white-space: nowrap; }
  .del { margin: 0; padding: 4px 10px; }
  #msg { min-height: 20px; margin-top: 10px; font-size: 14px; }
  .err { color: #c0392b; }
</style>
</head>
<body>
<h1>TOTP codes</h1>

<label for="token">API token</label>
<input id="token" type="password" autocomplete="off" placeholder="Paste your API token">
<button id="load">Load accounts</button>
<div id="msg"></div>

<h2>Accounts</h2>
<table>
  <thead><tr><th>Account</th><th>Code</th><th></th><th></th></tr></thead>
  <tbody id="accounts"><tr><td colspan="4">No accounts loaded.</td></tr></tbody>
</table>
<button id="refresh">Refresh codes</button>

<h2>Add or update an account</h2>
<form id="add">
  <label for="name">Account name</label>
  <input id="name" autocomplete="off" placeholder="e.g. krisflyer" required>
  <label for="seed">Seed or otpauth:// link. A bare base32 seed works, and so does a full otpauth:// link pasted from Bitwarden; its digits, period and algorithm are picked up automatically. Optional: leave blank to create the entry now and set the seed later.</label>
  <input id="seed" autocomplete="off" placeholder="e.g. JBSWY3DPEHPK3PXP">
  <div class="row">
    <div>
      <label for="digits">Digits</label>
      <input id="digits" type="number" value="6" min="4" max="10">
    </div>
    <div>
      <label for="period">Period (seconds)</label>
      <input id="period" type="number" value="30" min="5" max="300">
    </div>
    <div>
      <label for="algorithm">Algorithm</label>
      <select id="algorithm">
        <option>SHA1</option>
        <option>SHA256</option>
        <option>SHA512</option>
      </select>
    </div>
  </div>
  <button type="submit">Add account</button>
</form>

<script>
const $ = id => document.getElementById(id);
let codes = {};   // name -> {code, expires_in, fetched_at}

function token() { return $("token").value.trim(); }

function say(text, isErr) {
  $("msg").textContent = text;
  $("msg").className = isErr ? "err" : "";
}

async function api(path, options) {
  const res = await fetch(path, Object.assign({}, options, {
    headers: { "Authorization": "Bearer " + token(),
               "Content-Type": "application/json" }
  }));
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || ("HTTP " + res.status));
  return body;
}

function render() {
  const names = Object.keys(codes).sort();
  const tbody = $("accounts");
  if (!names.length) {
    tbody.innerHTML = "<tr><td colspan='4'>No accounts yet.</td></tr>";
    return;
  }
  tbody.innerHTML = "";
  for (const name of names) {
    const tr = document.createElement("tr");
    const tdName = document.createElement("td"); tdName.textContent = name;
    const tdCode = document.createElement("td"); tdCode.className = "code";
    const tdSecs = document.createElement("td"); tdSecs.className = "secs";
    tdSecs.id = "secs-" + name;
    if (codes[name].seed_set) {
      tdCode.textContent = codes[name].code;
    } else {
      tdCode.textContent = "No seed set";
      tdCode.className = "secs";
      const input = document.createElement("input");
      input.placeholder = "Paste seed"; input.autocomplete = "off";
      input.style.width = "150px";
      const setBtn = document.createElement("button");
      setBtn.className = "del"; setBtn.textContent = "Set seed";
      setBtn.onclick = () => setSeed(name, input.value);
      tdSecs.append(input, setBtn);
    }
    const tdDel = document.createElement("td");
    const btn = document.createElement("button");
    btn.className = "del"; btn.textContent = "Delete";
    btn.onclick = () => remove(name);
    tdDel.appendChild(btn);
    tr.append(tdName, tdCode, tdSecs, tdDel);
    tbody.appendChild(tr);
  }
  tick();
}

async function setSeed(name, seed) {
  if (!seed.trim()) { say("Paste the seed first.", true); return; }
  try {
    await api("/accounts", { method: "POST",
      body: JSON.stringify({ name: name, seed: seed.trim() }) });
    say("Seed set for " + name + ".");
    load();
  } catch (e) { say("Set seed failed: " + e.message, true); }
}

function tick() {
  const now = Date.now() / 1000;
  let stale = false;
  for (const name of Object.keys(codes)) {
    if (!codes[name].seed_set) continue;
    const left = Math.round(codes[name].expires_in - (now - codes[name].fetched_at));
    const el = $("secs-" + name);
    if (el) el.textContent = left + "s left";
    if (left <= 0) stale = true;
  }
  if (stale && token()) loadCodes().catch(() => {});
}

async function loadCodes() {
  const list = await api("/accounts");
  const next = {};
  for (const name of list.accounts) {
    const r = await api("/codes/" + encodeURIComponent(name));
    next[name] = { code: r.code, expires_in: r.expires_in,
                   seed_set: r.seed_set !== false,
                   fetched_at: Date.now() / 1000 };
  }
  codes = next;
  render();
}

async function load() {
  if (!token()) { say("Enter your API token first.", true); return; }
  sessionStorage.setItem("totp_token", token());
  try { await loadCodes(); say(""); }
  catch (e) { say("Could not load accounts: " + e.message, true); }
}

async function remove(name) {
  if (!confirm("Delete account '" + name + "'? Its seed is removed.")) return;
  try { await api("/accounts/" + encodeURIComponent(name), { method: "DELETE" }); load(); }
  catch (e) { say("Delete failed: " + e.message, true); }
}

$("add").addEventListener("submit", async ev => {
  ev.preventDefault();
  if (!token()) { say("Enter your API token first.", true); return; }
  const payload = {
    name: $("name").value.trim(),
    seed: $("seed").value.trim(),
    digits: parseInt($("digits").value, 10),
    period: parseInt($("period").value, 10),
    algorithm: $("algorithm").value
  };
  try {
    await api("/accounts", { method: "POST", body: JSON.stringify(payload) });
    $("seed").value = ""; $("name").value = "";
    say("Saved " + payload.name + ".");
    load();
  } catch (e) { say("Add failed: " + e.message, true); }
});

$("seed").addEventListener("change", () => {
  const value = $("seed").value.trim();
  if (!value.toLowerCase().startsWith("otpauth://")) return;
  try {
    const params = new URL(value).searchParams;
    if (params.get("digits")) $("digits").value = params.get("digits");
    if (params.get("period")) $("period").value = params.get("period");
    const alg = params.get("algorithm");
    if (alg) $("algorithm").value = alg.toUpperCase();
  } catch (e) { /* not a parseable link; the server will report it */ }
});

$("load").onclick = load;
$("refresh").onclick = load;
$("token").value = sessionStorage.getItem("totp_token") || "";
if ($("token").value) load();
setInterval(tick, 1000);
</script>
</body>
</html>
"""
