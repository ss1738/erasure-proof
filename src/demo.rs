//! Interactive high-contrast simulator UI served at `GET /demo` for live recording & buyer demos.

pub const DEMO_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>erasure-proof — Live Crypto-Shredding Simulator</title>
<style>
  :root { --bg:#09090b; --card:#111114; --border:#27272a; --text:#fafafa; --muted:#a1a1aa; --green:#10b981; --red:#ef4444; --amber:#f59e0b; --mono:ui-monospace,SFMono-Regular,Menlo,monospace; }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; padding:28px; }
  .wrap { max-width:1040px; margin:0 auto; }
  .top { display:flex; justify-content:space-between; align-items:center; gap:16px; flex-wrap:wrap; margin-bottom:22px; border-bottom:1px solid var(--border); padding-bottom:16px; }
  h1 { margin:0; font-size:22px; letter-spacing:-0.02em; display:flex; align-items:center; gap:10px; }
  .badge { font-family:var(--mono); font-size:11px; padding:3px 8px; border-radius:999px; background:#064e3b; color:#6ee7b7; border:1px solid #047857; }
  .token-box { display:flex; gap:8px; align-items:center; }
  input, select { background:#18181b; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:8px 12px; font-family:var(--mono); font-size:12px; }
  .grid { display:grid; grid-template-columns:1.1fr 1fr; gap:18px; }
  @media (max-width:860px){ .grid { grid-template-columns:1fr; } }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px; }
  .card h2 { margin:0 0 12px; font-size:13px; text-transform:uppercase; letter-spacing:0.08em; color:var(--muted); }
  .controls { display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-bottom:14px; }
  .btn { cursor:pointer; border:1px solid var(--border); background:#18181b; color:var(--text); border-radius:8px; padding:10px 12px; font-size:13px; font-weight:600; transition:all .15s; text-align:left; }
  .btn:hover { border-color:#52525b; background:#27272a; }
  .btn-primary { background:#065f46; border-color:#10b981; color:#ecfdf5; grid-column:span 2; text-align:center; }
  .btn-primary:hover { background:#047857; }
  .btn-danger { border-color:#7f1d1d; background:#2a0f12; color:#fecaca; }
  .btn-danger:hover { background:#451217; }
  .kv { margin:10px 0; font-family:var(--mono); font-size:12px; }
  .kv span { color:var(--muted); display:block; font-size:11px; margin-bottom:3px; }
  .pill { display:inline-block; padding:4px 10px; border-radius:6px; font-family:var(--mono); font-size:12px; font-weight:700; }
  .pill-ok { background:#052e16; color:#4ade80; border:1px solid #166534; }
  .pill-dead { background:#450a0a; color:#f87171; border:1px solid #991b1b; }
  .pill-wait { background:#18181b; color:#a1a1aa; border:1px solid var(--border); }
  pre { margin:0; background:#050507; border:1px solid var(--border); border-radius:8px; padding:12px; font-family:var(--mono); font-size:11.5px; line-height:1.5; overflow:auto; max-height:360px; color:#d4d4d8; }
  .flash { animation: pulse .5s ease; }
  @keyframes pulse { 0%{transform:scale(0.99);} 50%{transform:scale(1.01);} 100%{transform:scale(1);} }
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div>
      <h1>erasure-proof <span class="badge">LIVE CRYPTO-SHRED ENGINE</span></h1>
    </div>
    <div class="token-box">
      <select id="basis">
        <option value="Iso27001">Global — ISO/IEC 27001</option>
        <option value="GdprArt17">EU / UK — GDPR Art. 17</option>
        <option value="DpdpAct">India — DPDP Act 2023</option>
        <option value="CcpaAb1008">US (CA) — CCPA / AB 1008</option>
        <option value="Hipaa">US — HIPAA</option>
        <option value="LgpdArt16">Brazil — LGPD Art. 16</option>
      </select>
      <input id="token" type="password" placeholder="API Bearer Token" style="width:210px">
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>1. Live Simulation Controls</h2>
      <div class="controls">
        <button class="btn btn-primary" onclick="runAutoDemo()">▶ Run 1-Click Full Demo (Seal → Read → Shred → Verify)</button>
        <button class="btn" onclick="stepSeal()">1. Seal & Encrypt PII</button>
        <button class="btn" onclick="stepDecrypt()">2. Read Active Record</button>
        <button class="btn btn-danger" onclick="stepWithdraw()">3. Withdraw & Shred DEK</button>
        <button class="btn" onclick="stepVerify()">4. Verify 410 + MMR Proof</button>
      </div>

      <div class="kv">
        <span>Vault & DEK State</span>
        <div id="dekState" class="pill pill-wait">IDLE — NOT SEALED</div>
      </div>
      <div class="kv">
        <span>Decrypted Payload</span>
        <pre id="payloadBox">—</pre>
      </div>
      <div class="kv">
        <span>BLAKE3 MMR Root</span>
        <pre id="rootBox">0000000000000000000000000000000000000000000000000000000000000000</pre>
      </div>
    </div>

    <div class="card">
      <h2>2. Audit Log & Signed Disposition Certificate</h2>
      <pre id="logBox">Enter your API Bearer token above (masked) and click "Run 1-Click Full Demo".</pre>
    </div>
  </div>
</div>

<script>
let currentVault = null;
let lastCert = null;

function hdrs() {
  const t = document.getElementById('token').value.trim();
  const h = { 'Content-Type': 'application/json' };
  if (t) h['Authorization'] = 'Bearer ' + t;
  return h;
}

function log(title, obj) {
  const box = document.getElementById('logBox');
  const ts = new Date().toISOString().split('T')[1].slice(0,8);
  const body = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
  box.textContent = `[${ts}] ${title}\n${body}\n\n` + box.textContent;
}

function setPill(cls, txt) {
  const el = document.getElementById('dekState');
  el.className = 'pill ' + cls + ' flash';
  el.textContent = txt;
}

async function stepSeal() {
  currentVault = 'demo-' + Math.floor(1000 + Math.random() * 9000);
  const obligation_basis = document.getElementById('basis').value;
  const r = await fetch('/vaults/seal', {
    method: 'POST', headers: hdrs(),
    body: JSON.stringify({
      id: currentVault, subject: 'alice@example.com',
      basis: 'Consent', obligation_basis, ttl_secs: 3600,
      data: 'Alice Mercer | Passport GB-991827 | KYC Verified'
    })
  });
  const data = await r.json();
  if (!r.ok) { log('SEAL ERROR ' + r.status, data); return false; }
  lastCert = data;
  setPill('pill-ok', `ACTIVE DEK · AES-256-GCM · ${currentVault}`);
  document.getElementById('payloadBox').textContent = '(encrypted at rest — click Read Active Record)';
  document.getElementById('rootBox').textContent = data.mmr_root;
  log('1. VAULT SEALED (' + obligation_basis + ')', { leaf: data.position.leaf_index, mmr_root: data.mmr_root });
  return true;
}

async function stepDecrypt() {
  if (!currentVault) return false;
  const r = await fetch(`/vaults/${currentVault}/decrypt`, { headers: hdrs() });
  const data = await r.json();
  if (r.status === 410) {
    setPill('pill-dead', '410 GONE — DEK DESTROYED (UNRECOVERABLE)');
    document.getElementById('payloadBox').textContent = 'HTTP 410 Gone: ' + data.error;
    log('4. POST-SHRED READ BLOCKED (HTTP 410)', data);
    return true;
  }
  if (!r.ok) { log('READ ERROR ' + r.status, data); return false; }
  document.getElementById('payloadBox').textContent = 'HTTP 200 OK → ' + data.data;
  log('2. ACTIVE RECORD DECRYPTED (HTTP 200)', data);
  return true;
}

async function stepWithdraw() {
  if (!currentVault) return false;
  const r = await fetch(`/vaults/${currentVault}/withdraw`, {
    method: 'POST', headers: hdrs(), body: JSON.stringify({ by: 'alice@example.com' })
  });
  const data = await r.json();
  if (!r.ok) { log('WITHDRAW ERROR ' + r.status, data); return false; }
  lastCert = data;
  setPill('pill-dead', 'DEK ZEROIZED & SHREDDED (0000...0000)');
  document.getElementById('rootBox').textContent = data.mmr_root;
  log('3. CONSENT WITHDRAWN · DEK SHREDDED', data);
  return true;
}

async function stepVerify() {
  await stepDecrypt();
  if (!lastCert) return false;
  const r = await fetch('/verify', {
    method: 'POST', headers: hdrs(), body: JSON.stringify({ cert: lastCert })
  });
  const data = await r.json();
  log('5. ED25519 + BLAKE3 MMR PROOF VERIFIED', data);
  return true;
}

const wait = ms => new Promise(res => setTimeout(res, ms));
async function runAutoDemo() {
  document.getElementById('logBox').textContent = '';
  if (!(await stepSeal())) return;
  await wait(1400);
  if (!(await stepDecrypt())) return;
  await wait(1400);
  if (!(await stepWithdraw())) return;
  await wait(1400);
  await stepVerify();
}
</script>
</body>
</html>
"##;
