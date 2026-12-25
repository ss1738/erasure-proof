//! Developer API explorer with live SVG/CSS motion-graphic cryptographic pipeline at `GET /demo`.

pub const DEMO_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>erasure-proof | Live Simulation</title>
<style>
  :root {
    --bg: #080a0d;
    --panel: #10141a;
    --panel-2: #0c0f14;
    --border: #222934;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #2ea043;
    --accent-glow: rgba(46, 160, 67, 0.35);
    --danger: #f85149;
    --danger-glow: rgba(248, 81, 73, 0.35);
    --blue: #58a6ff;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: 1.5;
  }
  .wrap { max-width: 1140px; margin: 0 auto; padding: 24px 20px 44px; }
  header {
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
    gap: 16px;
    flex-wrap: wrap;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 20px;
  }
  h1 { margin: 0 0 4px; font-size: 20px; font-weight: 600; font-family: var(--mono); }
  .subtitle { margin: 0; font-size: 13px; color: var(--muted); }
  .auth-bar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  input, select {
    background: var(--panel);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 10px;
    font-family: var(--mono);
    font-size: 12px;
  }

  /* Motion-Graphic Pipeline Stage */
  .stage {
    background: radial-gradient(circle at 50% 0%, #131b26 0%, var(--panel) 70%);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 20px;
    margin-bottom: 20px;
    position: relative;
    overflow: hidden;
  }
  .stage-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 16px;
  }
  .stage-title {
    font-size: 11px;
    font-family: var(--mono);
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
  }
  .pipeline {
    display: grid;
    grid-template-columns: 1fr 48px 1fr 48px 1fr 48px 1fr;
    align-items: center;
    gap: 6px;
  }
  @media (max-width: 820px) {
    .pipeline { grid-template-columns: 1fr; gap: 10px; }
    .wire { display: none; }
  }
  .node {
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
    min-height: 92px;
    position: relative;
    transition: border-color 0.35s ease, box-shadow 0.35s ease, transform 0.3s ease;
  }
  .node.active {
    border-color: var(--accent);
    box-shadow: 0 0 20px var(--accent-glow);
    transform: translateY(-2px);
  }
  .node.shredded {
    border-color: var(--danger);
    box-shadow: 0 0 22px var(--danger-glow);
  }
  .node-tag {
    font-family: var(--mono);
    font-size: 10px;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.06em;
    margin-bottom: 6px;
  }
  .node-val {
    font-family: var(--mono);
    font-size: 12px;
    color: var(--text);
    word-break: break-all;
  }
  .wire {
    height: 2px;
    background: var(--border);
    position: relative;
    overflow: hidden;
  }
  .wire.flow::after {
    content: "";
    position: absolute;
    top: -1px;
    left: -40%;
    width: 40%;
    height: 4px;
    background: linear-gradient(90deg, transparent, var(--accent), transparent);
    animation: packet 1.1s linear infinite;
  }
  .wire.shred::after {
    content: "";
    position: absolute;
    top: -1px;
    left: -40%;
    width: 40%;
    height: 4px;
    background: linear-gradient(90deg, transparent, var(--danger), transparent);
    animation: packet 0.8s linear infinite;
  }
  @keyframes packet {
    from { left: -40%; }
    to { left: 100%; }
  }
  .laser {
    position: absolute;
    left: 0;
    right: 0;
    height: 2px;
    background: var(--danger);
    box-shadow: 0 0 10px var(--danger);
    opacity: 0;
    pointer-events: none;
  }
  .node.shredded .laser {
    animation: slice 0.7s ease-out forwards;
  }
  @keyframes slice {
    0% { top: 8%; opacity: 1; }
    80% { top: 88%; opacity: 1; }
    100% { top: 50%; opacity: 0.45; }
  }

  .layout { display: grid; grid-template-columns: 1.1fr 0.9fr; gap: 20px; align-items: start; }
  @media (max-width: 900px) { .layout { grid-template-columns: 1fr; } }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 18px;
    margin-bottom: 16px;
  }
  .card-title {
    margin: 0 0 12px;
    font-size: 12px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--muted);
  }
  .step {
    border: 1px solid var(--border);
    background: var(--panel-2);
    border-radius: 6px;
    padding: 12px 14px;
    margin-bottom: 10px;
    transition: border-color 0.25s;
  }
  .step.running { border-color: var(--blue); }
  .step-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 6px; }
  .step-name { font-size: 13.5px; font-weight: 600; }
  .step-desc { font-size: 12px; color: var(--muted); margin: 0 0 8px; }
  button {
    cursor: pointer;
    border: 1px solid var(--border);
    background: #1c2128;
    color: var(--text);
    border-radius: 6px;
    padding: 6px 12px;
    font-size: 12px;
    font-weight: 600;
  }
  button:hover { background: #262c36; border-color: #444c56; }
  .btn-run-all {
    width: 100%;
    padding: 10px 14px;
    font-size: 13px;
    background: var(--accent);
    border-color: var(--accent);
    color: #fff;
    margin-bottom: 12px;
  }
  .btn-run-all:hover { background: #3fb950; }
  .btn-danger { border-color: #6e2626; background: #2d1416; color: #ffaba8; }
  .btn-danger:hover { background: #411b1e; }
  pre {
    margin: 0;
    background: #06080b;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 10px 12px;
    font-family: var(--mono);
    font-size: 11.5px;
    line-height: 1.45;
    overflow-x: auto;
    color: #c9d1d9;
  }
  .status-badge {
    display: inline-block;
    padding: 3px 8px;
    border-radius: 4px;
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 600;
  }
  .status-idle { background: #1c2128; color: var(--muted); border: 1px solid var(--border); }
  .status-active { background: #122d1b; color: #56d364; border: 1px solid #238636; }
  .status-shredded { background: #331416; color: #ff7b72; border: 1px solid #da3633; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>erasure-proof</h1>
      <p class="subtitle">Zero-PII crypto-shredding sidecar with BLAKE3 MMR inclusion proofs and Ed25519 disposition certificates.</p>
    </div>
    <div class="auth-bar">
      <select id="basis" aria-label="Compliance framework">
        <option value="Iso27001">ISO/IEC 27001 (Global)</option>
        <option value="GdprArt17">GDPR Art. 17 (EU/UK)</option>
        <option value="DpdpAct">DPDP Act 2023 (India)</option>
        <option value="CcpaAb1008">CCPA / AB 1008 (US-CA)</option>
        <option value="Hipaa">HIPAA (US)</option>
        <option value="LgpdArt16">LGPD Art. 16 (Brazil)</option>
      </select>
      <input id="token" type="password" placeholder="ERASURE_API_TOKEN" style="width: 210px;">
    </div>
  </header>

  <section class="stage">
    <div class="stage-head">
      <span class="stage-title">Cryptographic Pipeline State</span>
      <span id="dekState" class="status-badge status-idle">IDLE</span>
    </div>
    <div class="pipeline">
      <div id="nPayload" class="node">
        <div class="node-tag">1. App Payload</div>
        <div id="vPayload" class="node-val">Waiting to seal</div>
      </div>
      <div id="w1" class="wire"></div>
      <div id="nDek" class="node">
        <div class="laser"></div>
        <div class="node-tag">2. AES-256-GCM DEK</div>
        <div id="vDek" class="node-val">No key allocated</div>
      </div>
      <div id="w2" class="wire"></div>
      <div id="nMmr" class="node">
        <div class="node-tag">3. BLAKE3 MMR Root</div>
        <div id="vMmr" class="node-val">00000000...0000</div>
      </div>
      <div id="w3" class="wire"></div>
      <div id="nCert" class="node">
        <div class="node-tag">4. Audit Proof</div>
        <div id="vCert" class="node-val">Unissued</div>
      </div>
    </div>
  </section>

  <div class="layout">
    <div class="card">
      <div class="card-title">API Lifecycle Walkthrough</div>
      <button id="btnRunAll" class="btn-run-all" onclick="runAll()">Run Full Walkthrough</button>

      <div id="s1" class="step">
        <div class="step-head">
          <span class="step-name">1. Seal and encrypt record</span>
          <button id="btnSeal" onclick="stepSeal()">POST /vaults/seal</button>
        </div>
        <p class="step-desc">Encrypts data with a fresh 256-bit DEK, wraps the DEK under ERASURE_KEK, and appends a zero-PII leaf to the MMR.</p>
        <pre>curl -X POST /vaults/seal -H "Authorization: Bearer $TOKEN" \
  -d '{"id":"user-101","subject":"alice@example.com","ttl_secs":3600,"data":"..."}'</pre>
      </div>

      <div id="s2" class="step">
        <div class="step-head">
          <span class="step-name">2. Read active record</span>
          <button id="btnDecrypt" onclick="stepDecrypt()">GET /vaults/{id}/decrypt</button>
        </div>
        <p class="step-desc">Unwraps the DEK and returns plaintext while consent is active.</p>
        <pre>curl /vaults/user-101/decrypt -H "Authorization: Bearer $TOKEN"</pre>
      </div>

      <div id="s3" class="step">
        <div class="step-head">
          <span class="step-name">3. Withdraw consent and shred DEK</span>
          <button id="btnWithdraw" class="btn-danger" onclick="stepWithdraw()">POST /vaults/{id}/withdraw</button>
        </div>
        <p class="step-desc">Zeroizes and deletes the DEK, then issues an Ed25519-signed NIST SP 800-88 disposition certificate.</p>
        <pre>curl -X POST /vaults/user-101/withdraw -H "Authorization: Bearer $TOKEN" -d '{"by":"alice@example.com"}'</pre>
      </div>

      <div id="s4" class="step">
        <div class="step-head">
          <span class="step-name">4. Verify 410 Gone and MMR proof</span>
          <button id="btnVerify" onclick="stepVerify()">Verify 410 + Proof</button>
        </div>
        <p class="step-desc">Confirms reads return HTTP 410 Gone and validates the Ed25519 signature and MMR inclusion proof.</p>
        <pre>curl -X POST /verify -H "Authorization: Bearer $TOKEN" -d '{"cert": ...}'</pre>
      </div>
    </div>

    <div class="card">
      <div class="card-title">HTTP Response Log</div>
      <pre id="logBox" style="height: 465px; overflow-y: auto;">Paste ERASURE_API_TOKEN above and click "Run Full Walkthrough".</pre>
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

function toHex(v) {
  if (Array.isArray(v)) return v.map(b => b.toString(16).padStart(2, '0')).join('');
  return String(v || '');
}

function log(title, obj) {
  const box = document.getElementById('logBox');
  const ts = new Date().toISOString().split('T')[1].slice(0,8);
  const body = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
  box.textContent = `[${ts}] ${title}\n${body}\n\n` + box.textContent;
}

function setStatus(cls, text) {
  const el = document.getElementById('dekState');
  el.className = 'status-badge ' + cls;
  el.textContent = text;
}

function markStep(id) {
  ['s1','s2','s3','s4'].forEach(s => document.getElementById(s).classList.toggle('running', s === id));
}

async function stepSeal() {
  markStep('s1');
  currentVault = 'user-' + Math.floor(1000 + Math.random() * 9000);
  const obligation_basis = document.getElementById('basis').value;
  const r = await fetch('/vaults/seal', {
    method: 'POST',
    headers: hdrs(),
    body: JSON.stringify({
      id: currentVault,
      subject: 'alice@example.com',
      basis: 'Consent',
      obligation_basis,
      ttl_secs: 3600,
      data: 'Alice Mercer | Passport GB-991827 | KYC Verified'
    })
  });
  const data = await r.json();
  if (!r.ok) { log('SEAL FAILED (' + r.status + ')', data); return false; }
  lastCert = data;

  setStatus('status-active', `ACTIVE (${currentVault})`);
  document.getElementById('nPayload').className = 'node active';
  document.getElementById('vPayload').textContent = 'Encrypted ciphertext stored';
  document.getElementById('nDek').className = 'node active';
  document.getElementById('vDek').textContent = 'Wrapped 256-bit DEK active';
  document.getElementById('nMmr').className = 'node active';
  const rootHex = toHex(data.mmr_root);
  document.getElementById('vMmr').textContent = rootHex.slice(0,16) + '...';
  document.getElementById('nCert').className = 'node';
  document.getElementById('vCert').textContent = 'Leaf #' + data.position.leaf_index + ' sealed';
  document.getElementById('w1').className = 'wire flow';
  document.getElementById('w2').className = 'wire flow';
  document.getElementById('w3').className = 'wire';

  log('1. SEALED (HTTP 200)', { vault: currentVault, leaf: data.position.leaf_index, mmr_root: rootHex });
  return true;
}

async function stepDecrypt() {
  if (!currentVault) return false;
  const r = await fetch(`/vaults/${currentVault}/decrypt`, { headers: hdrs() });
  const data = await r.json();
  if (r.status === 410) {
    setStatus('status-shredded', `410 GONE (${currentVault})`);
    document.getElementById('vPayload').textContent = 'HTTP 410 Gone (unrecoverable)';
    log('4. READ BLOCKED (HTTP 410)', data);
    return true;
  }
  if (!r.ok) { log('READ FAILED (' + r.status + ')', data); return false; }
  markStep('s2');
  document.getElementById('vPayload').textContent = data.data;
  log('2. DECRYPTED (HTTP 200)', data);
  return true;
}

async function stepWithdraw() {
  if (!currentVault) return false;
  markStep('s3');
  const r = await fetch(`/vaults/${currentVault}/withdraw`, {
    method: 'POST',
    headers: hdrs(),
    body: JSON.stringify({ by: 'alice@example.com' })
  });
  const data = await r.json();
  if (!r.ok) { log('WITHDRAW FAILED (' + r.status + ')', data); return false; }
  lastCert = data;

  setStatus('status-shredded', `SHREDDED (${currentVault})`);
  document.getElementById('nPayload').className = 'node shredded';
  document.getElementById('vPayload').textContent = 'Ciphertext locked forever';
  document.getElementById('nDek').className = 'node shredded';
  document.getElementById('vDek').textContent = '00000000...0000 (SHREDDED)';
  const rootHex = toHex(data.mmr_root);
  document.getElementById('vMmr').textContent = rootHex.slice(0,16) + '...';
  document.getElementById('nCert').className = 'node active';
  document.getElementById('vCert').textContent = 'Disposition leaf #' + data.position.leaf_index;
  document.getElementById('w1').className = 'wire shred';
  document.getElementById('w2').className = 'wire shred';
  document.getElementById('w3').className = 'wire flow';

  log('3. CONSENT WITHDRAWN & DEK SHREDDED (HTTP 200)', {
    leaf: data.position.leaf_index,
    mmr_root: rootHex,
    event: data.event
  });
  return true;
}

async function stepVerify() {
  markStep('s4');
  await stepDecrypt();
  if (!lastCert) return false;
  const r = await fetch('/verify', {
    method: 'POST',
    headers: hdrs(),
    body: JSON.stringify({ cert: lastCert })
  });
  const data = await r.json();
  if (data.valid) {
    document.getElementById('vCert').textContent = 'VALID (Ed25519 + MMR)';
    document.getElementById('w3').className = 'wire';
  }
  log('5. CERTIFICATE VERIFIED (HTTP ' + r.status + ')', data);
  return true;
}

const wait = ms => new Promise(res => setTimeout(res, ms));
async function runAll() {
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
