//! Developer API explorer and live crypto-shredding walkthrough served at `GET /demo`.

pub const DEMO_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>erasure-proof | Developer Walkthrough</title>
<style>
  :root {
    --bg: #0b0d10;
    --panel: #12161c;
    --panel-2: #0e1116;
    --border: #232a35;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #2ea043;
    --accent-hover: #3fb950;
    --danger: #f85149;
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
  .wrap { max-width: 1120px; margin: 0 auto; padding: 28px 20px 48px; }
  header {
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
    gap: 16px;
    flex-wrap: wrap;
    padding-bottom: 18px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 24px;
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
  .layout { display: grid; grid-template-columns: 1.15fr 0.85fr; gap: 20px; align-items: start; }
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
    padding: 14px;
    margin-bottom: 12px;
  }
  .step:last-child { margin-bottom: 0; }
  .step-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 6px;
  }
  .step-name { font-size: 14px; font-weight: 600; }
  .step-desc { font-size: 12.5px; color: var(--muted); margin: 0 0 10px; }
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
    margin-bottom: 14px;
  }
  .btn-run-all:hover { background: var(--accent-hover); }
  .btn-danger { border-color: #6e2626; background: #2d1416; color: #ffaba8; }
  .btn-danger:hover { background: #411b1e; }
  pre {
    margin: 0;
    background: #07090c;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 10px 12px;
    font-family: var(--mono);
    font-size: 11.5px;
    line-height: 1.45;
    overflow-x: auto;
    color: #c9d1d9;
  }
  .field { margin-bottom: 12px; }
  .field:last-child { margin-bottom: 0; }
  .label { display: block; font-size: 11px; color: var(--muted); margin-bottom: 4px; font-family: var(--mono); }
  .status-badge {
    display: inline-block;
    padding: 3px 8px;
    border-radius: 4px;
    font-family: var(--mono);
    font-size: 12px;
    font-weight: 600;
  }
  .status-idle { background: #1c2128; color: var(--muted); border: 1px solid var(--border); }
  .status-active { background: #122d1b; color: #56d364; border: 1px solid #238636; }
  .status-shredded { background: #331416; color: #ff7b72; border: 1px solid #da3633; }
  .cert-link {
    display: inline-block;
    margin-top: 8px;
    font-size: 12px;
    color: #58a6ff;
    text-decoration: none;
    font-family: var(--mono);
  }
  .cert-link:hover { text-decoration: underline; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>erasure-proof</h1>
      <p class="subtitle">Encrypt records with per-record DEKs, destroy keys on deletion requests, and issue verifiable audit receipts.</p>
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

  <div class="layout">
    <div>
      <div class="card">
        <div class="card-title">API Lifecycle Walkthrough</div>
        <button class="btn-run-all" onclick="runAll()">Run Full Walkthrough</button>

        <div class="step">
          <div class="step-head">
            <span class="step-name">1. Seal and encrypt record</span>
            <button onclick="stepSeal()">POST /vaults/seal</button>
          </div>
          <p class="step-desc">Generates a fresh 256-bit AES-GCM key (DEK), encrypts the payload, wraps the DEK under the master KEK, and logs the commitment to the BLAKE3 MMR.</p>
          <pre>curl -X POST /vaults/seal -H "Authorization: Bearer $TOKEN" \
  -d '{"id":"user-101","subject":"alice@example.com","ttl_secs":3600,"data":"..."}'</pre>
        </div>

        <div class="step">
          <div class="step-head">
            <span class="step-name">2. Read active record</span>
            <button onclick="stepDecrypt()">GET /vaults/{id}/decrypt</button>
          </div>
          <p class="step-desc">Unwraps the DEK and decrypts the record while consent is active and TTL has not expired.</p>
          <pre>curl /vaults/user-101/decrypt -H "Authorization: Bearer $TOKEN"</pre>
        </div>

        <div class="step">
          <div class="step-head">
            <span class="step-name">3. Withdraw consent and shred DEK</span>
            <button class="btn-danger" onclick="stepWithdraw()">POST /vaults/{id}/withdraw</button>
          </div>
          <p class="step-desc">Deletes the wrapped DEK, appends a signed NIST SP 800-88 disposition event to the MMR, and returns an Ed25519-signed certificate.</p>
          <pre>curl -X POST /vaults/user-101/withdraw -H "Authorization: Bearer $TOKEN" \
  -d '{"by":"alice@example.com"}'</pre>
        </div>

        <div class="step">
          <div class="step-head">
            <span class="step-name">4. Verify erasure and audit proof</span>
            <button onclick="stepVerify()">Verify 410 + Proof</button>
          </div>
          <p class="step-desc">Confirms reads now return HTTP 410 Gone and verifies the Ed25519 signature and BLAKE3 MMR inclusion path against the current root.</p>
          <pre>curl -X POST /verify -H "Authorization: Bearer $TOKEN" -d '{"cert": ...}'</pre>
        </div>
      </div>
    </div>

    <div>
      <div class="card">
        <div class="card-title">Live State Inspector</div>
        <div class="field">
          <span class="label">VAULT / DEK STATUS</span>
          <span id="dekState" class="status-badge status-idle">IDLE</span>
        </div>
        <div class="field">
          <span class="label">DECRYPTED PAYLOAD</span>
          <pre id="payloadBox">Waiting for step 1...</pre>
        </div>
        <div class="field">
          <span class="label">CURRENT BLAKE3 MMR ROOT</span>
          <pre id="rootBox">0000000000000000000000000000000000000000000000000000000000000000</pre>
        </div>
        <div id="certLinkWrap"></div>
      </div>

      <div class="card">
        <div class="card-title">HTTP Response Log</div>
        <pre id="logBox" style="max-height: 290px; overflow-y: auto;">Paste ERASURE_API_TOKEN above and click any step.</pre>
      </div>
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
  const ts = new Date().toISOString().split('T')[1].slice(0, 8);
  const body = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
  box.textContent = `[${ts}] ${title}\n${body}\n\n` + box.textContent;
}

function setStatus(cls, text) {
  const el = document.getElementById('dekState');
  el.className = 'status-badge ' + cls;
  el.textContent = text;
}

async function stepSeal() {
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
  document.getElementById('payloadBox').textContent = 'Encrypted at rest. Click step 2 to decrypt.';
  document.getElementById('rootBox').textContent = data.mmr_root;
  document.getElementById('certLinkWrap').innerHTML = '';
  log('1. SEALED (HTTP 200)', { vault: currentVault, leaf: data.position.leaf_index, mmr_root: data.mmr_root });
  return true;
}

async function stepDecrypt() {
  if (!currentVault) return false;
  const r = await fetch(`/vaults/${currentVault}/decrypt`, { headers: hdrs() });
  const data = await r.json();
  if (r.status === 410) {
    setStatus('status-shredded', `410 GONE (${currentVault} DEK DESTROYED)`);
    document.getElementById('payloadBox').textContent = 'HTTP 410 Gone: ' + data.error;
    log('4. READ BLOCKED (HTTP 410)', data);
    return true;
  }
  if (!r.ok) { log('READ FAILED (' + r.status + ')', data); return false; }
  document.getElementById('payloadBox').textContent = data.data;
  log('2. DECRYPTED (HTTP 200)', data);
  return true;
}

async function stepWithdraw() {
  if (!currentVault) return false;
  const r = await fetch(`/vaults/${currentVault}/withdraw`, {
    method: 'POST',
    headers: hdrs(),
    body: JSON.stringify({ by: 'alice@example.com' })
  });
  const data = await r.json();
  if (!r.ok) { log('WITHDRAW FAILED (' + r.status + ')', data); return false; }
  lastCert = data;
  setStatus('status-shredded', `SHREDDED (${currentVault})`);
  document.getElementById('rootBox').textContent = data.mmr_root;
  log('3. CONSENT WITHDRAWN AND DEK SHREDDED (HTTP 200)', {
    leaf: data.position.leaf_index,
    mmr_root: data.mmr_root,
    event: data.event
  });
  return true;
}

async function stepVerify() {
  await stepDecrypt();
  if (!lastCert) return false;
  const r = await fetch('/verify', {
    method: 'POST',
    headers: hdrs(),
    body: JSON.stringify({ cert: lastCert })
  });
  const data = await r.json();
  log('5. CERTIFICATE VERIFIED (HTTP ' + r.status + ')', data);
  return true;
}

const wait = ms => new Promise(res => setTimeout(res, ms));
async function runAll() {
  document.getElementById('logBox').textContent = '';
  if (!(await stepSeal())) return;
  await wait(1200);
  if (!(await stepDecrypt())) return;
  await wait(1200);
  if (!(await stepWithdraw())) return;
  await wait(1200);
  await stepVerify();
}
</script>
</body>
</html>
"##;
