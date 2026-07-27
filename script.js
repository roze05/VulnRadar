'use strict';

// ─── Free public APIs ─────────────────────────────────────────────────────────
// HackerTarget: free, no key, rate-limited (generous for students)
const HT   = 'https://api.hackertarget.com';
// AllOrigins: CORS proxy that returns page body
const CORS  = 'https://api.allorigins.win/raw?url=';

// ─── DOM refs ─────────────────────────────────────────────────────────────────
const scanBtn       = document.getElementById('scan-btn');
const clearBtn      = document.getElementById('clear-btn');
const targetInput   = document.getElementById('target');
const termOut       = document.getElementById('terminal-out');
const tcursor       = document.getElementById('tcursor');
const progressWrap  = document.getElementById('progress-wrap');
const progressFill  = document.getElementById('progress-fill');
const reportSection = document.getElementById('report-section');
const downloadBtn   = document.getElementById('download-btn');

// result refs
const rTarget   = document.getElementById('r-target');
const rTime     = document.getElementById('r-time');
const badgeRow  = document.getElementById('badge-row');
const riskArc   = document.getElementById('risk-arc');
const riskNum   = document.getElementById('risk-num');
const resultsG  = document.getElementById('results-grid');
const vulnTbody = document.getElementById('vuln-tbody');
const overallR  = document.getElementById('overall-risk');

// stage elements
const stages = {
  ports:   document.getElementById('stage-ports'),
  headers: document.getElementById('stage-headers'),
  server:  document.getElementById('stage-server'),
  xss:     document.getElementById('stage-xss'),
};

// ─── State ────────────────────────────────────────────────────────────────────
let reportText = '';
let scanning   = false;

// ─── Helpers ──────────────────────────────────────────────────────────────────
function normaliseTarget(raw) {
  raw = raw.trim();
  if (!raw) return null;
  if (!/^https?:\/\//i.test(raw)) raw = 'http://' + raw;
  try { return new URL(raw); }
  catch { return null; }
}

function log(text, cls = 'ti') {
  const line = document.createElement('div');
  line.className = 'tline';
  line.innerHTML = `<span class="${cls}">${text}</span>`;
  termOut.insertBefore(line, tcursor);
  termOut.scrollTop = termOut.scrollHeight;
}

function clearTerminal() {
  [...termOut.querySelectorAll('.tline')].forEach(l => l.remove());
}

function setStage(key, state) {
  // state: 'active' | 'done' | 'err'
  const el = stages[key];
  if (!el) return;
  el.className = 'stage ' + state;
  const icons = { active: '◌', done: '●', err: '✕' };
  el.querySelector('.stage-icon').textContent = icons[state] || '○';
}

function setProgress(pct) {
  progressFill.style.width = pct + '%';
}

function addResultCard(title, value, cls) {
  const d = document.createElement('div');
  d.className = 'res-card';
  d.innerHTML = `<div class="res-title">${title}</div><div class="res-val ${cls}">${value}</div>`;
  resultsG.appendChild(d);
}

function addFinding(severity, finding, module_) {
  const cls = { CRITICAL:'sc', HIGH:'sh', MEDIUM:'sm', LOW:'sl', INFO:'si' }[severity] || 'si';
  const tr = document.createElement('tr');
  tr.innerHTML = `
    <td><span class="sbadge ${cls}">${severity}</span></td>
    <td class="mono" style="font-size:.8rem">${finding}</td>
    <td style="color:var(--t3);font-size:.8rem">${module_}</td>`;
  vulnTbody.appendChild(tr);
}

// ─── 1. PORT SCAN via HackerTarget nmap ───────────────────────────────────────
async function runPortScan(hostname) {
  log(`[*] Port scan → ${hostname}`, 'ti');
  try {
    const res  = await fetch(`${HT}/nmap/?q=${hostname}`);
    const text = await res.text();
    const results = { 80: 'UNKNOWN', 443: 'UNKNOWN' };

    if (text.includes('error') || text.includes('API count')) {
      // Fallback: try direct fetch with timeout to guess open/closed
      log('[!] HackerTarget rate-limit — using fallback port probe', 'twarn');
      for (const port of [80, 443]) {
        results[port] = await fallbackPortProbe(hostname, port);
      }
    } else {
      // Parse nmap output  e.g. "80/tcp  open  http"
      for (const port of [80, 443]) {
        const re = new RegExp(`${port}/tcp\\s+(open|closed|filtered)`,'i');
        const m  = text.match(re);
        results[port] = m ? m[1].toUpperCase() : 'CLOSED';
      }
    }
    return results;
  } catch {
    log('[!] Port scan failed — trying fallback', 'twarn');
    const r = {};
    for (const p of [80, 443]) r[p] = await fallbackPortProbe(hostname, p);
    return r;
  }
}

async function fallbackPortProbe(hostname, port) {
  // Browsers can't do raw TCP — we use fetch() and read the error type.
  // A CORS/network error with an actual response hint = port open.
  // A pure network-unreachable = port closed (best-effort).
  const proto = port === 443 ? 'https' : 'http';
  const ctrl  = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 4000);
  try {
    await fetch(`${proto}://${hostname}:${port}`, { mode: 'no-cors', signal: ctrl.signal });
    clearTimeout(timer);
    return 'OPEN';        // no-cors = opaque success = port open
  } catch (e) {
    clearTimeout(timer);
    // AbortError = timeout (likely filtered/closed). TypeError = refused or CORS => open is possible
    return e.name === 'AbortError' ? 'CLOSED' : 'OPEN (inferred)';
  }
}

// ─── 2 & 3. HEADERS + SERVER via HackerTarget httpheaders ────────────────────
const REQUIRED_HEADERS = [
  'Content-Security-Policy',
  'Strict-Transport-Security',
  'X-Frame-Options',
  'X-Content-Type-Options',
  'X-XSS-Protection',
  'Referrer-Policy',
];

async function runHeaderScan(url) {
  log(`[*] Fetching HTTP headers → ${url}`, 'ti');
  const results = {};
  let server = 'Not disclosed';

  try {
    const res  = await fetch(`${HT}/httpheaders/?q=${encodeURIComponent(url)}`);
    const text = await res.text();

    if (text.includes('error') || text.includes('API count')) {
      log('[!] HackerTarget rate-limit on headers — using CORS proxy fallback', 'twarn');
      return await fallbackHeaderScan(url);
    }

    // Parse raw HTTP header dump:
    // "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: ..."
    const lines = text.split(/\r?\n/);
    for (const line of lines) {
      const colonIdx = line.indexOf(':');
      if (colonIdx === -1) continue;
      const name = line.slice(0, colonIdx).trim();
      const val  = line.slice(colonIdx + 1).trim();
      if (name.toLowerCase() === 'server') server = val;
      REQUIRED_HEADERS.forEach(h => {
        if (name.toLowerCase() === h.toLowerCase()) results[h] = 'Present';
      });
    }
    REQUIRED_HEADERS.forEach(h => { if (!results[h]) results[h] = 'Missing'; });
    return { headers: results, server };
  } catch {
    return await fallbackHeaderScan(url);
  }
}

async function fallbackHeaderScan(url) {
  // Use allorigins — doesn't expose target headers, so mark all as Unknown
  log('[!] Cannot read headers directly from browser — marking as Unknown', 'twarn');
  const results = {};
  REQUIRED_HEADERS.forEach(h => results[h] = 'Unknown');
  return { headers: results, server: 'Unknown' };
}

// ─── 4. REFLECTED XSS via AllOrigins CORS proxy ───────────────────────────────
const XSS_PAYLOAD = "<script>alert('xss')</script>";

async function runXssCheck(url) {
  log('[*] Testing reflected XSS…', 'ti');
  try {
    const testUrl   = `${url}?q=${encodeURIComponent(XSS_PAYLOAD)}`;
    const proxyUrl  = `${CORS}${encodeURIComponent(testUrl)}`;
    const res       = await fetch(proxyUrl, { signal: AbortSignal.timeout(8000) });
    const body      = await res.text();
    if (body.includes(XSS_PAYLOAD)) return 'REFLECTED — Potentially Vulnerable';
    return 'Not reflected';
  } catch {
    return 'Could not test (timeout / blocked)';
  }
}

// ─── RISK CALCULATOR ──────────────────────────────────────────────────────────
function calcRisk(portResults, headerResults, server, xss) {
  let score = 0;
  Object.values(portResults).forEach(s => { if (s === 'OPEN') score += 5; });
  Object.values(headerResults).forEach(s => { if (s === 'Missing') score += 10; });
  if (server !== 'Not disclosed' && server !== 'Unknown') score += 8;
  if (xss.includes('REFLECTED')) score += 40;
  if (score >= 60) return { label: 'HIGH',   color: 'var(--red)',    pct: 90 };
  if (score >= 30) return { label: 'MEDIUM', color: 'var(--orange)', pct: 55 };
  return              { label: 'LOW',    color: 'var(--green)',  pct: 20 };
}

// ─── BUILD REPORT TEXT ────────────────────────────────────────────────────────
function buildReportText(url, portResults, headerResults, server, xss, risk, findings) {
  const now = new Date().toLocaleString();
  const sep = '='.repeat(44);
  const lines = [
    sep,
    '   Basic Vulnerability Scanner — Report',
    sep,
    `Target  : ${url}`,
    `Scanned : ${now}`,
    '',
    'PORT SCAN',
    '-'.repeat(20),
    ...Object.entries(portResults).map(([p,s]) => `  Port ${p}: ${s}`),
    '',
    'SECURITY HEADERS',
    '-'.repeat(20),
    ...Object.entries(headerResults).map(([h,s]) => `  ${h.padEnd(34)}: ${s}`),
    '',
    'SERVER',
    '-'.repeat(20),
    `  ${server}`,
    '',
    'REFLECTED XSS',
    '-'.repeat(20),
    `  ${xss}`,
    '',
    'VULNERABILITIES',
    '-'.repeat(20),
    ...findings.map(f => `  [${f.sev}] ${f.text}`),
    '',
    `Overall Risk : ${risk.label}`,
    sep,
  ];
  return lines.join('\n');
}

// ─── MAIN SCAN FUNCTION ───────────────────────────────────────────────────────
async function runScan() {
  if (scanning) return;

  const raw = targetInput.value.trim();
  const parsed = normaliseTarget(raw);

  if (!parsed) {
    targetInput.style.borderColor = 'rgba(255,78,78,.6)';
    targetInput.style.boxShadow   = '0 0 0 3px rgba(255,78,78,.1)';
    setTimeout(() => { targetInput.style.borderColor=''; targetInput.style.boxShadow=''; }, 1500);
    return;
  }

  const url      = parsed.href.replace(/\/$/, '');
  const hostname = parsed.hostname;
  const chkPorts   = document.getElementById('chk-ports').checked;
  const chkHeaders = document.getElementById('chk-headers').checked;
  const chkServer  = document.getElementById('chk-server').checked;
  const chkXss     = document.getElementById('chk-xss').checked;

  // ── reset UI ──
  scanning = true;
  scanBtn.disabled = true;
  reportSection.style.display = 'none';
  resultsG.innerHTML = '';
  vulnTbody.innerHTML = '';
  badgeRow.innerHTML = '';
  clearTerminal();
  progressWrap.style.display = 'block';
  clearBtn.style.display = 'inline-flex';
  setProgress(0);
  Object.keys(stages).forEach(k => { stages[k].className='stage'; stages[k].querySelector('.stage-icon').textContent='○'; });

  log(`$ vulnradar scan --target ${url}`, 'tp');
  log(`[~] Starting scan…`, 'ti');

  const findings   = [];
  let portResults  = { 80: 'SKIPPED', 443: 'SKIPPED' };
  let headerResults = {};
  REQUIRED_HEADERS.forEach(h => headerResults[h] = 'SKIPPED');
  let server = 'Skipped';
  let xss    = 'Skipped';

  // ── 1. Ports ──
  if (chkPorts) {
    setStage('ports','active'); setProgress(10);
    portResults = await runPortScan(hostname);
    Object.entries(portResults).forEach(([p,s]) => {
      const open = s.toUpperCase().includes('OPEN');
      log(`    Port ${p}: ${s}`, open ? 'tok' : 'ti');
      addResultCard(`Port ${p}`, s, open ? 'res-open' : 'res-closed');
      if (open) findings.push({ sev:'INFO', text:`Port ${p} open` });
    });
    setStage('ports','done'); setProgress(25);
  } else { setStage('ports','done'); setProgress(25); }

  // ── 2. Headers ──
  if (chkHeaders || chkServer) {
    setStage('headers','active');
    const scan = await runHeaderScan(url);
    headerResults = scan.headers;
    server = chkServer ? scan.server : 'Skipped';

    REQUIRED_HEADERS.forEach(h => {
      const s = headerResults[h];
      const missing = s === 'Missing';
      log(`    ${h}: ${s}`, missing ? 'twarn' : 'tok');
      if (missing) {
        const sev = ['Content-Security-Policy','Strict-Transport-Security'].includes(h) ? 'HIGH' : 'MEDIUM';
        findings.push({ sev, text: `Missing header: ${h}` });
      }
    });
    setStage('headers','done'); setProgress(55);
  } else { setStage('headers','done'); setProgress(55); }

  // ── 3. Server ──
  if (chkServer) {
    setStage('server','active');
    log(`    Server: ${server}`, 'tok');
    const disclosed = server !== 'Not disclosed' && server !== 'Unknown' && server !== 'Skipped';
    addResultCard('Server', server, disclosed ? 'res-warn' : 'res-present');
    if (disclosed) findings.push({ sev:'INFO', text:`Server version disclosed: ${server}` });
    setStage('server','done'); setProgress(70);
  } else { setStage('server','done'); setProgress(70); }

  // ── 4. XSS ──
  if (chkXss) {
    setStage('xss','active');
    xss = await runXssCheck(url);
    const vuln = xss.includes('REFLECTED');
    log(`    XSS: ${xss}`, vuln ? 'terr' : 'tok');
    addResultCard('Reflected XSS', vuln ? 'REFLECTED' : 'Not reflected', vuln ? 'res-closed' : 'res-open');
    if (vuln) findings.push({ sev:'HIGH', text:`Reflected XSS payload returned in response` });
    else findings.push({ sev:'INFO', text:`No reflected XSS detected` });
    setStage('xss','done'); setProgress(100);
  } else { setStage('xss','done'); setProgress(100); }

  // ── Risk ──
  const risk = calcRisk(portResults, headerResults, server, xss);
  log(``, 'ti');
  log(`[+] Scan complete — Overall Risk: ${risk.label}`, 'tok');

  // ── Count severity ──
  const cnt = { CRITICAL:0, HIGH:0, MEDIUM:0, LOW:0, INFO:0 };
  findings.forEach(f => cnt[f.sev] = (cnt[f.sev]||0)+1);

  // ── Render report ──
  rTarget.textContent = url;
  rTime.textContent   = 'Scanned: ' + new Date().toLocaleString();

  const bMap = [['CRITICAL','bc'],['HIGH','bh'],['MEDIUM','bm'],['LOW','bl'],['INFO','bi']];
  bMap.forEach(([k, cls]) => {
    if (cnt[k]) {
      const s = document.createElement('span');
      s.className = `rbadge ${cls}`;
      s.textContent = `${cnt[k]} ${k}`;
      badgeRow.appendChild(s);
    }
  });

  // arc animation (213 = full circumference at r=34)
  const offset = 213 - (213 * risk.pct / 100);
  riskArc.style.strokeDashoffset = offset;
  riskNum.textContent   = risk.pct;
  riskNum.style.color   = risk.color;
  overallR.textContent  = `Overall Risk: ${risk.label}`;
  overallR.style.color  = risk.color;

  findings.forEach(f => addFinding(f.sev, f.text,
    f.text.includes('Port') ? 'Port Scanner' :
    f.text.includes('header') ? 'Security Headers' :
    f.text.includes('Server') ? 'Server Version' :
    f.text.includes('XSS') ? 'XSS Check' : '—'));

  // report text for download
  reportText = buildReportText(url, portResults, headerResults, server, xss, risk, findings);

  reportSection.style.display = 'block';
  reportSection.scrollIntoView({ behavior:'smooth', block:'start' });

  scanning = false;
  scanBtn.disabled = false;
}

// ─── Download report ──────────────────────────────────────────────────────────
downloadBtn.addEventListener('click', () => {
  if (!reportText) return;
  const blob = new Blob([reportText], { type:'text/plain' });
  const a    = document.createElement('a');
  a.href     = URL.createObjectURL(blob);
  a.download = `vulnradar_report_${Date.now()}.txt`;
  a.click();
  URL.revokeObjectURL(a.href);
});

// ─── Scan button ──────────────────────────────────────────────────────────────
scanBtn.addEventListener('click', runScan);
targetInput.addEventListener('keydown', e => { if (e.key === 'Enter') runScan(); });

// ─── Clear ────────────────────────────────────────────────────────────────────
clearBtn.addEventListener('click', () => {
  targetInput.value = '';
  clearTerminal();
  log('$ vulnradar --ready', 'tp');
  log('# Awaiting target…', 'ti');
  progressWrap.style.display = 'none';
  reportSection.style.display = 'none';
  clearBtn.style.display = 'none';
  setProgress(0);
  reportText = '';
});

// ─── Navbar shadow ────────────────────────────────────────────────────────────
window.addEventListener('scroll', () => {
  document.getElementById('navbar').style.boxShadow =
    window.scrollY > 20 ? '0 4px 40px rgba(0,0,0,.5)' : 'none';
});
