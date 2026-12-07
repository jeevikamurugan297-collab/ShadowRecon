import re
import sqlite3
from datetime import datetime
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

app = FastAPI(title="ShadowRecon | Attack Surface & Exposed Secrets Visualizer")
DB_NAME = "shadowrecon.db"

SECRET_PATTERNS = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "Critical"),
    ("GitHub Token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "Critical"),
    ("OpenAI / AI API Key", re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}\b"), "High"),
    ("JWT Token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "High"),
    ("Hardcoded Password / Secret", re.compile(r"(?i)\b(?:password|secret|api_key|token)\s*[:=]\s*['\"]?[^\s'\"]{6,}"), "Medium"),
]

SECURITY_HEADERS = [
    ("Content-Security-Policy", "Medium", "Missing Content-Security-Policy header increases XSS risk."),
    ("X-Frame-Options", "Low", "Missing X-Frame-Options header may allow clickjacking."),
    ("X-Content-Type-Options", "Low", "Missing X-Content-Type-Options: nosniff header."),
    ("Strict-Transport-Security", "Medium", "Missing HSTS header on HTTPS response."),
]


def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT,
            risk_score INTEGER,
            severity TEXT,
            findings_count INTEGER,
            findings_json TEXT,
            scanned_at TEXT
        )
    """)
    conn.commit()
    conn.close()


init_db()


class ScanRequest(BaseModel):
    target: str
    snippet: str = ""
    check_headers: bool = True


def analyze_snippet(snippet: str):
    findings = []
    for label, pattern, sev in SECRET_PATTERNS:
        matches = pattern.findall(snippet)
        if matches:
            findings.append({
                "type": "Exposed Secret",
                "title": f"{label} ({len(matches)} match)",
                "severity": sev,
                "remediation": "Rotate the exposed credential immediately and move it to environment variables."
            })
    return findings


def check_http_headers(url: str):
    findings = []
    parsed = urlparse(url if url.startswith(("http://", "https://")) else f"https://{url}")
    if not parsed.netloc:
        raise HTTPException(status_code=400, detail="Please enter a valid domain or URL.")

    req = Request(
        f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}",
        headers={"User-Agent": "ShadowRecon-Visualizer/1.0"}
    )
    try:
        with urlopen(req, timeout=5) as resp:
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            for header_name, sev, desc in SECURITY_HEADERS:
                if header_name.lower() not in headers_lower:
                    findings.append({
                        "type": "Attack Surface / Header",
                        "title": f"Missing {header_name}",
                        "severity": sev,
                        "remediation": desc
                    })
    except Exception as exc:
        findings.append({
            "type": "Reachability",
            "title": f"Header check skipped ({type(exc).__name__})",
            "severity": "Low",
            "remediation": "Verify target URL is reachable over HTTP/HTTPS or scan pasted config snippets."
        })
    return findings


def score_findings(findings):
    weights = {"Critical": 35, "High": 22, "Medium": 12, "Low": 6}
    score = min(100, sum(weights.get(f["severity"], 5) for f in findings))
    if score >= 70:
        overall = "Critical"
    elif score >= 40:
        overall = "High"
    elif score >= 15:
        overall = "Medium"
    else:
        overall = "Low"
    return score, overall


@app.post("/api/scan")
def run_scan(req: ScanRequest):
    findings = []
    if req.check_headers and req.target.strip():
        findings.extend(check_http_headers(req.target.strip()))
    if req.snippet.strip():
        findings.extend(analyze_snippet(req.snippet))

    risk_score, severity = score_findings(findings)
    scanned_at = datetime.now().strftime("%d %b %Y, %I:%M %p")

    import json
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO scans (target, risk_score, severity, findings_count, findings_json, scanned_at)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        req.target.strip() or "Snippet-Only Scan",
        risk_score,
        severity,
        len(findings),
        json.dumps(findings),
        scanned_at
    ))
    conn.commit()
    scan_id = cur.lastrowid
    conn.close()

    return {
        "id": scan_id,
        "target": req.target.strip() or "Snippet-Only Scan",
        "risk_score": risk_score,
        "severity": severity,
        "findings": findings,
        "scanned_at": scanned_at
    }


@app.get("/api/scans")
def list_scans():
    import json
    conn = get_db()
    rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 20").fetchall()
    conn.close()
    out = []
    for r in rows:
        d = dict(r)
        d["findings"] = json.loads(d.pop("findings_json") or "[]")
        out.append(d)
    return out


@app.get("/", response_class=HTMLResponse)
def home():
    return """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>ShadowRecon | Attack Surface & Exposed Secrets Visualizer</title>
<style>
  :root {
    --bg: #080c10;
    --card: #111822;
    --border: #1e2c3d;
    --emerald: #10b981;
    --blue: #3b82f6;
    --orange: #f97316;
    --red: #ef4444;
    --text: #f1f5f9;
    --muted: #94a3b8;
  }
  * { box-sizing: border-box; font-family: 'Segoe UI', system-ui, sans-serif; }
  body { margin: 0; background: var(--bg); color: var(--text); }
  header {
    background: linear-gradient(90deg, #0b1220, #064e3b);
    padding: 18px 28px;
    border-bottom: 1px solid var(--border);
    display: flex; justify-content: space-between; align-items: center;
  }
  header h1 { margin: 0; font-size: 1.35rem; }
  header span { color: var(--emerald); }
  .container { max-width: 1080px; margin: 24px auto; padding: 0 18px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 18px; }
  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: 12px;
    padding: 20px; margin-bottom: 18px;
  }
  label { display: block; font-size: 0.88rem; color: var(--muted); margin: 12px 0 6px; }
  input, textarea {
    width: 100%; padding: 10px 12px; border-radius: 8px;
    border: 1px solid var(--border); background: #090e14; color: var(--text);
  }
  .btn {
    background: var(--emerald); color: #051810; border: none; padding: 10px 18px;
    border-radius: 8px; font-weight: 700; cursor: pointer; margin-top: 14px;
  }
  .btn-secondary {
    background: #1b2838; color: var(--text); border: 1px solid var(--border);
    padding: 8px 14px; border-radius: 8px; cursor: pointer; margin-left: 8px;
  }
  .metric { font-size: 2rem; font-weight: 800; color: var(--emerald); }
  .badge {
    display: inline-block; padding: 3px 9px; border-radius: 999px;
    font-size: 0.78rem; font-weight: 700;
  }
  .Critical { background: rgba(239,68,68,0.2); color: #f87171; }
  .High { background: rgba(249,115,22,0.2); color: #fb923c; }
  .Medium { background: rgba(59,130,246,0.2); color: #60a5fa; }
  .Low { background: rgba(16,185,129,0.2); color: #34d399; }
  .finding {
    border-left: 3px solid var(--emerald); padding: 10px 14px;
    background: #0c121a; border-radius: 6px; margin-bottom: 10px;
  }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 10px; border-bottom: 1px solid var(--border); font-size: 0.9rem; }
  th { color: var(--muted); }
</style>
</head>
<body>
<header>
  <h1>Shadow<span>Recon</span> &mdash; Attack Surface &amp; Secrets Visualizer</h1>
  <small style="color:#a7f3d0;">Defensive Recon &amp; Secret Hygiene</small>
</header>

<div class="container">
  <div class="grid">
    <div class="card">
      <h2 style="margin-top:0;">Run Surface &amp; Secret Check</h2>
      <label>Target URL or Domain</label>
      <input id="target" value="https://promptguard-heid.onrender.com" />
      <label style="display:flex; align-items:center; gap:8px; margin-top:10px; color:var(--text);">
        <input type="checkbox" id="checkHeaders" checked style="width:auto;" />
        Inspect HTTP security headers
      </label>
      <label>Sample Config / Code Snippet (test secret detection)</label>
      <textarea id="snippet" rows="4" placeholder="Paste env/config text to test pattern matching..."></textarea>
      <div>
        <button class="btn" onclick="startScan()">Scan Target</button>
        <button class="btn-secondary" onclick="loadSampleSecret()">Insert Dummy Test Key</button>
      </div>
    </div>

    <div class="card">
      <h2 style="margin-top:0;">Latest Risk Summary</h2>
      <div style="display:flex; gap:28px; align-items:baseline;">
        <div>
          <div style="color:var(--muted); font-size:0.85rem;">Risk Score</div>
          <div class="metric" id="riskScore">--</div>
        </div>
        <div>
          <div style="color:var(--muted); font-size:0.85rem;">Overall Severity</div>
          <div style="margin-top:8px;"><span id="riskSeverity" class="badge Low">Ready</span></div>
        </div>
      </div>
      <div id="findingsBox" style="margin-top:16px;">
        <p style="color:var(--muted);">Run a scan to inspect header posture and exposed secret findings.</p>
      </div>
    </div>
  </div>

  <div class="card">
    <h2 style="margin-top:0;">Scan History (SQLite)</h2>
    <table>
      <thead>
        <tr>
          <th>Target</th>
          <th>Risk Score</th>
          <th>Severity</th>
          <th>Findings</th>
          <th>Timestamp</th>
        </tr>
      </thead>
      <tbody id="historyBody"></tbody>
    </table>
  </div>
</div>

<script>
function loadSampleSecret() {
  document.getElementById('snippet').value =
    'API_TOKEN=ghp_1234567890abcdefghijklmnopqrstuv\\nOPENAI_KEY=sk-test1234567890abcdef';
}

async function startScan() {
  const res = await fetch('/api/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      target: document.getElementById('target').value,
      snippet: document.getElementById('snippet').value,
      check_headers: document.getElementById('checkHeaders').checked
    })
  });
  const data = await res.json();
  renderLatest(data);
  loadHistory();
}

function renderLatest(data) {
  document.getElementById('riskScore').textContent = data.risk_score + '/100';
  const badge = document.getElementById('riskSeverity');
  badge.textContent = data.severity;
  badge.className = 'badge ' + data.severity;

  const box = document.getElementById('findingsBox');
  if (!data.findings.length) {
    box.innerHTML = '<p style="color:#34d399;">No issues detected in this check.</p>';
    return;
  }
  box.innerHTML = data.findings.map(f => `
    <div class="finding">
      <div><span class="badge ${f.severity}">${f.severity}</span> <strong>${f.title}</strong></div>
      <div style="color:var(--muted); font-size:0.86rem; margin-top:6px;">${f.remediation}</div>
    </div>
  `).join('');
}

async function loadHistory() {
  const res = await fetch('/api/scans');
  const rows = await res.json();
  const tbody = document.getElementById('historyBody');
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="5" style="color:var(--muted);">No scans saved yet.</td></tr>';
    return;
  }
  tbody.innerHTML = rows.map(r => `
    <tr>
      <td><strong>${r.target}</strong></td>
      <td>${r.risk_score}/100</td>
      <td><span class="badge ${r.severity}">${r.severity}</span></td>
      <td>${r.findings_count}</td>
      <td>${r.scanned_at}</td>
    </tr>
  `).join('');
}

loadHistory();
</script>
</body>
</html>
"""