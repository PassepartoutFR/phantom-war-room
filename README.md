<div align="center">

# 👻 PHANTOM — War Room

### Real-time web security operations center in your browser

A live SOC-style dashboard that **scans → scores → fixes** websites:
attack graph, HTTP waterfall, AI reasoning trace, and a vulnerability feed —
each finding shipped with proof, a CVSS score, a replayable PoC, and a
ready-to-paste hardening config.

![License](https://img.shields.io/badge/license-MIT-5eead4)
![Python](https://img.shields.io/badge/python-3.11+-3776AB?logo=python&logoColor=white)
![Node](https://img.shields.io/badge/node-18+-339933?logo=nodedotjs&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-WebSocket-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)
![Authorized use only](https://img.shields.io/badge/use-authorized%20only-f43f5e)

</div>

---

> ## ⚠️ Disclaimer — read before use
>
> **PHANTOM is a defensive security-analysis tool, built for authorized
> testing, education, and research only.** It sends **active HTTP requests** to
> its targets (crawling, injection probes, blind/time-based SQLi, JWT cracking,
> SSRF checks, etc.).
>
> **Only scan systems you own or are explicitly authorized in writing to test.**
> Scanning third-party systems without permission may be illegal under
> computer-misuse laws (CFAA, UK Computer Misuse Act, and equivalents) and is
> entirely **your responsibility**. The authors provide this software "as is"
> and accept **no liability** for misuse or damage. If you don't have
> permission, don't scan it.

---

## ✨ What it does

PHANTOM crawls a target, runs **28 detectors** live over the discovered surface,
then turns the results into an actionable security posture — all streamed to a
real-time war-room UI over WebSocket.

### 🔎 Detection
- **Injection** — reflected XSS, SQLi (error-based **+ blind** time-based &
  boolean), LFI, SSTI, open redirect, **DOM-XSS** (static source→sink analysis)
- **Auth & crypto** — **JWT** analysis (`alg:none`, weak-secret cracking,
  missing `exp`, sensitive claims), **SSRF** (cloud-metadata signatures),
  **CSRF** (state-changing forms without a token), **Host-header** injection
- **Exposure** — secrets, sensitive paths, directory listing, mixed content,
  missing SRI, insecure cookies, GraphQL introspection, Nuclei-style templates
- **Configuration** — security headers, CORS, dangerous HTTP methods,
  cacheable sensitive responses, WAF/CDN fingerprinting

### 🧬 Fingerprint → known CVEs
Identifies server / framework / CMS / JS libraries and maps versions to
**concrete CVEs** (jQuery, Bootstrap, Lodash, Handlebars, Apache, …), plus
**WordPress enumeration** (version, users via the REST API, `xmlrpc.php`).

### 🧪 Evidence & validation
Every finding ships with:
- the **request/response** that proves it
- a replayable **`curl` PoC**
- a **CVSS v3.1** score and vector
- an **active re-validation** pass that flags reproduced findings as
  ✅ **VALIDATED** — cutting false positives

### 🛡️ Posture → fix
- Letter **grade A–F**, risk score, and **OWASP Top 10** coverage map
- One-click **hardening config generator** for **Caddy / nginx / Apache /
  .htaccess** that fixes every finding at once
- **AI report** export (Markdown + a structured prompt ready for an LLM)
- **Scan history & diff** to track whether a site got more secure over time

---

## 🚀 Quick start

### 🐳 Docker (recommended — no Python/Node needed)

```bash
docker run --rm -p 8765:8765 ghcr.io/passepartoutfr/phantom-war-room:latest
```

Then open **http://localhost:8765**. The image is published automatically by CI
on every release. Cross-platform (Windows / macOS / Linux), no local toolchain.

---

**From source — requirements:** Python 3.11+ · Node.js 18+

### Windows (one command)

```powershell
git clone https://github.com/PassepartoutFR/phantom-war-room.git
cd phantom-war-room
.\start.ps1
```

`start.ps1` installs dependencies, builds the frontend, and launches the server.
It opens **http://localhost:8765** automatically.

### Manual (cross-platform)

```bash
# Backend
cd backend
pip install -r requirements.txt
python main.py                 # http://localhost:8765

# Frontend (production build, served by the backend)
cd ../frontend
npm install
npm run build
```

### Dev mode (hot reload)

```bash
cd frontend
npm run dev                    # http://localhost:5173 (API proxied to :8765)
```

---

## 🎯 Targets

PHANTOM scans **itself** by default. To test your own apps, use the
**custom URL** field in the UI (or edit `backend/targets.py`). A legal,
intentionally-vulnerable public target is included for demos:
[testphp.vulnweb.com](http://testphp.vulnweb.com) (Acunetix).

> Reminder: only point PHANTOM at systems you are authorized to test.

---

## 🏗️ Architecture

```
phantom-war-room/
├── backend/                  FastAPI + WebSocket
│   ├── main.py               API + static server + WS stream
│   ├── live_scanner.py       HTML/JS crawler + orchestration
│   ├── events.py             real-time event bus
│   ├── cvss.py               CVSS v3.1 scoring
│   ├── cve_db.py             curated known-CVE database
│   ├── fingerprint.py        technology detection
│   ├── hardening.py          config generator + A–F grading
│   ├── report_generator.py   JSON / Markdown / AI-prompt reports
│   └── detectors/            modular detection engine
│       ├── engine.py         orchestrator
│       ├── advanced.py       outdated libs, mixed content, SRI, WAF…
│       ├── deep.py           blind SQLi, DOM-XSS, JWT, SSRF, CSRF, Host
│       └── wordpress.py      WordPress enumeration
└── frontend/                 React + Cytoscape.js (Vite)
    └── src/components/        war room: graph, posture, vuln feed, hardening…
```

---

## 🔌 API

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET`  | `/api/health` | Status |
| `GET`  | `/api/targets` | Suggested targets |
| `POST` | `/api/scan` | Start a scan — `{ "target": "https://…", "mode": "live" }` |
| `POST` | `/api/scan/{id}/stop` | Stop a scan |
| `GET`  | `/api/sessions` | Session history |
| `GET`  | `/api/sessions/{id}/report` | Report (`?format=md` \| `prompt`) |
| `GET`  | `/api/sessions/{id}/hardening?flavor=caddy\|nginx\|apache\|htaccess` | Hardening config |
| `GET`  | `/api/sessions/compare?a={id}&b={id}` | Diff two scans |
| `WS`   | `/ws` | Real-time event stream |

---

## 🤝 Contributing

Issues and PRs welcome. This is a security tool — please keep the
authorized-use ethos in mind and never include live exploits against
third-party targets in examples or tests.

## 📄 License

[MIT](LICENSE) — do whatever you want, no warranty. Use responsibly.

<div align="center">
<sub>Built for blue teams, bug-bounty hunters, and anyone hardening their own sites.</sub>
</div>
