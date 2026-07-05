# Enola — ReconSuite

A self-hosted, dark-themed web recon toolkit combining three tools in one dashboard:

| Tool | Description |
|------|-------------|
| **Subdomain Finder** | Passive (crt.sh) + active DNS brute-force |
| **Directory Fuzzer** | Concurrent path & file discovery with soft-404 detection |
| **Port Scanner** | Nmap wrapper with live SSE result streaming |

> **For authorized use only.** Every scan form requires explicit authorization confirmation.

---

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Install nmap (for port scanning)

- **Linux:** `sudo apt install nmap`
- **macOS:** `brew install nmap`
- **Windows:** download from [nmap.org/download](https://nmap.org/download.html) and add to PATH

### 3. Configure environment

```bash
cp .env.example .env
# Edit .env — at minimum change SECRET_KEY
```

### 4. Run

```bash
python run.py
```

Open **http://localhost:5000** in your browser.

---

## Project Structure

```
Enola/
├── app/
│   ├── __init__.py              # App factory, extensions
│   ├── blueprints/
│   │   ├── dashboard/           # Scan history, SSE endpoint, exports
│   │   ├── subdomains/          # Subdomain finder
│   │   ├── fuzzer/              # Directory/file fuzzer
│   │   └── portscan/            # Port scanner (nmap wrapper)
│   ├── tasks/
│   │   └── worker.py            # In-process background thread pool + SSE
│   ├── utils/
│   │   └── validators.py        # Input validation + SSRF guards
│   ├── templates/               # Jinja2 dark-theme templates
│   └── static/
│       ├── css/theme.css        # Dark SaaS theme
│       └── js/scan-stream.js    # SSE client + form handling
├── wordlists/                   # Built-in wordlists
├── .env.example
├── requirements.txt
└── run.py
```

---

## Security Notes

- All scan forms require an **authorization checkbox** — the form won't submit without it.
- Private/loopback IP ranges are blocked by default (SSRF guard). Enable `ALLOW_INTERNAL_TARGETS=true` to scan LAN targets.
- nmap is invoked as a **subprocess argument list** — never via `shell=True` or string concatenation.
- CSRF protection on all forms via Flask-WTF.
- Rate limiting: scan endpoints are limited to 5–10 requests/minute per IP.

---

## Live Streaming

Results stream in real-time via **Server-Sent Events** (`/scan/<id>/stream`). The JS client falls back to 1.2s polling if SSE isn't available.

Export any completed scan as **JSON or CSV** from the results panel or Scan History.
