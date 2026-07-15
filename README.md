# 🛡️ VulnRadar — Basic Vulnerability Scanner

A browser-based and Python-based vulnerability scanner built as a **BSc Forensic Science Mini Project**.  
Detects common web vulnerabilities using 4 core checks — no complex dependencies, no API keys.

---

## 🌐 Live Demo
> Open `index.html` in your browser (or run `python -m http.server 5500` and visit `http://localhost:5500`)

---

## ✅ Features

| # | Check | How |
|---|-------|-----|
| 1 | **Open Ports** | Tests port 80 & 443 via HackerTarget nmap API |
| 2 | **Security Headers** | Checks CSP, HSTS, X-Frame-Options, and 3 more |
| 3 | **Server Version** | Detects if the server leaks its software version |
| 4 | **Reflected XSS** | Injects a script tag and checks if it reflects in the response |

---

## 📁 Project Structure

```
vuln-scanner/
│
├── index.html      ← Web UI (run in any browser)
├── style.css       ← Dark cyberpunk theme
├── script.js       ← Scanner logic (HackerTarget API + AllOrigins proxy)
│
├── scanner.py      ← Python CLI version (socket + requests)
├── report.txt      ← Auto-generated after each Python scan
│
└── README.md
```

---

## 🚀 How to Run

### 🌐 Web Version (browser)
```bash
# Option 1: just open the file
start index.html

# Option 2: run a local server
python -m http.server 5500
# Then open http://localhost:5500
```

### 🐍 Python CLI Version
```bash
# Install dependency
pip install requests

# Run interactively
python scanner.py

# Or pass target directly
python scanner.py https://example.com
```

---

## 🔍 Example Output (Python)

```
============================================
   Basic Vulnerability Scanner — Report
============================================
Target  : http://example.com
Scanned : 2026-07-13 17:25:36

PORT SCAN
--------------------
  Port 80: OPEN
  Port 443: OPEN

SECURITY HEADERS
--------------------
  Content-Security-Policy          : Missing
  Strict-Transport-Security        : Missing
  X-Frame-Options                  : Missing
  X-Content-Type-Options           : Missing

SERVER
--------------------
  cloudflare

VULNERABILITIES
--------------------
  [HIGH]   Missing header: Content-Security-Policy
  [HIGH]   Missing header: Strict-Transport-Security
  [MEDIUM] Missing header: X-Frame-Options
  [MEDIUM] Missing header: X-Content-Type-Options
  [INFO]   Server version disclosed: cloudflare
  [INFO]   No reflected XSS detected

Overall Risk : HIGH
============================================
```

---

## 🛠️ Libraries Used

| Library | Purpose |
|---------|---------|
| `socket` | TCP port probing (built-in) |
| `requests` | HTTP requests for header & XSS checks |

**Web version uses:**
- [HackerTarget API](https://hackertarget.com/api/) — free, no key required
- [AllOrigins](https://allorigins.win/) — CORS proxy for XSS reflection test

---

## ⚠️ Disclaimer

> This tool is built **strictly for educational purposes** and authorized security testing.  
> Never scan targets you do not own or have explicit permission to test.  
> The author is not responsible for any misuse.

---

## 👤 Author

**Roze** — BSc Forensic Science  
Mini Project · Vulnerability Assessment & Penetration Testing

---

## 📄 License

MIT License — free to use, modify, and distribute with attribution.
