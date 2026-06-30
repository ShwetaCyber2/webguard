# 🛡️ WebGuard — Defensive Web Security Audit Tool

A read-only security configuration auditor for web infrastructure. Checks your own websites for misconfigurations — no attack payloads are sent.

!\[Security Score](https://img.shields.io/badge/security-defensive--only-brightgreen)
!\[Python](https://img.shields.io/badge/python-3.8%2B-blue)

\---

## ⚠️ Disclaimer

For use on infrastructure you own or have explicit written permission to audit. This tool sends no exploit payloads, but running automated scans against systems you don't control may still violate terms of service or local law.

\---

## 📦 Installation

### Prerequisites

* **Python 3.8 or newer** — check with `python --version`. If you don't have Python, download it from [python.org](https://www.python.org/downloads/) (on Windows, check "Add Python to PATH" during install).
* **Git** — download from [git-scm.com](https://git-scm.com/downloads) if you don't already have it.

### Step 1 — Clone the repository

Open a terminal (Command Prompt, PowerShell, or your shell of choice) and run:

```bash
git clone https://github.com/ShwetaCyber2/webguard.git
cd webguard
```

### Step 2 — Install dependencies

```bash
pip install -r requirements.txt
```

If you have both Python 2 and 3 installed and `pip` points to the wrong one, use:

```bash
pip3 install -r requirements.txt
```

### Step 3 — Run the tool

```bash
python app.py
```

(or `python3 app.py` if needed)

A dark-themed desktop window should open. Enter a target URL and click **Run Audit**.

\---

## 🧩 Troubleshooting

**"python is not recognized as an internal or external command" (Windows)**
Python isn't on your system PATH. Reinstall Python from python.org and check "Add Python to PATH" during setup, or manually add it via System Environment Variables.

**"No module named 'requests'" or similar**
Dependencies weren't installed. Re-run `pip install -r requirements.txt` from inside the `webguard` folder.

**"No module named 'pyarmor\_runtime\_000000.pyarmor\_runtime'"**
The `pyarmor\_runtime\_000000/` folder wasn't downloaded alongside `app.py`, or you're on a different OS than the build targets. Make sure you cloned the full repo rather than downloading a single file.

**Tkinter window doesn't appear / "No module named tkinter" (Linux)**
Tkinter sometimes isn't bundled with Python on Linux. Install it separately:

```bash
sudo apt install python3-tk
```

\---

## 🔍 What It Checks

|Module|What It Does|
|-|-|
|🔒 Security Headers|9 headers including HSTS, CSP, X-Frame-Options, with plain-language risk explanations and remediation steps|
|🔐 SSL/TLS|Certificate expiry, weak protocol detection (TLS 1.0/1.1), cipher strength|
|🔀 HTTP → HTTPS Redirect|Confirms HTTP traffic is redirected, and that the redirect is permanent (301)|
|🍪 Cookie Flags|HttpOnly, Secure, SameSite attribute checks|
|🌐 CORS Policy|Wildcard origin detection, credential exposure checks|
|📁 Sensitive Files|Checks for exposed .env, .git, phpinfo, config files (with false-positive filtering)|
|🤖 robots.txt / sitemap|Audits disclosed paths and site structure exposure|
|🧬 Tech Fingerprinting|Identifies server software, frameworks, and libraries in use|
|🌍 Subdomains|DNS-based discovery of active subdomains|

## 📤 Output

* **Security Score** — 0–100 with letter grade (A–F)
* **HTML Report** — exportable, includes remediation steps and attack scenarios for each finding
* **JSON Export** — for integration with other tooling

## 🚫 What This Tool Does NOT Do

* Send XSS or SQL injection payloads
* Brute-force directories or attempt authentication bypass
* Perform any kind of exploitation

\---

## 🛠️ Tech Stack

Python · Tkinter · Requests · BeautifulSoup4 · `ssl` / `socket` (standard library)

\---

## 📝 Note on This Build

This distribution is obfuscated with PyArmor for source protection. The `.py` files contain encrypted bytecode and require the `pyarmor\_runtime\_000000/` folder to run — both are included in this repo and must be kept in the same directory. No additional setup is needed beyond the steps above; it runs exactly like a normal Python script.

