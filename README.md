# WebGuard - Defensive Security Audit Tool

Read-only security configuration auditor. No attack payloads sent.

## Install
```
pip install requests beautifulsoup4
```

## Run
```
python app.py
```

## Modules
1. Security Headers (9 headers with remediation + attack scenario)
2. SSL/TLS (expiry, protocol, cipher)
3. HTTP to HTTPS redirect check
4. Cookie flags (HttpOnly, Secure, SameSite)
5. CORS policy
6. Sensitive file exposure (.env, .git, phpinfo etc)
7. robots.txt and sitemap audit
8. Technology fingerprinting
9. Subdomain discovery (DNS)

## Output
- Security Score 0-100 with grade A-F
- HTML report with remediation steps and attack scenarios
- JSON export

## Note on this build
This is the PyArmor-obfuscated distribution. The .py files here contain
encrypted bytecode plus the pyarmor_runtime_000000/ folder, which is required
at runtime. Both must be kept together and both must be uploaded if you
push this version to GitHub. To run: `python app.py` (same as normal).
