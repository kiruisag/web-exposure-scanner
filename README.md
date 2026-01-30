# 🛡️ Web Exposure Scanner v2.0

A safe, non‑intrusive web exposure scanner for identifying common security misconfigurations and externally exposed services on web applications.

> ⚠️ **Authorized use only**  
> Scan only systems you own or have explicit permission to test.

---

## ✨ Features

- ✅ Security header analysis  
- ✅ Exposed sensitive file checks (read‑only)  
- ✅ TLS availability & certificate issuer check  
- ✅ Safe TCP port scanning (no exploitation)  
- ✅ Risk scoring (0–100) with severity levels  
- ✅ Multi‑domain scanning  
- ✅ JSON report generation  
- ✅ CLI‑based (automation & CI friendly)

---

## 📁 Project Structure

```
web-exposure-scanner/
├── scanner.py         # Main scanning script
├── domains.txt        # Optional list of domains to scan
├── reports/           # Scan output directory
│   └── scan.json
├── README.md
```

---

## 🧰 Requirements

- Python **3.8+**  
- Linux / macOS / Windows  
- Network access to target systems

### Dependencies

Install the required Python dependency:

```bash
pip install requests
```

---

## 🚀 How to Use

### 1) Clone or download the project

Clone the repository:

```bash
git clone https://github.com/kiruisag/web-exposure-scanner.git
cd web-exposure-scanner
```

Or download the ZIP from the repository and extract it.

(Repository URL: [web-exposure-scanner](https://github.com/kiruisag/web-exposure-scanner))

### 2) Scan a single website

```bash
python scanner.py --target https://example.com
```

What this checks:
- Security headers
- Exposed sensitive files (safe read‑only checks)
- TLS / HTTPS availability and issuer
- Open TCP ports (non‑intrusive)
- Overall risk score

### 3) Scan multiple websites

Create a `domains.txt` file containing one target URL per line:

```
https://example.com
https://example.org
https://example.net
```

Run:

```bash
python scanner.py --file domains.txt
```

### 4) Save scan results to JSON

```bash
python scanner.py --target https://example.com --json reports/scan.json
```

Use cases:
- Security audits
- Compliance reporting
- CI/CD pipelines
- Dashboards & monitoring

### 5) CLI help

```bash
python scanner.py --help
```

Displays all supported arguments and options.

---

## 📊 Sample Console Output

```
Scan started: 2026-01-30 09:48:34
Target: https://example.com

[+] Security headers: OK
[+] TLS enabled (Let's Encrypt)
[+] Open ports: 80, 443
[+] Risk score: 92 (LOW)

[✓] Scan completed safely
```

## 📄 JSON Report Example

```json
{
  "target": "https://example.com",
  "score": 92,
  "risk": "LOW",
  "security_headers": true,
  "tls": true,
  "open_ports": [80, 443]
}
```

---

## 🧮 Risk Scoring Logic

Scoring penalizes findings to produce a 0–100 score. Example penalties:

| Finding                      | Penalty             |
|-----------------------------:|--------------------:|
| Missing security header       | −5 points per header|
| Sensitive file exposed        | −40 points          |
| No HTTPS / TLS                | −30 points          |
| Risky open ports              | −10 points each     |

Risk levels:
- 🟢 LOW: 80–100  
- 🟠 MEDIUM: 50–79  
- 🔴 HIGH: < 50

---

## 🔐 What This Tool Does NOT Do

This scanner is intentionally passive and non‑destructive. It does NOT perform:
- ❌ Exploitation
- ❌ Brute‑force attacks
- ❌ Vulnerability payload delivery
- ❌ Authentication bypass attempts
- ❌ Any data modification on target systems

This tool is designed strictly for visibility, auditing, and compliance checks.

---

## ⚖️ Legal & Ethical Notice

This scanner performs passive, non‑destructive security checks. You must only scan systems you own or have explicit authorization to test, including:

- Your own websites  
- Client systems (with written permission)  
- Development or staging environments

The author assumes no liability for misuse.

---

## 🛠️ Roadmap

Planned enhancements:
- PDF report generation  
- TLS expiry & weak cipher detection  
- Quasar / Vue web dashboard  
- Docker container support  
- CI/CD security enforcement  
- ASN & IP reputation intelligence

---

## 👨‍💻 Author

Kiprono Kevin Kirui  
Full‑Stack Developer & Systems Engineer  
Kenya 🇰🇪