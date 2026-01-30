import requests
import socket
import ssl
import json
import argparse
from urllib.parse import urljoin
from datetime import datetime, timezone

requests.packages.urllib3.disable_warnings()

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Strict-Transport-Security",
    "Referrer-Policy",
    "Permissions-Policy"
]

EXPOSED_PATHS = [
    ".env",
    ".git/config",
    "backup.zip",
    "database.sql",
    "phpinfo.php"
]

COMMON_PORTS = [21, 22, 25, 80, 443, 3306]

PORT_RISK = {
    21: ("FTP", "HIGH"),
    22: ("SSH", "MEDIUM"),
    25: ("SMTP", "MEDIUM"),
    80: ("HTTP", "OK"),
    443: ("HTTPS", "OK"),
    3306: ("MySQL", "HIGH")
}

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120 Safari/537.36"
    )
}

def scan_headers(url):
    result = {}
    try:
        r = requests.get(url, timeout=15, verify=False, headers=HEADERS)
        for h in SECURITY_HEADERS:
            result[h] = h in r.headers
        return result, r.headers.get("Server")
    except Exception:
        return {}, None

def scan_exposed_files(url):
    found = []
    for path in EXPOSED_PATHS:
        try:
            r = requests.get(
                urljoin(url + "/", path),
                timeout=10,
                verify=False,
                allow_redirects=False,
                headers=HEADERS
            )
            if r.status_code == 200:
                found.append(path)
        except:
            pass
    return found

def scan_tls(host):
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
            s.settimeout(10)
            s.connect((host, 443))
            cert = s.getpeercert()
            return True, cert.get("issuer")
    except Exception:
        return False, None

def scan_ports(host):
    open_ports = []
    for port in COMMON_PORTS:
        try:
            sock = socket.socket()
            sock.settimeout(1)
            if sock.connect_ex((host, port)) == 0:
                open_ports.append(port)
            sock.close()
        except:
            pass
    return open_ports

def score_ports(ports):
    penalty = 0
    for p in ports:
        if PORT_RISK.get(p, ("", ""))[1] == "HIGH":
            penalty += 20
        elif PORT_RISK.get(p, ("", ""))[1] == "MEDIUM":
            penalty += 10
    return penalty

def calculate_risk(headers, exposed, tls, ports):
    score = 100

    score -= sum(1 for h in headers.values() if not h) * 5
    score -= 40 if exposed else 0
    score -= 30 if not tls else 0
    score -= score_ports(ports)

    score = max(score, 0)

    if score >= 80:
        risk = "LOW"
    elif score >= 50:
        risk = "MEDIUM"
    else:
        risk = "HIGH"

    return score, risk

def scan_target(url):
    host = url.replace("https://", "").replace("http://", "").split("/")[0]

    headers, server = scan_headers(url)
    exposed = scan_exposed_files(url)
    tls_ok, issuer = scan_tls(host)
    ports = scan_ports(host)
    score, risk = calculate_risk(headers, exposed, tls_ok, ports)

    port_details = [
        {"port": p, "service": PORT_RISK[p][0], "risk": PORT_RISK[p][1]}
        for p in ports
    ]

    return {
        "target": url,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "server": server,
        "headers": headers,
        "exposed_files": exposed,
        "tls": tls_ok,
        "issuer": issuer,
        "open_ports": port_details,
        "score": score,
        "risk": risk
    }

def main():
    parser = argparse.ArgumentParser(
        description="Web Exposure Scanner v2.1 (Authorized Use Only)"
    )
    parser.add_argument("--target", help="Single target URL")
    parser.add_argument("--file", help="File with list of targets")
    parser.add_argument("--json", help="Save report to JSON file")
    args = parser.parse_args()

    targets = []

    if args.target:
        targets.append(args.target)

    if args.file:
        with open(args.file) as f:
            targets.extend([line.strip() for line in f if line.strip()])

    if not targets:
        print("[-] No targets provided")
        return

    results = []

    for t in targets:
        print(f"\n[+] Scanning {t}")
        result = scan_target(t)
        results.append(result)

        print(f"    Score: {result['score']} ({result['risk']})")
        print("    Open ports:")
        for p in result["open_ports"]:
            print(f"      {p['port']} ({p['service']}) - {p['risk']}")

    if args.json:
        with open(args.json, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\n[✓] JSON report saved to {args.json}")

if __name__ == "__main__":
    main()
