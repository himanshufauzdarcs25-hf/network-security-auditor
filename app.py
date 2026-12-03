from flask import Flask, render_template_string, send_file
import subprocess
import shutil
import socket
import os
import re
import platform
from datetime import datetime
from pathlib import Path

app = Flask(__name__)

REPORT_DIR = Path("reports")
REPORT_DIR.mkdir(exist_ok=True)

HTML = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Network Security Auditor</title>
<style>
*{box-sizing:border-box}
body{margin:0;font-family:Arial,sans-serif;background:#0f172a;color:#e5e7eb}
header{background:#111827;padding:28px;text-align:center;border-bottom:1px solid #334155}
h1{margin:0;color:#38bdf8;font-size:30px}
.sub{color:#94a3b8;margin-top:8px}
main{max-width:1100px;margin:30px auto;padding:0 18px}
.card{background:#1e293b;border:1px solid #334155;border-radius:14px;padding:22px;margin-bottom:20px}
button,.download{display:inline-block;background:#2563eb;color:white;border:0;padding:13px 22px;border-radius:9px;font-size:16px;cursor:pointer;text-decoration:none}
button:hover,.download:hover{background:#1d4ed8}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:15px}
.stat{background:#0f172a;padding:18px;border-radius:10px;border:1px solid #334155}
.stat h2{margin:8px 0 0}
.pass{color:#22c55e}.warn{color:#f59e0b}.fail{color:#ef4444}
table{width:100%;border-collapse:collapse}
th,td{padding:12px;text-align:left;border-bottom:1px solid #334155;vertical-align:top}
.badge{padding:5px 9px;border-radius:7px;background:#334155}
.section-title{color:#38bdf8;margin-top:0}
.note{color:#94a3b8;font-size:14px}
@media(max-width:650px){table{font-size:13px}th,td{padding:8px}}
</style>
</head>
<body>
<header>
<h1>Network Security Auditor</h1>
<div class="sub">Authorized Linux system security configuration audit</div>
</header>
<main>
<div class="card">
<h2>Security Audit</h2>
<p>Checks IP information, listening/open ports, running network services, firewall status and common security settings.</p>
<a class="download" href="/audit">Start Security Audit</a>
<p class="note">Use this tool only on systems you own or are authorized to audit.</p>
</div>

{% if result %}
<div class="grid">
<div class="stat"><small>Risk Level</small><h2 class="{{result.level_cls}}">{{result.level}}</h2></div>
<div class="stat"><small>Risk Score</small><h2>{{result.score}}/100</h2></div>
<div class="stat"><small>Critical</small><h2 class="fail">{{result.critical}}</h2></div>
<div class="stat"><small>Warnings</small><h2 class="warn">{{result.warning}}</h2></div>
<div class="stat"><small>Passed</small><h2 class="pass">{{result.passed}}</h2></div>
</div>

<div class="card">
<h2 class="section-title">IP Information</h2>
<table>
<tr><th>Hostname</th><td>{{result.ip_info.hostname}}</td></tr>
<tr><th>Local IP</th><td>{{result.ip_info.ip}}</td></tr>
<tr><th>Platform</th><td>{{result.ip_info.platform}}</td></tr>
</table>
</div>

<div class="card">
<h2 class="section-title">Open / Listening Ports</h2>
{% if result.ports %}
<table>
<tr><th>Protocol</th><th>Local Address</th><th>Port</th><th>Process / Service</th></tr>
{% for p in result.ports %}
<tr><td>{{p.protocol}}</td><td>{{p.address}}</td><td>{{p.port}}</td><td>{{p.service}}</td></tr>
{% endfor %}
</table>
{% else %}
<p>No listening TCP/UDP sockets were reported.</p>
{% endif %}
</div>

<div class="card">
<h2 class="section-title">Running Services / Network Connections</h2>
{% if result.services %}
<table>
<tr><th>Service / Process</th><th>Protocol</th><th>Port</th><th>Address</th></tr>
{% for s in result.services %}
<tr><td>{{s.service}}</td><td>{{s.protocol}}</td><td>{{s.port}}</td><td>{{s.address}}</td></tr>
{% endfor %}
</table>
{% else %}
<p>No named network services were detected from the available socket information.</p>
{% endif %}
</div>

<div class="card">
<h2 class="section-title">Firewall Status</h2>
<table>
<tr><th>Status</th><td><span class="badge {{result.firewall.cls}}">{{result.firewall.status}}</span></td></tr>
<tr><th>Details</th><td>{{result.firewall.detail}}</td></tr>
</table>
</div>

<div class="card">
<h2 class="section-title">Security Checks</h2>
<table>
<tr><th>Check</th><th>Status</th><th>Details</th></tr>
{% for r in result["items"] %}
<tr><td>{{r.name}}</td><td><span class="badge {{r.cls}}">{{r.status}}</span></td><td>{{r.detail}}</td></tr>
{% endfor %}
</table>
</div>

<div class="card">
<h2 class="section-title">Security Report</h2>
<p>Audit completed at {{result.time}}.</p>
<a class="download" href="/report">Generate / Download Report</a>
</div>
{% endif %}
</main>
</body>
</html>
"""

def run_cmd(args, timeout=8):
    try:
        p = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
        return p.stdout.strip(), p.stderr.strip(), p.returncode
    except Exception as e:
        return "", str(e), 1

def get_ip_info():
    hostname = socket.gethostname()
    ip = "Unknown"
    try:
        ip = socket.gethostbyname(hostname)
    except socket.gaierror:
        pass

    # Discover the primary local IPv4 address without sending application data.
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
    except Exception:
        pass

    return {
        "hostname": hostname,
        "ip": ip,
        "platform": f"{platform.system()} {platform.release()}"
    }

def parse_listening_sockets():
    out, _, _ = run_cmd(["ss", "-lntup"])
    ports = []
    seen = set()

    for line in out.splitlines():
        line = line.strip()
        if not line or line.lower().startswith("netid"):
            continue

        parts = line.split()
        if len(parts) < 5:
            continue

        protocol = parts[0].lower()
        address = parts[4]
        process_text = "Unknown"

        if len(parts) >= 7:
            process_text = " ".join(parts[6:])

        match = re.search(r":(\d+)(?:\]?)$", address)
        if not match:
            continue

        port = int(match.group(1))
        service = process_text

        m = re.search(r'users:\(\("([^"]+)"', process_text)
        if m:
            service = m.group(1)

        key = (protocol, address, port, service)
        if key not in seen:
            seen.add(key)
            ports.append({
                "protocol": protocol.upper(),
                "address": address,
                "port": port,
                "service": service
            })

    return ports

def firewall_check():
    if shutil.which("ufw"):
        out, _, _ = run_cmd(["ufw", "status"])
        if "Status: active" in out:
            return {"status":"PASS","detail":"UFW firewall is active.","cls":"pass"}
        if "Status: inactive" in out:
            return {"status":"WARNING","detail":"UFW is installed but inactive.","cls":"warn"}
        return {"status":"WARNING","detail":"UFW is installed, but its status could not be confirmed.","cls":"warn"}

    if shutil.which("nft"):
        return {"status":"WARNING","detail":"UFW is not installed; nftables is available. Verify the active firewall policy.","cls":"warn"}
    if shutil.which("iptables"):
        return {"status":"WARNING","detail":"UFW is not installed; iptables is available. Verify the active firewall policy.","cls":"warn"}

    return {"status":"WARNING","detail":"No supported firewall command was found. Verify host firewall protection.","cls":"warn"}

def ssh_check():
    ssh_file = "/etc/ssh/sshd_config"

    if not os.path.exists(ssh_file):
        return ("SSH Configuration","PASS",
                "sshd_config was not found; SSH server may not be installed.","pass")

    try:
        text = Path(ssh_file).read_text(errors="ignore")
    except PermissionError:
        return ("SSH Configuration","WARNING",
                "SSH configuration exists but could not be read.","warn")

    if re.search(r"^\s*PasswordAuthentication\s+yes\s*$", text, re.I | re.M):
        return ("SSH Password Authentication","WARNING",
                "PasswordAuthentication is explicitly enabled. Review whether password login is required.","warn")

    return ("SSH Configuration","PASS",
            "No obvious insecure SSH password-authentication setting was found.","pass")

def security_audit():
    ports = parse_listening_sockets()
    firewall = firewall_check()
    items = []

    items.append(("Firewall", firewall["status"], firewall["detail"], firewall["cls"]))

    if not ports:
        items.append(("Listening Ports","PASS",
                      "No listening sockets were reported.","pass"))
    elif len(ports) > 10:
        items.append(("Listening Ports","WARNING",
                      f"{len(ports)} listening socket(s) detected. Review services and exposed ports.","warn"))
    else:
        items.append(("Listening Ports","WARNING",
                      f"{len(ports)} listening socket(s) detected. Review whether each service is required.","warn"))

    items.append(ssh_check())

    out, _, _ = run_cmd(["ip", "-br", "addr"])
    interfaces = [x for x in out.splitlines() if x.strip()]
    if interfaces:
        items.append(("Network Interfaces","PASS",
                      f"{len(interfaces)} interface(s) reported.","pass"))
    else:
        items.append(("Network Interfaces","WARNING",
                      "Network interface information could not be read.","warn"))

    telnet = any(p["port"] == 23 and p["protocol"] == "TCP" for p in ports)
    if telnet:
        items.append(("Telnet Port 23","CRITICAL",
                      "TCP port 23 is listening. Disable Telnet if it is not required.","fail"))
    else:
        items.append(("Telnet Port 23","PASS",
                      "TCP port 23 is not shown as listening.","pass"))

    # Basic exposure checks for common insecure/plain-text services.
    risky_ports = {
        21: "FTP",
        23: "Telnet",
        25: "SMTP",
        110: "POP3",
        139: "NetBIOS",
        445: "SMB"
    }
    for p in ports:
        if p["port"] in risky_ports and p["port"] != 23:
            items.append((
                f"{risky_ports[p['port']]} Port {p['port']}",
                "WARNING",
                f"Port {p['port']} ({risky_ports[p['port']]}) is listening. Verify that the service is required and properly protected.",
                "warn"
            ))

    critical = sum(1 for x in items if x[1] == "CRITICAL")
    warning = sum(1 for x in items if x[1] == "WARNING")
    passed = sum(1 for x in items if x[1] == "PASS")

    score = max(0, 100 - critical * 30 - warning * 12)

    if score >= 80:
        level, level_cls = "LOW", "pass"
    elif score >= 50:
        level, level_cls = "MEDIUM", "warn"
    else:
        level, level_cls = "HIGH", "fail"

    services = []
    for p in ports:
        services.append({
            "service": p["service"],
            "protocol": p["protocol"],
            "address": p["address"],
            "port": p["port"]
        })

    return {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "score": score,
        "level": level,
        "level_cls": level_cls,
        "critical": critical,
        "warning": warning,
        "passed": passed,
        "ip_info": get_ip_info(),
        "ports": ports,
        "services": services,
        "firewall": firewall,
        "items": [
            {"name":a,"status":b,"detail":c,"cls":d}
            for a,b,c,d in items
        ]
    }

LAST_RESULT = None

def create_report(result):
    filename = REPORT_DIR / f"security_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"

    lines = [
        "NETWORK SECURITY AUDITOR REPORT",
        "=" * 45,
        f"Audit time : {result['time']}",
        f"Hostname   : {result['ip_info']['hostname']}",
        f"Local IP   : {result['ip_info']['ip']}",
        f"Platform   : {result['ip_info']['platform']}",
        f"Risk Level : {result['level']}",
        f"Risk Score : {result['score']}/100",
        "",
        "OPEN / LISTENING PORTS",
        "-" * 45
    ]

    if result["ports"]:
        for p in result["ports"]:
            lines.append(
                f"{p['protocol']:4} {p['address']:25} "
                f"port={p['port']} service={p['service']}"
            )
    else:
        lines.append("No listening sockets reported.")

    lines += ["", "RUNNING NETWORK SERVICES", "-" * 45]
    if result["services"]:
        for s in result["services"]:
            lines.append(
                f"{s['service']} | {s['protocol']} | "
                f"port={s['port']} | {s['address']}"
            )
    else:
        lines.append("No named network services detected.")

    lines += ["", "SECURITY CHECKS", "-" * 45]
    for r in result["items"]:
        lines.append(f"[{r['status']}] {r['name']}: {r['detail']}")

    lines += [
        "",
        "SUMMARY",
        "-" * 45,
        f"Critical : {result['critical']}",
        f"Warnings : {result['warning']}",
        f"Passed   : {result['passed']}",
        "",
        "Recommendation: Review all WARNING/CRITICAL findings and disable services that are not required."
    ]

    filename.write_text("\n".join(lines), encoding="utf-8")
    return filename

@app.route("/")
def home():
    return render_template_string(HTML, result=None)

@app.route("/audit")
def audit():
    global LAST_RESULT
    LAST_RESULT = security_audit()
    create_report(LAST_RESULT)
    return render_template_string(HTML, result=LAST_RESULT)

@app.route("/report")
def report():
    global LAST_RESULT
    if LAST_RESULT is None:
        LAST_RESULT = security_audit()
    filename = create_report(LAST_RESULT)
    return send_file(filename, as_attachment=True, download_name=filename.name)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
