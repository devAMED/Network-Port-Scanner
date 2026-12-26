#!/usr/bin/env python3

import socket
import ssl
import subprocess
import shutil
import os
import re
import json
import datetime
import xml.etree.ElementTree as ET
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from ports import PORTS, CAT, TOP, SCORE, THREAT, FIX


PROJECT = "Ultimate Port Scanner"

BANNER = """
 █████╗ ██╗  ██╗███╗   ███╗███████╗██████╗
██╔══██╗██║  ██║████╗ ████║██╔════╝██╔══██╗
███████║███████║██╔████╔██║█████╗  ██║  ██║
██╔══██║██╔══██║██║╚██╔╝██║██╔══╝  ██║  ██║
██║  ██║██║  ██║██║ ╚═╝ ██║███████╗██████╔╝
╚═╝  ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝╚══════╝╚═════╝
"""

TIMEOUT = 2
OS_TIMEOUT = 18

HIDE = {
    "",
    "Unknown",
    "Not Found",
    "Not Revealed",
    "Not Detected",
    "None",
    "0%",
    "Not Checked",
    "Missing",
}


def sec(title):
    print()
    print("=" * 72)
    print(title)
    print("=" * 72)


def good(value):
    if value is None:
        return False

    value = str(value).strip()

    if value in HIDE:
        return False

    if value.startswith("Could not"):
        return False

    if value.startswith("Nmap could not"):
        return False

    if value.startswith("SSL not available"):
        return False

    return True


def row(label, value):
    if good(value):
        print(f"{label:<18}: {value}")


def clean_target(value):
    value = value.strip()

    if value.startswith(("http://", "https://")):
        return urlparse(value).hostname or ""

    return value.split("/")[0].strip()


def print_table(rows, headers):
    if not rows:
        return

    widths = []

    for i, header in enumerate(headers):
        width = len(header)

        for row_data in rows:
            width = max(width, len(str(row_data[i])))

        widths.append(width)

    print("  ".join(headers[i].ljust(widths[i]) for i in range(len(headers))))
    print("  ".join("-" * widths[i] for i in range(len(headers))))

    for row_data in rows:
        print("  ".join(str(row_data[i]).ljust(widths[i]) for i in range(len(headers))))


def resolve_target(target):
    try:
        return socket.gethostbyname(target)
    except Exception:
        return None


def menu():
    print()
    print("Select Scan Mode")
    print("1. Quick Scan   - Ports + categories + risk")
    print("2. Website Scan - DNS + SSL + website technology")
    print("3. Full Scan    - Everything + Nmap service/OS + DeepSeek threat explanation")

    choice = input("Choose 1/2/3: ").strip()

    if choice in ["1", "2", "3"]:
        return choice

    return "3"


def clean_dns_lines(output):
    lines = []

    for line in output.splitlines():
        line = line.strip()

        if not line:
            continue

        if line.startswith(";;"):
            continue

        if "communications error" in line.lower():
            continue

        if "connection refused" in line.lower():
            continue

        if "timed out" in line.lower():
            continue

        if line not in lines:
            lines.append(line)

    return lines


def dig_query(target, record_type):
    if not shutil.which("dig"):
        return []

    dns_servers = ["@1.1.1.1", "@8.8.8.8", "@9.9.9.9"]

    for server in dns_servers:
        try:
            result = subprocess.run(
                ["dig", server, "+short", record_type.upper(), target],
                capture_output=True,
                text=True,
                timeout=8,
            )

            cleaned = clean_dns_lines(result.stdout)

            if cleaned:
                return cleaned

        except Exception:
            pass

    return []


def get_dns(target):
    data = {
        "ipv4": [],
        "ipv6": [],
        "mx": [],
        "ns": [],
    }

    try:
        for result in socket.getaddrinfo(target, None):
            ip = result[4][0]

            if ":" in ip and ip not in data["ipv6"]:
                data["ipv6"].append(ip)

            if "." in ip and ip not in data["ipv4"]:
                data["ipv4"].append(ip)

    except Exception:
        pass

    data["mx"] = dig_query(target, "mx")
    data["ns"] = dig_query(target, "ns")

    return data


def scan_port(ip, port):
    try:
        sock = socket.socket()
        sock.settimeout(TIMEOUT)

        is_open = sock.connect_ex((ip, port)) == 0
        sock.close()

        status = "OPEN" if is_open else "CLOSED"

        return port, PORTS[port], CAT.get(port, "Other"), status

    except Exception:
        return port, PORTS[port], CAT.get(port, "Other"), "CLOSED"


def port_scan(ip):
    results = []

    with ThreadPoolExecutor(max_workers=30) as executor:
        tasks = [executor.submit(scan_port, ip, port) for port in PORTS]

        for task in as_completed(tasks):
            results.append(task.result())

    return sorted(results)


def run_cmd(command, limit, name):
    if not shutil.which(command[0]):
        return "", "missing", True

    print(f"{name} running, max {limit}s...")

    try:
        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=limit,
        )

        print(f"{name} finished.")

        return process.stdout, process.stderr, False

    except subprocess.TimeoutExpired:
        print(f"{name} skipped after {limit}s.")
        return "", "timeout", True


def nmap_detect(target, open_ports):
    result = {
        "services": {},
        "os": {
            "name": "Unknown",
            "accuracy": "0%",
        },
        "message": "",
    }

    if not open_ports:
        return result

    port_string = ",".join(map(str, open_ports))

    service_cmd = [
        "nmap",
        "-sV",
        "-Pn",
        "-T4",
        "--max-retries",
        "1",
        "--version-intensity",
        "2",
        "-p",
        port_string,
        "-oX",
        "-",
        target,
    ]

    service_xml, _, service_timeout = run_cmd(
        service_cmd,
        30,
        "Service detection",
    )

    if not service_timeout:
        try:
            root = ET.fromstring(service_xml)

            for port_node in root.findall(".//port"):
                port_id = int(port_node.get("portid", "0"))
                service_node = port_node.find("service")

                if service_node is not None:
                    service_text = " ".join(
                        filter(
                            None,
                            [
                                service_node.get("name", ""),
                                service_node.get("product", ""),
                                service_node.get("version", ""),
                                service_node.get("extrainfo", ""),
                            ],
                        )
                    )

                    result["services"][port_id] = service_text or "Unknown"

        except Exception:
            result["message"] = "Could not parse service results."

    if os.geteuid() != 0:
        result["message"] = "Run with sudo for OS detection."
        return result

    os_cmd = [
        "nmap",
        "-O",
        "-Pn",
        "-T4",
        "--max-retries",
        "1",
        "--osscan-guess",
        "--host-timeout",
        f"{OS_TIMEOUT}s",
        "-oX",
        "-",
        target,
    ]

    os_xml, _, os_timeout = run_cmd(
        os_cmd,
        OS_TIMEOUT,
        "OS detection",
    )

    if os_timeout:
        result["message"] = f"OS detection skipped after {OS_TIMEOUT}s."
        return result

    try:
        root = ET.fromstring(os_xml)
        best_name = "Unknown"
        best_accuracy = 0

        for match in root.findall(".//osmatch"):
            accuracy = int(match.get("accuracy", "0"))
            name = match.get("name", "Unknown")

            if accuracy > best_accuracy:
                best_name = name
                best_accuracy = accuracy

        if best_accuracy:
            result["os"] = {
                "name": best_name,
                "accuracy": f"{best_accuracy}%",
            }
        else:
            result["message"] = "Nmap could not identify OS."

    except Exception:
        result["message"] = "Could not parse OS result."

    return result


def website_info(target):
    info = {
        "scheme": "Unknown",
        "status": "Unknown",
        "title": "Unknown",
        "server": "Unknown",
        "powered": "Unknown",
        "cdn": "Unknown",
        "headers": {},
    }

    context = ssl._create_unverified_context()

    for scheme in ["https", "http"]:
        try:
            request = Request(
                f"{scheme}://{target}/",
                headers={"User-Agent": "Mozilla/5.0"},
            )

            response = urlopen(
                request,
                timeout=8,
                context=context,
            )

            body = response.read(120000).decode(errors="ignore")
            headers = dict(response.headers)

            title_match = re.search(
                r"<title[^>]*>(.*?)</title>",
                body,
                re.I | re.S,
            )

            title = "Not Found"

            if title_match:
                title = re.sub(
                    r"\s+",
                    " ",
                    title_match.group(1),
                ).strip()

            combined_headers = " ".join(
                f"{key}:{value}"
                for key, value in headers.items()
            ).lower()

            cdn = "Not Detected"

            cdn_signatures = {
                "Cloudflare": "cloudflare",
                "Akamai": "akamai",
                "CloudFront": "cloudfront",
                "Fastly": "fastly",
                "Vercel": "vercel",
                "Netlify": "netlify",
            }

            for cdn_name, signature in cdn_signatures.items():
                if signature in combined_headers:
                    cdn = cdn_name
                    break

            info.update(
                {
                    "scheme": scheme.upper(),
                    "status": str(response.status),
                    "title": title,
                    "server": headers.get("Server", "Not Revealed"),
                    "powered": headers.get("X-Powered-By", "Not Revealed"),
                    "cdn": cdn,
                    "headers": {
                        "Strict-Transport-Security": headers.get(
                            "Strict-Transport-Security",
                            "Missing",
                        ),
                        "Content-Security-Policy": headers.get(
                            "Content-Security-Policy",
                            "Missing",
                        ),
                        "X-Frame-Options": headers.get(
                            "X-Frame-Options",
                            "Missing",
                        ),
                        "X-Content-Type-Options": headers.get(
                            "X-Content-Type-Options",
                            "Missing",
                        ),
                    },
                }
            )

            return info

        except Exception:
            pass

    return info


def ssl_certificate(target):
    data = {
        "enabled": False,
        "issuer": "Unknown",
        "until": "Unknown",
        "days": "Unknown",
        "status": "Not Checked",
    }

    try:
        with socket.create_connection((target, 443), timeout=8) as sock:
            with ssl.create_default_context().wrap_socket(
                sock,
                server_hostname=target,
            ) as secure_sock:
                certificate = secure_sock.getpeercert()

        until = certificate.get("notAfter", "Unknown")

        expiry = datetime.datetime.strptime(
            until,
            "%b %d %H:%M:%S %Y %Z",
        )

        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        days = (expiry - now).days

        issuer = ", ".join(
            f"{key}={value}"
            for part in certificate.get("issuer", [])
            for key, value in part
        )

        data.update(
            {
                "enabled": True,
                "issuer": issuer,
                "until": until,
                "days": str(days),
                "status": "Expired"
                if days < 0
                else "Expiring Soon"
                if days <= 15
                else "Valid",
            }
        )

    except Exception:
        pass

    return data


def attack_summary(open_ports):
    return {
        "Public Services": len(open_ports),
        "Web Services": sum(1 for port in open_ports if CAT.get(port) == "Web"),
        "Remote Access": sum(
            1 for port in open_ports if CAT.get(port) == "Remote Access"
        ),
        "Database Services": sum(
            1 for port in open_ports if CAT.get(port) == "Database"
        ),
        "High-Risk Services": sum(1 for port in open_ports if port in TOP),
    }


def calculate_risk(open_ports, web_data, ssl_data):
    score = sum(SCORE.get(port, 5) for port in open_ports)
    reasons = []

    for port in open_ports:
        if port in TOP:
            reasons.append(
                f"{port}/{PORTS[port]} is high risk: {THREAT.get(port, TOP[port][1])}"
            )

    if 80 in open_ports and 443 not in open_ports:
        score += 15
        reasons.append("HTTP is open without HTTPS.")

    if ssl_data["enabled"] and ssl_data["status"] == "Expired":
        score += 25
        reasons.append("SSL certificate is expired.")

    if web_data["headers"]:
        missing_headers = [
            header
            for header, value in web_data["headers"].items()
            if value == "Missing"
        ]

        if missing_headers:
            score += min(len(missing_headers) * 3, 12)
            reasons.append("Some web security headers are missing.")

    score = min(score, 100)

    if score <= 30:
        level = "LOW"
    elif score <= 65:
        level = "MEDIUM"
    else:
        level = "HIGH"

    if score <= 20:
        grade = "A"
    elif score <= 40:
        grade = "B"
    elif score <= 60:
        grade = "C"
    elif score <= 80:
        grade = "D"
    else:
        grade = "F"

    return {
        "score": score,
        "level": level,
        "grade": grade,
        "reasons": reasons or ["No major risky findings."],
    }


def top_priority_fix(open_ports, web_data, ssl_data):
    priority_order = [2375, 10255, 23, 445, 2379, 3389, 5900, 21, 6379, 27017, 11211, 9200, 5432, 3306, 1433, 80]

    for port in priority_order:
        if port in open_ports and port in FIX:
            return f"Port {port} ({PORTS[port]}): {FIX[port]}"

    if ssl_data["enabled"] and ssl_data["status"] != "Valid":
        return "SSL certificate: Renew or replace the certificate."

    if web_data["headers"]:
        missing = [
            header
            for header, value in web_data["headers"].items()
            if value == "Missing"
        ]

        if missing:
            return f"Security headers: Add missing header {missing[0]}."

    return "No urgent priority fix found."


def recommendations(open_ports, web_data, ssl_data):
    result = []

    for port in open_ports:
        if port in FIX:
            result.append(FIX[port])

    if ssl_data["enabled"] and ssl_data["status"] != "Valid":
        result.append("Renew SSL certificate.")

    if web_data["headers"]:
        for header, value in web_data["headers"].items():
            if value == "Missing":
                result.append(f"Add security header: {header}")

    return result or ["No urgent recommendations."]


def deepseek_config():
    config = {}
    env_path = Path(__file__).resolve().with_name(".env")

    if env_path.is_file():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            name, separator, value = line.strip().partition("=")
            if separator and name.strip() in {"DEEPSEEK_API_KEY", "DEEPSEEK_MODEL"}:
                config[name.strip()] = value.strip().strip("\"'")

    key = os.getenv("DEEPSEEK_API_KEY", config.get("DEEPSEEK_API_KEY", "")).strip()
    model = os.getenv("DEEPSEEK_MODEL", config.get("DEEPSEEK_MODEL", "")).strip()
    return key, model or "deepseek-chat"


def ai_threat(data):
    key, model = deepseek_config()

    if not key:
        return (
            "DeepSeek not enabled. Set DEEPSEEK_API_KEY in the .env file "
            "or in your environment."
        )

    print("Generating DeepSeek threat explanation...")

    prompt = f"""Defensive cybersecurity report only. No exploit steps.

Explain threats in simple words for a computer networks project.

Open ports: {data['open']}
Categories: {data['summary']}
Risk: {data['risk']}
Top fix: {data['topfix']}
Services: {data['nmap']['services']}

Give:
1. Threat Explanation
2. Why It Matters
3. Safe Fixes
"""

    body = {
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": "You write defensive security explanations only.",
            },
            {
                "role": "user",
                "content": prompt,
            },
        ],
        "max_tokens": 600,
        "temperature": 0.3,
    }

    try:
        request = Request(
            "https://api.deepseek.com/chat/completions",
            data=json.dumps(body).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {key}",
            },
        )

        response = urlopen(request, timeout=45)
        output = json.loads(response.read().decode())

        return output["choices"][0]["message"]["content"]

    except HTTPError as error:
        try:
            error_text = error.read().decode()
        except Exception:
            error_text = str(error)

        return f"DeepSeek HTTP error {error.code}: {error_text}"

    except URLError as error:
        return f"DeepSeek network error: {error}"

    except Exception as error:
        return f"DeepSeek failed: {error}"


def main():
    print(BANNER)
    print("=" * 72)
    print(PROJECT.upper())
    print("=" * 72)

    mode = menu()

    target = clean_target(input("Enter Website / Host / IP: "))

    if not target:
        print("Target cannot be empty.")
        return

    ip = resolve_target(target)

    if not ip:
        print("Could not resolve target.")
        return

    scan_date = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    sec("TARGET INFORMATION")
    row("Target", target)
    row("Resolved IP", ip)
    row("Scan Mode", {"1": "Quick", "2": "Website", "3": "Full"}[mode])
    row("Scan Date", scan_date)

    if mode in ["2", "3"]:
        dns_data = get_dns(target)
    else:
        dns_data = {
            "ipv4": [ip],
            "ipv6": [],
            "mx": [],
            "ns": [],
        }

    if mode in ["2", "3"]:
        sec("DNS INFORMATION")
        row("IPv4", ", ".join(dns_data["ipv4"]))
        row("IPv6", ", ".join(dns_data["ipv6"]))
        row("MX", ", ".join(dns_data["mx"]))
        row("NS", ", ".join(dns_data["ns"]))

    print(f"Scanning {len(PORTS)} common TCP ports...")
    ports = port_scan(ip)

    open_ports = [
        port
        for port, service, category, status in ports
        if status == "OPEN"
    ]

    sec("OPEN PORTS + SERVICE CATEGORIES")

    if open_ports:
        print_table(
            [
                [port, service, category, status]
                for port, service, category, status in ports
                if status == "OPEN"
            ],
            ["PORT", "SERVICE", "CATEGORY", "STATUS"],
        )
    else:
        print("No open ports found.")

    if mode == "3":
        nmap_data = nmap_detect(target, open_ports)
    else:
        nmap_data = {
            "services": {},
            "os": {
                "name": "Unknown",
                "accuracy": "0%",
            },
            "message": "Nmap skipped in this mode.",
        }

    if nmap_data["services"]:
        sec("SERVICE / VERSION DETECTION")
        print_table(
            [
                [port, service]
                for port, service in nmap_data["services"].items()
                if good(service)
            ],
            ["PORT", "DETECTED SERVICE"],
        )

    if good(nmap_data["os"]["name"]):
        sec("WEBSITE / SERVER OS")
        row("Identified OS", nmap_data["os"]["name"])
        row("Accuracy", nmap_data["os"]["accuracy"])
        print(
            "Note: OS detection on public websites may identify CDN, firewall, "
            "or load balancer instead of real server OS."
        )

    if mode in ["2", "3"]:
        web_data = website_info(target)
        ssl_data = ssl_certificate(target)
    else:
        web_data = {
            "headers": {},
            "scheme": "Unknown",
            "status": "Unknown",
            "title": "Unknown",
            "server": "Unknown",
            "powered": "Unknown",
            "cdn": "Unknown",
        }

        ssl_data = {
            "enabled": False,
            "issuer": "Unknown",
            "until": "Unknown",
            "days": "Unknown",
            "status": "Not Checked",
        }

    if mode in ["2", "3"]:
        sec("WEBSITE TECHNOLOGY")
        row("Scheme", web_data["scheme"])
        row("Status", web_data["status"])
        row("Title", web_data["title"])
        row("Server", web_data["server"])
        row("Powered", web_data["powered"])
        row("CDN", web_data["cdn"])

        sec("SECURITY HEADERS")
        if web_data["headers"]:
            print_table(
                [(header, "Missing" if value == "Missing" else "Present")
                 for header, value in web_data["headers"].items()],
                ["HEADER", "STATUS"],
            )
        else:
            print("Security headers could not be checked.")

        if ssl_data["enabled"]:
            sec("SSL CERTIFICATE")
            row("Issuer", ssl_data["issuer"])
            row("Until", ssl_data["until"])
            row("Days", ssl_data["days"])
            row("Status", ssl_data["status"])

    summary = attack_summary(open_ports)
    risk_data = calculate_risk(open_ports, web_data, ssl_data)
    topfix = top_priority_fix(open_ports, web_data, ssl_data)
    rec_data = recommendations(open_ports, web_data, ssl_data)

    sec("ATTACK SURFACE SUMMARY")
    for key, value in summary.items():
        row(key, value)

    sec("TOP PRIORITY FIX")
    print(topfix)

    sec("RISK SCORE")
    row("Score", f"{risk_data['score']}/100")
    row("Level", risk_data["level"])
    row("Grade", risk_data["grade"])

    print()
    print("Reasons:")

    for reason in risk_data["reasons"]:
        print("- " + reason)

    local_threat = "\n".join(
        f"Port {port} ({PORTS[port]}): {THREAT[port]}"
        for port in open_ports
        if port in THREAT
    ) or "No major threat explanation required."

    data = {
        "target": target,
        "ip": ip,
        "date": scan_date,
        "dns": dns_data,
        "ports": ports,
        "open": open_ports,
        "nmap": nmap_data,
        "web": web_data,
        "ssl": ssl_data,
        "summary": summary,
        "risk": risk_data,
        "topfix": topfix,
        "rec": rec_data,
    }

    if mode == "3":
        data["ai"] = ai_threat(data)
    else:
        data["ai"] = local_threat

    sec("THREAT EXPLANATION")
    print(data["ai"])

    sec("RECOMMENDATIONS")
    for rec in rec_data:
        print("- " + rec)

    sec("SCAN COMPLETE")
    print(f"TCP ports checked: {len(ports)}")


if __name__ == "__main__":
    main()