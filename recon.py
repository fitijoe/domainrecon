#!/usr/bin/env python3
"""
DomainRecon - OSINT Reconnaissance Tool for Ethical Penetration Testing
For educational purposes only. Always obtain written permission before scanning.
"""

import socket
import subprocess
import sys
import json
import re
import os
from datetime import datetime

# Optional imports - gracefully handle if not installed
try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    import dns.resolver
    import dns.reversename
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

BANNER = r"""
╔══════════════════════════════════════════════════════════╗
║          DomainRecon - OSINT Recon Tool v1.0            ║
║     For Ethical Penetration Testing Education Only       ║
║  Always get written authorization before scanning!       ║
╚══════════════════════════════════════════════════════════╝
"""

def print_section(title):
    print(f"\n{'='*55}")
    print(f"  {title}")
    print(f"{'='*55}")

def print_info(label, value, indent=2):
    spaces = " " * indent
    print(f"{spaces}[+] {label}: {value}")

def print_warn(msg):
    print(f"  [!] {msg}")

def print_error(msg):
    print(f"  [-] ERROR: {msg}")

# ──────────────────────────────────────────────
# 1. DNS / IP RESOLUTION
# ──────────────────────────────────────────────
def resolve_domain(domain):
    print_section("DNS Resolution & IP Lookup")
    results = {}

    # A record (IPv4)
    try:
        ipv4 = socket.gethostbyname(domain)
        print_info("IPv4 Address", ipv4)
        results["ipv4"] = ipv4
    except socket.gaierror as e:
        print_error(f"Could not resolve IPv4: {e}")
        results["ipv4"] = None

    # All IPs (if multiple)
    try:
        all_ips = socket.getaddrinfo(domain, None)
        unique_ips = list(set([r[4][0] for r in all_ips]))
        if len(unique_ips) > 1:
            print_info("All Resolved IPs", ", ".join(unique_ips))
            results["all_ips"] = unique_ips
    except Exception:
        pass

    # DNS records via dnspython
    if DNS_AVAILABLE:
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
        for rtype in record_types:
            try:
                answers = dns.resolver.resolve(domain, rtype)
                vals = [str(r) for r in answers]
                print_info(f"{rtype} Record(s)", ", ".join(vals))
                results[rtype] = vals
            except Exception:
                pass
    else:
        print_warn("dnspython not installed — skipping advanced DNS records")
        print_warn("Install with: pip install dnspython")

    return results

# ──────────────────────────────────────────────
# 2. WHOIS LOOKUP
# ──────────────────────────────────────────────
def whois_lookup(domain):
    print_section("WHOIS Information")
    try:
        result = subprocess.run(["whois", domain], capture_output=True, text=True, timeout=15)
        output = result.stdout
        if not output.strip():
            print_warn("No WHOIS data returned (whois may not be installed)")
            return {}

        # Extract key fields
        fields = {
            "Registrar":        r"Registrar:\s*(.+)",
            "Creation Date":    r"Creation Date:\s*(.+)",
            "Expiry Date":      r"Registry Expiry Date:\s*(.+)",
            "Updated Date":     r"Updated Date:\s*(.+)",
            "Name Servers":     r"Name Server:\s*(.+)",
            "Registrant Org":   r"Registrant Organization:\s*(.+)",
            "Registrant Country": r"Registrant Country:\s*(.+)",
            "DNSSEC":           r"DNSSEC:\s*(.+)",
        }

        found = {}
        for label, pattern in fields.items():
            matches = re.findall(pattern, output, re.IGNORECASE)
            if matches:
                val = matches[0].strip() if len(matches) == 1 else ", ".join(set(m.strip() for m in matches))
                print_info(label, val)
                found[label] = val

        if not found:
            print_warn("WHOIS data received but no standard fields parsed")

        return found

    except FileNotFoundError:
        print_warn("'whois' command not found. Install it with: sudo apt install whois")
        return {}
    except subprocess.TimeoutExpired:
        print_error("WHOIS lookup timed out")
        return {}

# ──────────────────────────────────────────────
# 3. PORT SCAN (common ports only)
# ──────────────────────────────────────────────
COMMON_PORTS = {
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP",
    110:  "POP3",
    143:  "IMAP",
    443:  "HTTPS",
    445:  "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017:"MongoDB",
}

def port_scan(ip, timeout=1):
    print_section("Port Scan (Common Ports)")
    print_warn("Only scanning well-known service ports")
    open_ports = []

    for port, service in COMMON_PORTS.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            if result == 0:
                banner = grab_banner(sock, port)
                print_info(f"Port {port}/{service}", f"OPEN  {banner}")
                open_ports.append({"port": port, "service": service, "banner": banner})
            sock.close()
        except Exception:
            pass

    if not open_ports:
        print_warn("No common ports found open")

    return open_ports

def grab_banner(sock, port):
    """Try to grab a service banner."""
    try:
        if port in [80, 8080, 8443, 443]:
            return ""  # handled by HTTP check
        sock.settimeout(2)
        banner = sock.recv(1024).decode(errors="ignore").strip()
        return f"| Banner: {banner[:80]}" if banner else ""
    except Exception:
        return ""

# ──────────────────────────────────────────────
# 4. HTTP HEADERS & TECHNOLOGY DETECTION
# ──────────────────────────────────────────────
def http_recon(domain):
    print_section("HTTP Headers & Technology Detection")

    if not REQUESTS_AVAILABLE:
        print_warn("'requests' not installed. Install with: pip install requests")
        return {}

    results = {}
    for scheme in ["https", "http"]:
        url = f"{scheme}://{domain}"
        try:
            resp = requests.get(url, timeout=8, allow_redirects=True,
                                headers={"User-Agent": "Mozilla/5.0 (Recon-Tool/1.0)"})
            print_info("URL", url)
            print_info("Status Code", resp.status_code)
            print_info("Final URL", resp.url)

            headers = resp.headers
            interesting = ["Server", "X-Powered-By", "X-Frame-Options",
                           "Content-Security-Policy", "Strict-Transport-Security",
                           "X-Content-Type-Options", "X-Generator",
                           "CF-Cache-Status", "Via", "X-Cache"]

            print(f"\n  [Headers]")
            for h in interesting:
                if h in headers:
                    print_info(h, headers[h], indent=4)

            # WAF / CDN detection
            detect_waf(headers, resp)

            results["status"] = resp.status_code
            results["server"] = headers.get("Server", "")
            results["powered_by"] = headers.get("X-Powered-By", "")
            results["url"] = resp.url
            break  # stop after first successful scheme
        except requests.exceptions.SSLError:
            print_warn(f"SSL error on {scheme}")
        except requests.exceptions.ConnectionError:
            print_warn(f"Could not connect via {scheme}")
        except Exception as e:
            print_warn(f"{scheme} failed: {e}")

    return results

def detect_waf(headers, resp):
    """Detect common WAFs and CDNs from response headers/cookies."""
    print(f"\n  [WAF / CDN Detection]")
    detected = []

    waf_signatures = {
        "Cloudflare":    ["CF-RAY", "CF-Cache-Status", "__cfduid", "cf-request-id"],
        "AWS CloudFront":["X-Amz-Cf-Id", "X-Amz-Cf-Pop"],
        "Akamai":        ["X-Check-Cacheable", "X-Akamai-Request-ID"],
        "Sucuri":        ["X-Sucuri-ID", "X-Sucuri-Cache"],
        "Incapsula":     ["X-Iinfo", "visid_incap"],
        "F5 BIG-IP":     ["X-WA-Info", "BigIP"],
        "Fastly":        ["X-Served-By", "Fastly-Debug-Digest"],
        "Varnish":       ["X-Varnish", "Via"],
    }

    all_headers_str = " ".join(f"{k}:{v}" for k, v in headers.items())
    cookies_str = " ".join(resp.cookies.keys())

    for waf, sigs in waf_signatures.items():
        for sig in sigs:
            if sig.lower() in all_headers_str.lower() or sig.lower() in cookies_str.lower():
                if waf not in detected:
                    detected.append(waf)
                break

    if detected:
        for d in detected:
            print_info("Detected", f"⚠️  {d}", indent=4)
    else:
        print(f"    [+] No known WAF/CDN signatures detected")

# ──────────────────────────────────────────────
# 5. REVERSE IP / PTR LOOKUP
# ──────────────────────────────────────────────
def reverse_dns(ip):
    print_section("Reverse DNS (PTR) Lookup")
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        print_info("PTR Record", hostname)
        return hostname
    except Exception:
        print_warn("No PTR record found")
        return None

# ──────────────────────────────────────────────
# 6. GEOLOCATION (via free API, no key needed)
# ──────────────────────────────────────────────
def geoip_lookup(ip):
    print_section("IP Geolocation")
    if not REQUESTS_AVAILABLE:
        print_warn("'requests' not installed. Skipping GeoIP.")
        return {}

    try:
        resp = requests.get(f"https://ipapi.co/{ip}/json/", timeout=8)
        data = resp.json()
        fields = ["city", "region", "country_name", "org", "isp", "timezone", "latitude", "longitude"]
        results = {}
        for f in fields:
            if data.get(f):
                print_info(f.replace("_", " ").title(), data[f])
                results[f] = data[f]
        return results
    except Exception as e:
        print_warn(f"GeoIP lookup failed: {e}")
        return {}

# ──────────────────────────────────────────────
# MAIN
# ──────────────────────────────────────────────
def main():
    print(BANNER)

    if len(sys.argv) < 2:
        print("Usage: python3 recon.py <domain> [options]")
        print("\nOptions:")
        print("  --all          Run all checks (default)")
        print("  --dns          DNS resolution only")
        print("  --whois        WHOIS only")
        print("  --ports        Port scan only")
        print("  --http         HTTP headers & WAF detection only")
        print("  --geo          GeoIP only")
        print("  --output FILE  Save results to JSON file")
        print("\nExamples:")
        print("  python3 recon.py example.com")
        print("  python3 recon.py example.com --ports --http")
        print("  python3 recon.py example.com --all --output results.json")
        sys.exit(1)

    domain = sys.argv[1].strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    args = sys.argv[2:]

    run_all   = "--all" in args or not any(a.startswith("--") and a != "--output" for a in args)
    run_dns   = run_all or "--dns"   in args
    run_whois = run_all or "--whois" in args
    run_ports = run_all or "--ports" in args
    run_http  = run_all or "--http"  in args
    run_geo   = run_all or "--geo"   in args

    output_file = None
    if "--output" in args:
        idx = args.index("--output")
        if idx + 1 < len(args):
            output_file = args[idx + 1]

    print(f"  Target : {domain}")
    print(f"  Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"\n  ⚠️  Only scan systems you own or have explicit written permission to test.")

    all_results = {"domain": domain, "timestamp": str(datetime.now())}

    ip = None
    if run_dns:
        dns_results = resolve_domain(domain)
        all_results["dns"] = dns_results
        ip = dns_results.get("ipv4")

    if run_whois:
        all_results["whois"] = whois_lookup(domain)

    if ip:
        if run_geo:
            all_results["geoip"] = geoip_lookup(ip)
        if run_ports:
            all_results["ports"] = port_scan(ip)
        if run_http:
            all_results["http"] = http_recon(domain)
        reverse_dns(ip)
    else:
        print_warn("Skipping IP-based checks (could not resolve domain)")
        if run_http:
            all_results["http"] = http_recon(domain)

    print_section("Scan Complete")
    print(f"  Finished: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    if output_file:
        with open(output_file, "w") as f:
            json.dump(all_results, f, indent=2)
        print_info("Results saved", output_file)

    print()

if __name__ == "__main__":
    main()
