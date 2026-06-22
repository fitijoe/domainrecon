# DomainRecon 🔍
**OSINT Reconnaissance Tool for Ethical Penetration Testing Education**

> ⚠️ **LEGAL DISCLAIMER:** This tool is for **educational and authorized penetration testing only**.  
> Only scan systems you **own** or have **explicit written permission** to test.  
> Unauthorized scanning is illegal in most jurisdictions.

---

## Features

| Module | What it does |
|--------|-------------|
| 🌐 DNS Resolution | Resolves domain → IPv4/IPv6, A/MX/NS/TXT/CNAME/SOA records |
| 📋 WHOIS Lookup | Registrar, creation/expiry dates, nameservers, registrant info |
| 🔓 Port Scanner | Scans 17 common service ports with banner grabbing |
| 🛡️ WAF/CDN Detection | Detects Cloudflare, AWS CloudFront, Akamai, Sucuri, Incapsula, F5, Fastly, Varnish |
| 🌍 GeoIP Lookup | City, region, country, ISP, org, timezone, lat/lon |
| 🔁 Reverse DNS | PTR record lookup |
| 📄 HTTP Headers | Server, X-Powered-By, security headers, technology fingerprinting |
| 💾 JSON Export | Save full results to a JSON file |

---

## Installation

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/domainrecon.git
cd domainrecon

# Install Python dependencies
pip install -r requirements.txt

# (Linux/macOS) Install whois if needed
sudo apt install whois       # Debian/Ubuntu
brew install whois           # macOS
```

**Requirements:** Python 3.7+

---

## Usage

```bash
# Full scan (all modules)
python3 recon.py example.com

# Specific modules only
python3 recon.py example.com --dns
python3 recon.py example.com --whois
python3 recon.py example.com --ports
python3 recon.py example.com --http
python3 recon.py example.com --geo

# Combine modules
python3 recon.py example.com --ports --http

# Save output to JSON
python3 recon.py example.com --all --output results.json
```

---

## Example Output

```
╔══════════════════════════════════════════════════════════╗
║          DomainRecon - OSINT Recon Tool v1.0            ║
║     For Ethical Penetration Testing Education Only       ║
╚══════════════════════════════════════════════════════════╝

  Target : example.com
  Started: 2024-01-15 10:32:01

=======================================================
  DNS Resolution & IP Lookup
=======================================================
  [+] IPv4 Address: 93.184.216.34
  [+] A Record(s): 93.184.216.34
  [+] MX Record(s): mail.example.com
  [+] NS Record(s): a.iana-servers.net, b.iana-servers.net

=======================================================
  Port Scan (Common Ports)
=======================================================
  [+] Port 80/HTTP: OPEN
  [+] Port 443/HTTPS: OPEN

=======================================================
  HTTP Headers & Technology Detection
=======================================================
  [+] Status Code: 200
  [+] Server: ECS (dcb/7F84)
  [+] X-Cache: HIT

  [WAF / CDN Detection]
    [+] No known WAF/CDN signatures detected
```

---

## Ports Scanned

| Port | Service | Port | Service |
|------|---------|------|---------|
| 21 | FTP | 443 | HTTPS |
| 22 | SSH | 445 | SMB |
| 23 | Telnet | 3306 | MySQL |
| 25 | SMTP | 3389 | RDP |
| 53 | DNS | 5432 | PostgreSQL |
| 80 | HTTP | 6379 | Redis |
| 110 | POP3 | 8080 | HTTP-Alt |
| 143 | IMAP | 27017 | MongoDB |

---

## For Students — Learning Objectives

After using this tool you should understand:
- How DNS resolution works (A, MX, NS, TXT records)
- What WHOIS data reveals about domain ownership
- How to identify open ports and running services
- How WAFs and CDNs mask real infrastructure
- How HTTP headers leak server/technology information
- Why reverse DNS and GeoIP are useful in recon

---

## Extending the Tool

Want to add more features? Ideas for students:
- [ ] Subdomain enumeration (brute-force or via crt.sh)
- [ ] Shodan API integration
- [ ] SSL/TLS certificate inspection
- [ ] robots.txt / sitemap.xml grabbing
- [ ] Email harvesting (theHarvester integration)
- [ ] Nmap wrapper for deeper port scanning

---

## License

MIT License — free to use, modify, and distribute for educational purposes.
