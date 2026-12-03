import re
import ssl
import socket
import requests
from datetime import datetime, timezone
from urllib.parse import urlparse


def check_ip_in_url(domain: str) -> tuple[bool, str]:
    """Check 1: Detects if the URL uses a raw IPv4 address instead of a domain name."""
    ipv4_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"
    # Remove port number if present (e.g., 192.168.1.1:8080)
    clean_domain = domain.split(":")[0]
    if re.match(ipv4_pattern, clean_domain):
        return True, f"Uses raw IP address ({clean_domain})"
    return False, "Standard domain name used"


def check_excessive_subdomains(domain: str) -> tuple[bool, str]:
    """Check 2: Counts dots in the hostname to catch deceptive subdomain nesting."""
    clean_domain = domain.split(":")[0]
    # Remove 'www.' so normal sites aren't penalized
    if clean_domain.startswith("www."):
        clean_domain = clean_domain[4:]

    dot_count = clean_domain.count(".")
    if dot_count >= 3:
        return True, f"High subdomain depth ({dot_count} dots found)"
    return False, f"Normal subdomain depth ({dot_count} dot(s))"


def check_ssl_certificate_age(domain: str) -> tuple[bool, str]:
    """Check 3: Connects via TLS to check when the SSL certificate was issued."""
    clean_domain = domain.split(":")[0]
    context = ssl.create_default_context()
    try:
        with socket.create_connection((clean_domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=clean_domain) as ssock:
                cert = ssock.getpeercert()
                issued_str = cert.get("notBefore")
                if not issued_str:
                    return True, "Could not verify SSL issue date"

                # Parse SSL timestamp format: 'Nov 10 00:00:00 2026 GMT'
                issued_date = datetime.strptime(issued_str, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc
                )
                age_days = (datetime.now(timezone.utc) - issued_date).days

                if age_days < 30:
                    return True, f"Newly issued SSL certificate ({age_days} days old)"
                return False, f"SSL certificate is {age_days} days old"
    except Exception as e:
        return True, f"No valid HTTPS/SSL connection ({type(e).__name__})"


def check_redirects(url: str) -> tuple[bool, str]:
    """Check 4: Follows HTTP HEAD requests to detect hidden redirect chains."""
    try:
        response = requests.head(url, allow_redirects=True, timeout=6)
        hops = len(response.history)
        final_url = response.url

        if hops >= 2:
            return True, f"Multiple redirects ({hops} hops) -> Final: {final_url}"
        elif hops == 1:
            return False, f"1 redirect -> Final: {final_url}"
        return False, "No redirects detected"
    except requests.RequestException as e:
        return True, f"Connection failed during redirect check ({type(e).__name__})"


def analyze_url(url: str):
    # Ensure URL has a scheme so urlparse works properly
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.netloc

    if not domain:
        print("❌ Invalid URL format. Please include a valid domain.")
        return

    print(f"\n🔍 Analyzing: {url}")
    print("-" * 60)

    checks = [
        ("IP-Based URL", check_ip_in_url(domain)),
        ("Subdomain Depth", check_excessive_subdomains(domain)),
        ("SSL Certificate Age", check_ssl_certificate_age(domain)),
        ("Redirect Chain", check_redirects(url)),
    ]

    risk_score = 0
    for name, (is_suspicious, message) in checks:
        status = "⚠️  WARN" if is_suspicious else "✅ PASS"
        if is_suspicious:
            risk_score += 1
        print(f"{status} | {name:<20}: {message}")

    print("-" * 60)
    if risk_score == 0:
        verdict = "🟢 LOW RISK"
    elif risk_score == 1:
        verdict = "🟡 MEDIUM RISK"
    else:
        verdict = "🔴 HIGH RISK (Likely Phishing)"

    print(f"Overall Verdict: {verdict} ({risk_score}/4 red flags triggered)\n")


if __name__ == "__main__":
    print("=== Phishing URL Inspector ===")
    target_url = input("Enter a URL to inspect (e.g., https://github.com): ").strip()
    analyze_url(target_url)
