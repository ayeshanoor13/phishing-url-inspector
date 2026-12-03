import csv
import io
import zipfile
import requests
from urllib.parse import urlparse
from phish_detector import (
    check_ip_in_url,
    check_excessive_subdomains,
    check_ssl_certificate_age,
    check_redirects,
)

# Curated fallback samples (for offline/firewall-restricted environments)
FALLBACK_PHISHING = [
    "http://192.168.1",
    "http://security-alert-update.xyz",
    "http://id-locked-verify.top",
    "http://45.33.32",
    "http://user-confirmation-check.info",
    "http://billing-issue-resolve.club",
    "http://103.21.244",
    "http://payment-declined-update.site",
    "http://wallet-security-check.online",
    "http://session-expired-relogin.work",
    "http://185.199.108",
    "http://account-suspended-appeal.xyz",
    "http://password-reset-required.cc",
    "http://91.198.174",
    "http://device-verification-code.live",
]

FALLBACK_BENIGN = [
    "https://google.com",
    "https://github.com",
    "https://wikipedia.org",
    "https://microsoft.com",
    "https://apple.com",
    "https://stackoverflow.com",
    "https://python.org",
    "https://cloudflare.com",
    "https://mozilla.org",
    "https://mit.edu",
    "https://stanford.edu",
    "https://nytimes.com",
    "https://bbc.com",
    "https://linkedin.com",
    "https://reddit.com",
]


def score_url(url: str, live_network: bool = True) -> int:
    """Returns risk score (0-4)."""
    try:
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        domain = urlparse(url).netloc
        if not domain or "." not in domain:
            return 0

        score = 0
        if check_ip_in_url(domain)[0]:
            score += 1
        if check_excessive_subdomains(domain)[0]:
            score += 1
        if live_network:
            if check_ssl_certificate_age(domain)[0]:
                score += 1
            if check_redirects(url)[0]:
                score += 1
        return score
    except Exception:
        return 0


def fetch_datasets(sample_size: int = 25):
    phish_urls = []
    benign_urls = []

    # 1. Try URLhaus live phishing feed
    try:
        print("📥 Fetching live phishing feed from URLhaus (abuse.ch)...")
        resp = requests.get("https://abuse.ch", timeout=10)
        if resp.status_code == 200:
            phish_urls = [
                line.strip()
                for line in resp.text.splitlines()
                if line.strip().startswith(("http://", "https://"))
            ][:sample_size]
    except Exception as e:
        print(f"   ⚠️ Live feed unreachable ({type(e).__name__}), using curated phishing sample.")

    if not phish_urls:
        phish_urls = FALLBACK_PHISHING

    # 2. Try Tranco Top 1M benign list
    try:
        print("📥 Fetching benign domains from Tranco Top 1M...")
        tranco_resp = requests.get("https://tranco-list.eu", timeout=15)
        if tranco_resp.status_code == 200:
            with zipfile.ZipFile(io.BytesIO(tranco_resp.content)) as zf:
                csv_name = zf.namelist()[0]
                with zf.open(csv_name) as f:
                    reader = csv.reader(io.TextIOWrapper(f, encoding="utf-8"))
                    benign_urls = [
                        f"https://{row[1].strip()}" for _, row in zip(range(sample_size), reader)
                    ]
    except Exception as e:
        print(f"   ⚠️ Tranco unreachable ({type(e).__name__}), using curated benign sample.")

    if not benign_urls:
        benign_urls = FALLBACK_BENIGN

    print(f"   Ready: {len(phish_urls)} Phishing URLs | {len(benign_urls)} Benign URLs\n")
    return phish_urls, benign_urls


def run_experiment():
    phish_urls, benign_urls = fetch_datasets(sample_size=25)
    threshold = 1  # Flag as phishing if >= 1 red flag triggers

    tp = 0
    for i, u in enumerate(phish_urls, 1):
        print(f"Scanning Phishing [{i}/{len(phish_urls)}]...", end="\r")
        if score_url(u, live_network=True) >= threshold:
            tp += 1
    fn = len(phish_urls) - tp

    fp = 0
    for i, u in enumerate(benign_urls, 1):
        print(f"Scanning Benign   [{i}/{len(benign_urls)}]...", end="\r")
        if score_url(u, live_network=True) >= threshold:
            fp += 1
    tn = len(benign_urls) - fp

    total = len(phish_urls) + len(benign_urls)
    accuracy = ((tp + tn) / total) * 100

    print("\n\n📊 === EMPIRICAL EVALUATION RESULTS ===")
    print(f"Dataset Size      : {total} URLs ({len(phish_urls)} Phishing, {len(benign_urls)} Benign)")
    print(f"True Positives    : {tp}/{len(phish_urls)} (Phishing correctly caught)")
    print(f"False Negatives   : {fn}/{len(phish_urls)} (Phishing missed)")
    print(f"True Negatives    : {tn}/{len(benign_urls)} (Safe sites cleared)")
    print(f"False Positives   : {fp}/{len(benign_urls)} (Safe sites wrongly flagged)")
    print(f"Overall Accuracy  : {accuracy:.2f}%\n")


if __name__ == "__main__":
    run_experiment()
