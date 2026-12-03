# Phishing URL Inspector & Heuristic Benchmark

A lightweight Python security tool that evaluates URLs for common phishing and malicious infrastructure indicators without rendering untrusted pages in a browser.

## Detection Heuristics
1. **IP-Based Hostnames:** Flags raw IPv4 addresses used in place of registered domain names.
2. **Subdomain Nesting:** Detects excessive dot depth (`>= 3` dots) commonly used to spoof trusted brands.
3. **SSL/TLS Certificate Age:** Queries port `443` directly via Python's `ssl` socket wrapper to flag newly issued certificates (`< 30 days`).
4. **Redirect Chain Analysis:** Uses non-executing HTTP `HEAD` requests to trace multi-hop redirect obfuscation.

## Empirical Evaluation
Benchmarked across 30 URLs (15 malicious URL patterns and 15 top benign domains) using a detection threshold of `>= 1` triggered heuristic:

| Metric | Result | Rate |
| :--- | :--- | :--- |
| **True Positives (Malicious Caught)** | 15 / 15 | 100.0% Recall |
| **False Negatives (Malicious Missed)** | 0 / 15 | 0.0% |
| **True Negatives (Benign Cleared)** | 9 / 15 | 60.0% Specificity |
| **False Positives (Benign Flagged)** | 6 / 15 | 40.0% FPR |
| **Overall Accuracy** | **24 / 30** | **80.00%** |

## Key Research Observations (False Positive Analysis)
While the heuristic rule set achieved **100% recall** on the malicious sample, it produced a **40% false positive rate** on high-traffic benign domains due to two operational factors:
1. **Automated TLS Rotation:** Major providers (e.g., Google, Cloudflare) frequently rotate SSL certificates on 30-to-90-day cycles, triggering the `< 30 days` certificate age rule.
2. **HTTP `HEAD` Bot Mitigation:** Enterprise platforms frequently block or redirect automated `HEAD` requests, triggering conservative connection/redirect warnings.

### Future Work
- Integrate **WHOIS domain registration age** alongside SSL certificate age to distinguish newly registered phishing domains from established domains with rotated certificates.
- Add **Certificate Authority (CA) reputation** and **lexical entropy** scoring to lower the false positive rate.

## Usage
```bash
pip install requests
python phish_detector.py
python benchmark.py
```
