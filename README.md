# Gmail Phishing automation

# 🛡️ Enterprise Email Threat Analyzer (Automated SOC Pipeline)

An automated, Python-based Blue Team pipeline designed to ingest, analyze, and respond to email-based threats. This tool acts as an automated Tier 1 SOC analyst, specifically optimized to detect Business Email Compromise (BEC), zero-day phishing domains, and financial credential harvesting.

## 🚀 Overview

Modern Security Operations Centers (SOCs) face massive alert fatigue. This project automates the initial triage of suspicious emails by extracting artifacts, querying threat intelligence feeds, and executing heuristic analysis. It handles malware safely via in-memory hashing and alerts analysts via ChatOps (Discord) when high-confidence threats are detected.

## ✨ Key Features

* **Header Spoofing Analysis:** Parses `Authentication-Results` to detect SPF, DKIM, and DMARC verification failures.
* **Financial IoC Extraction:** Uses specialized Regex to hunt for Bitcoin (BTC), Ethereum (ETH), and IBAN routing numbers hidden in plain text or HTML bodies, flagging potential BEC attacks.
* **Zero-Day Domain Heuristics:** Integrates `python-whois` to calculate domain age, flagging newly registered domains (under 30 days old) that bypass standard threat intelligence feeds.
* **Safe Attachment Sandboxing:** Extracts file attachments and computes SHA-256 hashes **strictly in-memory** (preventing accidental disk execution), then checks the hashes against VirusTotal.
* **Automated Threat Intelligence:** Queries the VirusTotal v3 API for URL and file hash reputation.
* **ChatOps Integration:** Pushes critical alerts to a Discord Webhook, tagging analysts with structured JSON payloads containing the extracted IoCs and threat scores.
* **Audit Trail Logging:** Automatically generates an enterprise-formatted `scan_log.csv` tracking timestamps, senders, threat metrics, and automated actions taken.

## 🛠️ Architecture & Workflow

1. **Ingestion:** Authenticates with the Gmail API via OAuth2 and fetches unread messages.
2. **Deconstruction:** Separates email headers, plain text, HTML (via BeautifulSoup), and attachments.
3. **Enrichment:** - Hashes attachments and checks VT.
   - Extracts URLs, checks domain registration age, and queries VT.
   - Scans text for Financial IoCs.
4. **Verdict & Response:** Evaluates the combined risk score. If deemed malicious or a high-confidence BEC, it fires a Discord Webhook and prompts the user for automated deletion (moving to Trash).

## ⚙️ Prerequisites

* Python 3.8+
* A Google Cloud Console project with the **Gmail API** enabled and a `credentials.json` file (Desktop App type).
* A free [VirusTotal API Key](https://www.virustotal.com/).
* A Discord Webhook URL (for alerting).

### Required Libraries
```bash
pip install google-api-python-client google-auth-httplib2 google-auth-oauthlib beautifulsoup4 requests python-whois