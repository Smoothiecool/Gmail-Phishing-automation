import os.path
import base64
import re
import time
import requests
import hashlib
import csv
import whois
from urllib.parse import urlparse
from datetime import datetime
from bs4 import BeautifulSoup
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

# --- CONFIGURATION ---
VT_API_KEY = "a13ce0985d366078ac56849e2e65432e37ef35b1e1c557c8e8728c9d9d58ac70"
DISCORD_WEBHOOK_URL = "https://discordapp.com/api/webhooks/1487021360772288613/ksfJPysZ17ZAtWsr-AvTKcNcL8t3OKt2wXaRQCXgOP64JKAYfvs3f2aJjjkerpM_0OqK"
DISCORD_USER_ID = "1056109189732257812" # e.g., 123456789012345678
SCOPES = ['https://www.googleapis.com/auth/gmail.modify']
LOG_FILE = "enterprise_scan_log.csv"

# --- REGEX PATTERNS FOR FINANCIAL IOCS ---
BTC_REGEX = r'\b([13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-zA-HJ-NP-Z0-9]{39,59})\b'
ETH_REGEX = r'\b0x[a-fA-F0-9]{40}\b'
IBAN_REGEX = r'\b[A-Z]{2}[0-9]{2}(?:[ ]?[0-9a-zA-Z]{4}){3,7}\b'

def get_gmail_service():
    creds = None
    if os.path.exists('token.json'):
        creds = Credentials.from_authorized_user_file('token.json', SCOPES)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            flow = InstalledAppFlow.from_client_secrets_file('credentials.json', SCOPES)
            creds = flow.run_local_server(port=0)
        with open('token.json', 'w') as token:
            token.write(creds.to_json())
    return build('gmail', 'v1', credentials=creds)

def analyze_headers(headers):
    auth_results = next((h['value'] for h in headers if h['name'].lower() == 'authentication-results'), "")
    if not auth_results:
        return "⚠️ No Auth Headers"
    
    failures = []
    if 'spf=fail' in auth_results.lower() or 'spf=softfail' in auth_results.lower():
        failures.append("SPF")
    if 'dkim=fail' in auth_results.lower():
        failures.append("DKIM")
    if 'dmarc=fail' in auth_results.lower():
        failures.append("DMARC")
        
    if failures:
        return f"❌ Spoofed! Failed: {', '.join(failures)}"
    return "✅ Auth Passed"

def extract_urls_and_iocs(payload):
    urls = []
    iocs = {"BTC": [], "ETH": [], "IBAN": []}
    
    def parse_parts(parts):
        for part in parts:
            mimeType = part.get('mimeType')
            body_data = part.get('body', {}).get('data')
            if body_data:
                decoded = base64.urlsafe_b64decode(body_data).decode('utf-8', errors='ignore')
                
                # Scan for Financial IoCs in plain text
                if mimeType == 'text/plain':
                    iocs["BTC"].extend(re.findall(BTC_REGEX, decoded))
                    iocs["ETH"].extend(re.findall(ETH_REGEX, decoded))
                    iocs["IBAN"].extend(re.findall(IBAN_REGEX, decoded))
                    urls.extend(re.findall(r'(https?://[^\s<>"]+)', decoded))
                
                elif mimeType == 'text/html':
                    soup = BeautifulSoup(decoded, 'html.parser')
                    text_only = soup.get_text()
                    iocs["BTC"].extend(re.findall(BTC_REGEX, text_only))
                    iocs["ETH"].extend(re.findall(ETH_REGEX, text_only))
                    iocs["IBAN"].extend(re.findall(IBAN_REGEX, text_only))
                    
                    for a in soup.find_all('a', href=True):
                        urls.append(a['href'])
            if 'parts' in part:
                parse_parts(part['parts'])
                
    if 'parts' in payload:
        parse_parts(payload['parts'])
    else:
        body_data = payload.get('body', {}).get('data')
        if body_data:
            decoded = base64.urlsafe_b64decode(body_data).decode('utf-8', errors='ignore')
            urls.extend(re.findall(r'(https?://[^\s<>"]+)', decoded))
            iocs["BTC"].extend(re.findall(BTC_REGEX, decoded))
            
    # Clean up duplicates
    urls = list(set(urls))
    iocs = {k: list(set(v)) for k, v in iocs.items() if v}
    return urls, iocs

def check_domain_age(url):
    """Zero-Day Heuristic: Checks if a domain was registered very recently."""
    try:
        domain = urlparse(url).netloc
        # Ignore IP addresses and common localhosts
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", domain) or domain == "localhost":
            return -1 
            
        w = whois.whois(domain)
        creation_date = w.creation_date
        
        if not creation_date:
            return -1
            
        # Whois sometimes returns a list of dates
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
            
        age_days = (datetime.now() - creation_date).days
        return age_days
    except Exception:
        return -1 # Whois failed or blocked

def check_link_reputation(url):
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    try:
        response = requests.get(api_url, headers={"x-apikey": VT_API_KEY})
        if response.status_code == 200:
            return response.json()['data']['attributes']['last_analysis_stats'].get('malicious', 0)
        return 0
    except:
        return 0

def send_discord_alert(sender, subject, iocs, suspicious_links, spoof_status):
    """Sends a formatted JSON payload to a Discord Webhook."""
    if not DISCORD_WEBHOOK_URL or DISCORD_WEBHOOK_URL == "YOUR_DISCORD_WEBHOOK_URL_HERE":
        return

    ioc_str = "\n".join([f"**{k}:** {', '.join(v)}" for k, v in iocs.items()]) if iocs else "None detected."
    links_str = "\n".join(suspicious_links) if suspicious_links else "No malicious links."

    payload = {
        "content": f"<@{DISCORD_USER_ID}> 🚨 **CRITICAL SOC ALERT** 🚨",
        "embeds": [
            {
                "title": f"Threat Detected: {subject}",
                "color": 16711680, # Red
                "fields": [
                    {"name": "Sender", "value": sender, "inline": False},
                    {"name": "Header Status", "value": spoof_status, "inline": False},
                    {"name": "Financial IoCs Extracted", "value": ioc_str, "inline": False},
                    {"name": "Malicious/Zero-Day Links", "value": links_str, "inline": False}
                ],
                "footer": {"text": "Automated Blue Team Pipeline"}
            }
        ]
    }
    requests.post(DISCORD_WEBHOOK_URL, json=payload)

def log_result(sender, subject, spoof_status, risk_level, action_taken):
    file_exists = os.path.isfile(LOG_FILE)
    with open(LOG_FILE, mode='a', newline='', encoding='utf-8') as file:
        writer = csv.writer(file)
        if not file_exists:
            writer.writerow(["Timestamp", "Sender", "Subject", "Header Status", "Risk Level", "Action Taken"])
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        writer.writerow([timestamp, sender, subject, spoof_status, risk_level, action_taken])

def main():
    print("--- 🛡️ Enterprise SOC Pipeline Active ---")
    service = get_gmail_service()
    
    results = service.users().messages().list(userId='me', q='is:unread', maxResults=3).execute()
    messages = results.get('messages', [])

    if not messages:
        print("No unread emails to scan.")
        return

    for message in messages:
        msg_id = message['id']
        msg = service.users().messages().get(userId='me', id=msg_id).execute()
        headers = msg['payload'].get('headers', [])
        
        subject = next((h['value'] for h in headers if h['name'] == 'Subject'), "No Subject")
        sender = next((h['value'] for h in headers if h['name'] == 'From'), "Unknown Sender")
        
        print(f"\n" + "="*50)
        print(f"📧 Scanning: '{subject}'")
        print("="*50)

        spoof_status = analyze_headers(headers)
        print(f"[HEADERS] {spoof_status}")

        links, iocs = extract_urls_and_iocs(msg['payload'])
        
        if iocs:
            print(f"\n[FINANCIAL IoCs] 🚨 Wallets/Accounts Detected!")
            for curr, values in iocs.items():
                print(f"  - {curr}: {values}")

        print(f"\n[LINKS] Checking {len(links)} links (Reputation & Domain Age)...")
        suspicious_links = []
        for link in links:
            # 1. Check Domain Age (Zero-Day Phishing Heuristic)
            age = check_domain_age(link)
            age_warning = f" (⚠️ NEW DOMAIN: {age} days old)" if 0 <= age < 30 else ""
            
            # 2. Check VT Reputation
            malicious_count = check_link_reputation(link)
            
            if malicious_count > 0 or (0 <= age < 30):
                alert_text = f"{link} - VT Flags: {malicious_count}{age_warning}"
                print(f"  🚨 SUSPICIOUS: {alert_text}")
                suspicious_links.append(alert_text)
            
            time.sleep(15) # VT API rate limit

        # --- HIGH CONFIDENCE BEC HEURISTIC ---
        is_bec = iocs and "❌" in spoof_status
        is_dangerous = len(suspicious_links) > 0 or is_bec
        action_taken = "Ignored"
        risk_level = "High" if is_dangerous else "Low"

        if is_dangerous:
            if is_bec:
                print("\n⚠️ SYSTEM VERDICT: HIGH CONFIDENCE BUSINESS EMAIL COMPROMISE (BEC)")
            else:
                print("\n⚠️ SYSTEM VERDICT: MALICIOUS LINKS/DOMAINS DETECTED")
            
            # Send Discord Alert!
            send_discord_alert(sender, subject, iocs, suspicious_links, spoof_status)
            print("📲 Discord Webhook Alert Sent to @Smruti")

            choice = input(f"Move to Trash? (y/n): ").lower()
            if choice == 'y':
                service.users().messages().trash(userId='me', id=msg_id).execute()
                print("✅ Message trashed.")
                action_taken = "Trashed"
            else:
                action_taken = "User Skipped"
        else:
            print("\n✅ SYSTEM VERDICT: CLEAN")
            action_taken = "Passed"

        log_result(sender, subject, spoof_status, risk_level, action_taken)

    print("\n--- Pipeline Execution Finished ---")

if __name__ == '__main__':
    main()