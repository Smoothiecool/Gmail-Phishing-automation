import os.path
import base64
import re
import time
import requests
import hashlib
import csv
from datetime import datetime
from bs4 import BeautifulSoup
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

# --- CONFIGURATION ---
VT_API_KEY = "a13ce0985d366078ac56849e2e65432e37ef35b1e1c557c8e8728c9d9d58ac70"
SCOPES = ['https://www.googleapis.com/auth/gmail.modify']
LOG_FILE = "scan_log.csv"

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

# --- 1. HEADER SPOOFING ANALYSIS ---
def analyze_headers(headers):
    """Checks Authentication-Results for SPF, DKIM, and DMARC failures."""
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

# --- 2. ATTACHMENT SANDBOXING (HASHING) ---
def check_file_hash_vt(file_hash):
    api_url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        response = requests.get(api_url, headers=headers)
        if response.status_code == 200:
            return response.json()['data']['attributes']['last_analysis_stats'].get('malicious', 0)
        return 0
    except:
        return 0

def process_attachments(service, msg_id, payload):
    threats = 0
    parts = payload.get('parts', [])
    for part in parts:
        if part.get('filename'):
            print(f"  [+] Found attachment: {part['filename']}")
            if 'attachmentId' in part['body']:
                att_id = part['body']['attachmentId']
                att_obj = service.users().messages().attachments().get(userId='me', messageId=msg_id, id=att_id).execute()
                file_data = base64.urlsafe_b64decode(att_obj['data'])
                
                # In-memory hashing (no disk write)
                file_hash = hashlib.sha256(file_data).hexdigest()
                print(f"      - SHA256: {file_hash}")
                
                malicious_count = check_file_hash_vt(file_hash)
                if malicious_count > 0:
                    print(f"      - 🚨 MALICIOUS! ({malicious_count} engines flagged)")
                    threats += 1
                else:
                    print("      - ✅ File hash clean.")
                time.sleep(15) 
    return threats

# --- 3. URL EXTRACTION & CHECKING ---
def extract_urls(payload):
    urls = []
    def parse_parts(parts):
        for part in parts:
            mimeType = part.get('mimeType')
            body_data = part.get('body', {}).get('data')
            if body_data:
                decoded = base64.urlsafe_b64decode(body_data).decode('utf-8', errors='ignore')
                if mimeType == 'text/plain':
                    urls.extend(re.findall(r'(https?://[^\s<>"]+)', decoded))
                elif mimeType == 'text/html':
                    soup = BeautifulSoup(decoded, 'html.parser')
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
            
    return list(set(urls))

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

# --- 4. LOGGING ---
def log_result(sender, subject, spoof_status, link_threats, file_threats, action_taken):
    file_exists = os.path.isfile(LOG_FILE)
    with open(LOG_FILE, mode='a', newline='', encoding='utf-8') as file:
        writer = csv.writer(file)
        if not file_exists:
            writer.writerow(["Timestamp", "Sender", "Subject", "Header Status", "Malicious Links", "Malicious Files", "Action Taken"])
        
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        writer.writerow([timestamp, sender, subject, spoof_status, link_threats, file_threats, action_taken])

def main():
    print("--- 🛡️ Lean SOC Pipeline Active ---")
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
        print(f"👤 From: {sender}")
        print("="*50)

        spoof_status = analyze_headers(headers)
        print(f"[HEADERS] {spoof_status}")

        links = extract_urls(msg['payload'])
        
        print("\n[FILES] Checking attachments...")
        file_threats = process_attachments(service, msg_id, msg['payload'])
        if file_threats == 0:
            print("  [>] No attachments found or all clean.")

        print(f"\n[LINKS] Checking {len(links)} links...")
        link_threats = 0
        for link in links:
            malicious_count = check_link_reputation(link)
            if malicious_count > 0:
                print(f"  🚨 MALICIOUS: {link[:50]}... ({malicious_count} engines)")
                link_threats += 1
            time.sleep(15)
        if link_threats == 0:
            print("  [>] No malicious links found.")

        # --- VERDICT & ACTION ---
        is_dangerous = link_threats > 0 or file_threats > 0 or "❌" in spoof_status
        action_taken = "Ignored"

        if is_dangerous:
            print("\n⚠️ SYSTEM VERDICT: HIGH RISK")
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

        log_result(sender, subject, spoof_status, link_threats, file_threats, action_taken)
        print("📝 Log saved to scan_log.csv")

    print("\n--- Pipeline Execution Finished ---")

if __name__ == '__main__':
    main()