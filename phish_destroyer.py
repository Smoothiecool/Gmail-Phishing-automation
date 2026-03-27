import os.path
import base64
import re
import time
import requests
from bs4 import BeautifulSoup
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

# --- CONFIGURATION ---
VT_API_KEY = "YOUR_VIRUSTOTAL_API_KEY_HERE"
# We need 'modify' scope to delete/trash messages
SCOPES = ['https://www.googleapis.com/auth/gmail.modify']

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

def extract_urls(payload):
    urls = []
    def parse_parts(parts):
        found = []
        for part in parts:
            mimeType = part.get('mimeType')
            body_data = part.get('body', {}).get('data')
            if body_data:
                decoded = base64.urlsafe_b64decode(body_data).decode('utf-8', errors='ignore')
                if mimeType == 'text/plain':
                    found.extend(re.findall(r'(https?://[^\s<>"]+)', decoded))
                elif mimeType == 'text/html':
                    soup = BeautifulSoup(decoded, 'html.parser')
                    for a in soup.find_all('a', href=True):
                        found.append(a['href'])
            if 'parts' in part:
                found.extend(parse_parts(part['parts']))
        return found
    if 'parts' in payload:
        urls = parse_parts(payload['parts'])
    else:
        body_data = payload.get('body', {}).get('data')
        if body_data:
            decoded = base64.urlsafe_b64decode(body_data).decode('utf-8', errors='ignore')
            urls.extend(re.findall(r'(https?://[^\s<>"]+)', decoded))
    return list(set(urls))

def check_link_reputation(url):
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        response = requests.get(api_url, headers=headers)
        if response.status_code == 200:
            stats = response.json()['data']['attributes']['last_analysis_stats']
            return stats.get('malicious', 0)
        return 0
    except:
        return 0

def trash_message(service, msg_id):
    """Moves the specified message to the Trash folder."""
    try:
        service.users().messages().trash(userId='me', id=msg_id).execute()
        print("✅ Message moved to Trash successfully.")
    except Exception as e:
        print(f"❌ Failed to delete message: {e}")

def main():
    print("--- 🛡️ Phishing Link Interceptor Active ---")
    service = get_gmail_service()
    
    # Get 5 most recent unread emails
    results = service.users().messages().list(userId='me', q='is:unread', maxResults=5).execute()
    messages = results.get('messages', [])

    if not messages:
        print("No unread emails to scan.")
        return

    for message in messages:
        msg_id = message['id']
        msg = service.users().messages().get(userId='me', id=msg_id).execute()
        headers = msg['payload'].get('headers', [])
        subject = next((h['value'] for h in headers if h['name'] == 'Subject'), "No Subject")
        
        print(f"\nScanning: '{subject}'")
        links = extract_urls(msg['payload'])
        
        threats_found = []
        for link in links:
            print(f"  Checking: {link[:40]}...", end="\r")
            malicious_count = check_link_reputation(link)
            if malicious_count > 0:
                threats_found.append((link, malicious_count))
            time.sleep(15) # Stay under VT free-tier limits

        if threats_found:
            print(f"\n⚠️  THREAT DETECTED!")
            for link, count in threats_found:
                print(f"  [!] {link} (Flagged by {count} engines)")
            
            # --- THE DECISION GATE ---
            choice = input(f"\nDo you want to DELETE this email? (y/n): ").lower()
            if choice == 'y':
                trash_message(service, msg_id)
            else:
                print("Skipping deletion. Email remains in inbox.")
        else:
            print("  [✓] No threats found.")

    print("\n--- Scan Session Finished ---")

if __name__ == '__main__':
    main()