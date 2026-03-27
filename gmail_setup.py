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
# Replace with your VirusTotal API Key
VT_API_KEY = "a13ce0985d366078ac56849e2e65432e37ef35b1e1c557c8e8728c9d9d58ac70"
# Gmail Permissions: 'modify' allows us to read and mark as read
SCOPES = ['https://www.googleapis.com/auth/gmail.modify']

def get_gmail_service():
    """Handles OAuth2 authentication and returns the Gmail service object."""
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
    """Parses email payload to find all unique URLs in text and HTML parts."""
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
            
            # Recurse if there are sub-parts (common in complex emails)
            if 'parts' in part:
                found.extend(parse_parts(part['parts']))
        return found

    if 'parts' in payload:
        urls = parse_parts(payload['parts'])
    else:
        # Handle simple single-part emails
        body_data = payload.get('body', {}).get('data')
        if body_data:
            decoded = base64.urlsafe_b64decode(body_data).decode('utf-8', errors='ignore')
            urls.extend(re.findall(r'(https?://[^\s<>"]+)', decoded))

    return list(set(urls)) # Remove duplicates

def check_link_reputation(url):
    """Queries VirusTotal API v3 for URL reputation."""
    if not VT_API_KEY or VT_API_KEY == "YOUR_VIRUSTOTAL_API_KEY_HERE":
        return "⚠️ VT API Key Missing"

    # VT v3 requires URL IDs to be base64 encoded without padding
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": VT_API_KEY}
    
    try:
        response = requests.get(api_url, headers=headers)
        if response.status_code == 200:
            stats = response.json()['data']['attributes']['last_analysis_stats']
            malicious = stats.get('malicious', 0)
            if malicious > 0:
                return f"❌ MALICIOUS ({malicious} flags)"
            return "✅ CLEAN"
        elif response.status_code == 404:
            return "❔ UNKNOWN (Not in VT database)"
        else:
            return f"⚠️ API Error ({response.status_code})"
    except Exception as e:
        return f"⚠️ Connection Error: {e}"

def main():
    print("--- Starting Phishing Analysis Pipeline ---")
    service = get_gmail_service()

    # Fetch 5 unread messages
    results = service.users().messages().list(userId='me', q='is:unread', maxResults=5).execute()
    messages = results.get('messages', [])

    if not messages:
        print("No unread messages found.")
        return

    for message in messages:
        msg = service.users().messages().get(userId='me', id=message['id']).execute()
        headers = msg['payload'].get('headers', [])
        subject = next((h['value'] for h in headers if h['name'] == 'Subject'), "No Subject")
        sender = next((h['value'] for h in headers if h['name'] == 'From'), "Unknown Sender")

        print(f"\n[SCANNING] Subject: {subject}")
        print(f"[SENDER]   {sender}")

        links = extract_urls(msg['payload'])
        
        if not links:
            print("  [>] No links found.")
        else:
            print(f"  [>] Found {len(links)} links. Checking reputation...")
            for link in links:
                # VirusTotal Free Tier limit: 4 requests per minute
                # We add a small delay to avoid hitting the rate limit
                status = check_link_reputation(link)
                print(f"      - {link[:50]}... -> {status}")
                time.sleep(15) 

    print("\n--- Scan Complete ---")

if __name__ == '__main__':
    main()