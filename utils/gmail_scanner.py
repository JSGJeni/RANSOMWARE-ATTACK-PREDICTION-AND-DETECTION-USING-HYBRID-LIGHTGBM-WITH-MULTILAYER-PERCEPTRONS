import base64
from googleapiclient.discovery import build
from google_auth_oauthlib.flow import InstalledAppFlow

SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']


def get_gmail_service():
    flow = InstalledAppFlow.from_client_secrets_file(
        'credentials.json', SCOPES)

    creds = flow.run_local_server(port=0)

    service = build('gmail', 'v1', credentials=creds)
    return service


# 🔥 THIS IS THE MISSING FUNCTION
def scan_emails():

    service = get_gmail_service()

    results = service.users().messages().list(
        userId='me', maxResults=5).execute()

    messages = results.get('messages', [])

    emails = []

    for msg in messages:
        txt = service.users().messages().get(
            userId='me', id=msg['id']).execute()

        payload = txt['payload']
        parts = payload.get('parts', [])

        body = ""

        if parts:
            for part in parts:
                if part['mimeType'] == 'text/plain':
                    data = part['body'].get('data')
                    if data:
                        body += base64.urlsafe_b64decode(data).decode()
        else:
            data = payload['body'].get('data')
            if data:
                body = base64.urlsafe_b64decode(data).decode()

        emails.append({
            "content": body[:500]
        })

    return emails