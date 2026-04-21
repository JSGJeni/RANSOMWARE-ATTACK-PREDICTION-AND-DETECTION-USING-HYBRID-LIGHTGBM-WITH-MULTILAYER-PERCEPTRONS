import requests

API_KEY = "YOUR_API_KEY"

def check_ip(ip):
    url = f"https://api.abuseipdb.com/api/v2/check"

    headers = {
        "Key": API_KEY,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }

    res = requests.get(url, headers=headers, params=params)

    if res.status_code == 200:
        data = res.json()["data"]
        return data["abuseConfidenceScore"]

    return 0