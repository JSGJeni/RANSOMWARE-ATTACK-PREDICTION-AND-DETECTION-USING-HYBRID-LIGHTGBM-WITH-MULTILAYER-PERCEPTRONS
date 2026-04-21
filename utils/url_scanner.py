import socket
import requests
from datetime import datetime
import whois
import os

VT_API_KEY = os.getenv("VT_API_KEY")


# 🌐 IP + COUNTRY
def get_ip_info(domain):
    try:
        ip = socket.gethostbyname(domain)
        res = requests.get(f"http://ip-api.com/json/{ip}").json()
        country = res.get("country", "Unknown")
        return ip, country
    except:
        return "N/A", "Unknown"


# 📅 DOMAIN AGE
def check_domain_age(domain):
    try:
        w = whois.whois(domain)
        creation = w.creation_date

        if isinstance(creation, list):
            creation = creation[0]

        if not creation:
            return 10

        age_days = (datetime.now() - creation).days

        if age_days < 30:
            return 40
        elif age_days < 180:
            return 20
        else:
            return 0
    except:
        return 10


# 🧠 PHISHING SCORE
def phishing_score(url):
    score = 0

    if "@" in url:
        score += 20
    if "-" in url:
        score += 10
    if url.count(".") > 3:
        score += 15
    if len(url) > 60:
        score += 10

    return score


# 🧪 VIRUSTOTAL
def check_virustotal_url(url):
    try:
        if not VT_API_KEY:
            return 0

        headers = {"x-apikey": VT_API_KEY}

        response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=headers,
            data={"url": url}
        )

        if response.status_code != 200:
            return 0

        url_id = response.json()["data"]["id"]

        report = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{url_id}",
            headers=headers
        )

        stats = report.json()["data"]["attributes"]["stats"]

        malicious = stats.get("malicious", 0)

        return malicious * 20
    except:
        return 0


# 🚀 MAIN
def scan_url(url):

    if not url or not url.startswith("http"):
        return {
            "result": "❌ Invalid URL",
            "risk": 0,
            "level": "Low",
            "reasons": []
        }

    score = 0
    reasons = []

    # 🔍 keywords
    keywords = ["login", "verify", "free", "bitcoin", "hack", "bank"]
    if any(k in url.lower() for k in keywords):
        score += 30
        reasons.append("Suspicious keywords")

    # 🔒 https
    if not url.startswith("https"):
        score += 20
        reasons.append("No HTTPS")

    domain = url.split("//")[-1].split("/")[0]

    # 🌍 IP + country
    ip, country = get_ip_info(domain)

    # 📅 domain age
    age_risk = check_domain_age(domain)
    score += age_risk
    if age_risk > 0:
        reasons.append("New/Unknown domain")

    # 🧠 phishing
    p_score = phishing_score(url)
    score += p_score
    if p_score > 0:
        reasons.append("Phishing pattern detected")

    # 🧪 VT
    vt_risk = check_virustotal_url(url)
    score += vt_risk
    if vt_risk > 0:
        reasons.append("Flagged by VirusTotal")

    # 🎯 result
    if score >= 70:
        result = "🚨 Malicious URL"
        level = "High"
    elif score >= 40:
        result = "⚠ Suspicious URL"
        level = "Medium"
    else:
        result = "✅ Safe URL"
        level = "Low"

    confidence = min(100, score + 10)

    return {
        "result": result,
        "risk": score,
        "level": level,
        "reasons": reasons,
        "ip": ip,
        "country": country,
        "confidence": confidence
    }