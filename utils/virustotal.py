import requests
import time

API_KEY = "YOUR_API_KEY_HERE"   # 🔐 move this to .env later

BASE_URL = "https://www.virustotal.com/api/v3"


# ======================================
# 🔹 SAFE REQUEST (WITH TIMEOUT)
# ======================================
def safe_request(url, headers, method="GET", files=None):
    try:
        if method == "GET":
            res = requests.get(url, headers=headers, timeout=5)
        else:
            res = requests.post(url, headers=headers, files=files, timeout=10)

        return res
    except requests.exceptions.Timeout:
        print("⏱ VT Timeout")
        return None
    except Exception as e:
        print("❌ VT Request Error:", e)
        return None


# ======================================
# 🔹 GET REPORT USING HASH (FAST)
# ======================================
def get_report(file_hash):
    url = f"{BASE_URL}/files/{file_hash}"
    headers = {"x-apikey": API_KEY}

    res = safe_request(url, headers)

    if res is None:
        return {"status": "timeout"}

    if res.status_code == 200:
        data = res.json()["data"]["attributes"]["last_analysis_stats"]

        return {
            "status": "ok",
            "malicious": data.get("malicious", 0),
            "suspicious": data.get("suspicious", 0),
            "harmless": data.get("harmless", 0),
        }

    elif res.status_code == 404:
        return {"status": "not_found"}

    return {"status": "error"}


# ======================================
# 🔹 UPLOAD FILE (OPTIONAL - SLOW)
# ======================================
def upload_file(file_path):
    url = f"{BASE_URL}/files"
    headers = {"x-apikey": API_KEY}

    try:
        with open(file_path, "rb") as f:
            files = {"file": (file_path, f)}
            res = safe_request(url, headers, method="POST", files=files)

        if res and res.status_code == 200:
            return res.json()["data"]["id"]

    except Exception as e:
        print("❌ Upload error:", e)

    return None


# ======================================
# 🔹 GET ANALYSIS RESULT (LIMITED WAIT)
# ======================================
def get_analysis(analysis_id):
    url = f"{BASE_URL}/analyses/{analysis_id}"
    headers = {"x-apikey": API_KEY}

    for _ in range(3):  # 🔥 reduced wait (FAST)
        res = safe_request(url, headers)

        if res and res.status_code == 200:
            data = res.json()["data"]["attributes"]

            if data["status"] == "completed":
                stats = data["stats"]

                return {
                    "status": "ok",
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                }

        time.sleep(2)

    return {"status": "timeout"}


# ======================================
# 🔥 MAIN FUNCTION (FAST MODE)
# ======================================
def check_virustotal(file_hash, file_path=None):

    if not API_KEY or API_KEY == "YOUR_API_KEY":
        return "⚠️ No API Key"

    # 🔹 STEP 1: HASH CHECK (FAST)
    report = get_report(file_hash)

    if report["status"] == "ok":
        return format_result(report)

    # 🔥 IMPORTANT: SKIP UPLOAD FOR SPEED
    # (UPLOAD = VERY SLOW → 10-30 sec delay)

    return "⚡ Not Found (Fast Mode)"


# ======================================
# 🔹 FORMAT OUTPUT
# ======================================
def format_result(data):
    return f"M:{data['malicious']} | S:{data['suspicious']} | Safe:{data['harmless']}"