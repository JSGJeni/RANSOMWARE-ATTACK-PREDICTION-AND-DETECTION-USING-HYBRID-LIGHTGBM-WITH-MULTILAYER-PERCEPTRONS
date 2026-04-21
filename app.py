from flask import Flask, render_template, request, jsonify, send_from_directory
from flask_socketio import SocketIO
from flask import send_file   
from werkzeug.utils import secure_filename
import os
import shutil
import threading
from flask import redirect
from dotenv import load_dotenv
from concurrent.futures import ThreadPoolExecutor
import logging
logging.getLogger('werkzeug').setLevel(logging.WARNING)

# 🔹 Load env
load_dotenv()

# 🔹 Utils
from utils.feature_extraction import extract_features
from utils.model_loader import predict
from utils.hash_utils import get_file_hash
from utils.virustotal import check_virustotal
from utils.database import init_db, insert_result, get_history, get_stats
from utils.graph import generate_graph
from utils.report_generator import generate_report
from utils.threat_db import is_known_malicious
from utils.analytics import generate_stats
from utils.sandbox import run_sandbox
from utils.behavior_detector import BehaviorDetector
from utils.usb_monitor import detect_usb
from utils.gmail_scanner import scan_emails

# 🔥 NEW
from utils.url_scanner import scan_url
from utils.process_monitor import check_processes


# 🔐 AUTH
from auth.auth import auth_bp
from flask_jwt_extended import JWTManager


# ======================================
# 🔥 INIT
# ======================================
app = Flask(__name__)
app.secret_key = "super-secret-key"

socketio = SocketIO(app, async_mode="threading", cors_allowed_origins="*")

app.config["JWT_SECRET_KEY"] = "super-secret-key"
jwt = JWTManager(app)

app.register_blueprint(auth_bp)

UPLOAD_FOLDER = "uploads"
QUARANTINE_FOLDER = "quarantine"

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(QUARANTINE_FOLDER, exist_ok=True)
os.makedirs("reports", exist_ok=True)

init_db()

ALLOWED_EXTENSIONS = {"txt", "exe", "pdf", "docx", "jpg", "png"}

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


# ======================================
# 🔥 GLOBAL TRACKING
# ======================================
scan_status = {
    "total": 0,
    "scanned": 0,
    "threats": 0,
    "safe": 0
}

scanned_hashes = set()
behavior = BehaviorDetector()

# ======================================
# 🔥 THREAD POOL
# ======================================
executor = ThreadPoolExecutor(max_workers=4)

# ======================================
# 🔥 PDF DOWNLOAD
# ======================================
@app.route("/reports/<path:filename>")
def download_report(filename):

    file_path = os.path.join("reports", filename)

    print("📥 Download request:", file_path)

    # 🔥 check file exists
    if not os.path.exists(file_path):
        return f"❌ File not found: {file_path}"

    # 🔥 send file
    return send_file(file_path, as_attachment=True)

# ======================================
# 🚀 MAIN SCAN ENGINE (FIXED)
# ======================================
def scan_file(filepath, filename):
    try:
        print(f"🔍 Scanning: {filename}")

        if not os.path.exists(filepath):
            return

        # 🔥 DEFAULT VT (IMPORTANT FIX)
        vt = "N/A"

        # 🔍 ML Prediction
        features = extract_features(filepath)
        result, risk, level = predict(features)

        file_hash = get_file_hash(filepath)

        # 🔁 Duplicate skip
        if file_hash in scanned_hashes:
            return
        scanned_hashes.add(file_hash)

        # 🔥 Threat DB
        if is_known_malicious(file_hash):
            risk = max(risk, 95)

        # 🔥 Behavior
        behavior.record_event()
        behavior_result = behavior.is_ransomware_behavior()

        if behavior_result == "Ransomware":
            risk = max(risk, 90)
        elif behavior_result == "Suspicious":
            risk = max(risk, 65)

        # 🔥 Sandbox
        try:
            if run_sandbox(filepath) == "Suspicious":
                risk = max(risk, 70)
        except Exception as e:
            print("Sandbox error:", e)

        # 🔥 FINAL DECISION
        if risk >= 95:
            result, level = "Ransomware", "High"
        elif risk >= 70:
            result, level = "Suspicious", "Medium"
        else:
            result, level = "Safe", "Low"

        # 🔥 VirusTotal (SAFE FIX)
        try:
            vt = check_virustotal(file_hash, filepath)
        except Exception as e:
            print("VT error:", e)

        # 💾 Save
        insert_result(filename, result, risk, level, file_hash, vt)

        # 📊 Update stats
        scan_status["scanned"] += 1
        if result == "Ransomware":
            scan_status["threats"] += 1
        else:
            scan_status["safe"] += 1

       

        # 📈 Graph + Report
        history = get_history()
        generate_graph(history)
        generate_report(filename, result, risk, file_hash)

        print(f"✅ Done: {filename} → {result} ({risk}%)")

        # 🔴 LIVE UPDATE
        socketio.emit("new_scan", {
            "file": filename,
            "result": result,
            "risk": risk,
            "level": level,
            "hash": file_hash,
            "vt": vt,
            "scanned": scan_status["scanned"],
            "total": scan_status["total"],
            "threats": scan_status["threats"],
            "safe": scan_status["safe"]
        })

    except Exception as e:
        print("❌ ERROR:", e)


# ======================================
# 📂 FOLDER UPLOAD
# ======================================
@app.route("/upload_folder", methods=["POST"])
def upload_folder():
    files = request.files.getlist("files")

    if not files:
        return "❌ No files uploaded"

    scan_status.update({
        "total": len(files),
        "scanned": 0,
        "threats": 0,
        "safe": 0
    })
    scanned_hashes.clear()

    for file in files:
        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            path = os.path.join(UPLOAD_FOLDER, filename)
            file.save(path)

            executor.submit(scan_file, path, filename)

    return render_template(
        "result.html",
        name="Folder Scan",
        result="Scanning Started 🚀",
        risk=0,
        level=f"{len(files)} files processing...",
        file_hash="Multiple Files",
        vt="Running..."
    )


# ======================================
# 🌐 URL SCAN

@app.route("/scan_url", methods=["GET", "POST"])
def scan_url_route():

    if request.method == "GET":
        return redirect("/")

    url = request.form.get("url")

    if not url:
        return "❌ No URL provided"

    data = scan_url(url)

    safe_url = url.replace("http://", "").replace("https://", "").replace("/", "_")

    report_file = generate_report(
        safe_url,
        data["result"],
        data["risk"],
        "N/A",
        extra={
            "IP": data["ip"],
            "Country": data["country"],
            "Confidence": f"{data['confidence']}%",
            "Reasons": ", ".join(data["reasons"])
        }
    )

    return render_template(
        "result.html",
        name=url,
        result=data["result"],
        risk=data["risk"],
        level=data["level"],
        reasons=data["reasons"],
        ip=data["ip"],
        country=data["country"],
        confidence=data["confidence"],
        report=report_file
    )

# 📧 EMAIL SCAN (GMAIL API)
# ======================================
@app.route("/scan_email")
def scan_email_route():

    try:
        emails = scan_emails()

        results = []

        for mail in emails:

            content = mail.get("content", "")

            # 🔥 BASIC EMAIL SCAN
            score = 0
            reasons = []

            content_lower = content.lower()

            keywords = [
                "verify", "password", "login", "urgent",
                "bank", "bitcoin", "click here", "free"
            ]

            for k in keywords:
                if k in content_lower:
                    score += 15
                    reasons.append(f"Keyword: {k}")

            # 🔗 EXTRACT URLS FROM EMAIL
            import re
            links = re.findall(r'(https?://\S+)', content)

            for link in links:
                try:
                    url_data = scan_url(link)

                    if url_data["risk"] >= 50:
                        score += 30
                        reasons.append(f"Malicious URL: {link}")

                except:
                    pass

            # 🎯 FINAL RESULT
            if score >= 70:
                result = "🚨 Phishing Email"
                level = "High"
            elif score >= 40:
                result = "⚠ Suspicious Email"
                level = "Medium"
            else:
                result = "✅ Safe Email"
                level = "Low"

            results.append({
                "content": content[:120],
                "result": result,
                "risk": score,
                "level": level,
                "reasons": reasons
            })

        return jsonify(results)

    except Exception as e:
        return jsonify([{
            "content": "Error",
            "result": f"❌ {str(e)}",
            "risk": 0,
            "reasons": []
        }])

# ======================================
# ⚙️ PROCESS MONITOR
# ======================================
@app.route("/process_monitor")
def process_monitor():
    return jsonify(check_processes())


# ======================================
# 🏠 HOME
# ======================================
@app.route("/", methods=["GET", "POST"])
def home():
    if request.method == "POST":

        file = request.files.get("file")

        if not file or file.filename == "":
            return "❌ No file selected"

        if not allowed_file(file.filename):
            return "❌ File type not allowed"

        filename = secure_filename(file.filename)
        path = os.path.join(UPLOAD_FOLDER, filename)
        file.save(path)

        scan_status.update({
            "total": 1,
            "scanned": 0,
            "threats": 0,
            "safe": 0
        })

        executor.submit(scan_file, path, filename)

        return render_template(
            "result.html",
            name=filename,
            result="Scanning...",
            risk=0,
            level="Pending",
            file_hash="Processing...",
            vt="Checking..."
        )

    return render_template("index.html")


# ======================================
# 🚀 RUN
# ======================================
if __name__ == "__main__":
    print("\n🚀 SERVER STARTED (Stable Mode)")
    print("👉 http://127.0.0.1:5000\n")

    socketio.run(
        app,
        host="127.0.0.1",
        port=5000,
        debug=True,
        use_reloader=False  # 🔥 IMPORTANT FIX
    )