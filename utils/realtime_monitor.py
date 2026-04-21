from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import time
import os
import shutil
import psutil

# 🔹 Utils imports
from utils.feature_extraction import extract_features
from utils.model_loader import predict
from utils.hash_utils import get_file_hash
from utils.database import insert_result
from utils.virustotal import check_virustotal
from utils.email_alert import send_alert
from utils.threat_db import is_known_malicious

# 🔥 OPTIONAL: Socket (for live dashboard)
try:
    from app import socketio
except:
    socketio = None


# ======================================
# 🔥 PROCESS KILL (ADVANCED)
# ======================================
def kill_suspicious_process(filename):
    for proc in psutil.process_iter(['pid', 'name']):
        try:
            pname = proc.info['name'] or ""
            if filename.lower() in pname.lower():
                print(f"🚫 Killing process: {pname} (PID {proc.info['pid']})")
                proc.terminate()
        except:
            pass


# ======================================
# 🔥 HANDLER
# ======================================
class MonitorHandler(FileSystemEventHandler):

    def __init__(self):
        self.processed_files = set()

    def wait_for_file(self, file_path):
        """Wait until file fully written"""
        while True:
            try:
                size1 = os.path.getsize(file_path)
                time.sleep(0.5)
                size2 = os.path.getsize(file_path)
                if size1 == size2:
                    break
            except:
                break

    def on_created(self, event):
        if event.is_directory:
            return

        file_path = event.src_path
        filename = os.path.basename(file_path)

        # 🔥 Avoid duplicate scan
        if file_path in self.processed_files:
            return
        self.processed_files.add(file_path)

        print(f"\n📁 New file detected: {filename}")

        # 🔥 Wait until fully copied
        self.wait_for_file(file_path)

        try:
            # ======================================
            # 🔍 FEATURE EXTRACTION
            # ======================================
            features = extract_features(file_path)

            # 🧠 ML prediction
            result, risk, level = predict(features)

            # 🔐 HASH
            file_hash = get_file_hash(file_path)

            # 🔥 Known malicious
            if is_known_malicious(file_hash):
                result = "Ransomware"
                risk = 100
                level = "High"
                print("⚠️ Known malicious hash detected!")

            # ======================================
            # 🌐 VIRUSTOTAL (SAFE)
            # ======================================
            try:
                vt = check_virustotal(file_hash, file_path)
            except:
                vt = "Skipped"

            print(f"⚡ Result: {result} | Risk: {risk}% | Level: {level}")
            print(f"🔐 Hash: {file_hash}")
            print(f"🌐 VirusTotal: {vt}")

            # ======================================
            # 🚨 AUTO BLOCK LOGIC (UPGRADED 🔥)
            # ======================================
            if result == "Ransomware" or risk >= 80:

                print("🚨 THREAT DETECTED — BLOCKING...")

                # 🔥 Kill related process
                kill_suspicious_process(filename)

                # 🔥 Move to quarantine
                quarantine_folder = "quarantine"
                os.makedirs(quarantine_folder, exist_ok=True)

                new_path = os.path.join(quarantine_folder, filename)

                if os.path.exists(file_path):
                    shutil.move(file_path, new_path)

                print(f"📦 File quarantined: {new_path}")

                # 📧 Email alert
                send_alert(filename, result)

                vt_status = "AUTO-BLOCKED"

            else:
                print("✅ File is safe")
                vt_status = vt

            # ======================================
            # 🗄 SAVE DB
            # ======================================
            insert_result(filename, result, risk, level, file_hash, vt_status)

            # ======================================
            # 🔴 LIVE DASHBOARD UPDATE
            # ======================================
            if socketio:
                socketio.emit("new_scan", {
                    "file": filename,
                    "result": result,
                    "risk": risk,
                    "level": level,
                    "hash": file_hash,
                    "vt": vt_status
                })

        except Exception as e:
            print("❌ Error scanning file:", e)


# ======================================
# 🚀 START MONITOR
# ======================================
def start_monitor(folder="uploads"):
    os.makedirs(folder, exist_ok=True)

    event_handler = MonitorHandler()
    observer = Observer()
    observer.schedule(event_handler, folder, recursive=False)
    observer.start()

    print(f"👀 Real-time protection ACTIVE on: {folder}")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()

    observer.join()


# ======================================
# 🔥 RUN
# ======================================
if __name__ == "__main__":
    start_monitor("uploads")