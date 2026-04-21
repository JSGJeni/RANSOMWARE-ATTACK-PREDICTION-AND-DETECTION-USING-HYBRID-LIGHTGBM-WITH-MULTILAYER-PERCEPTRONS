from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import time
import os
import psutil

# 🔹 Utils
from utils.model_loader import predict
from utils.feature_extraction import extract_features
from utils.behavior_detector import BehaviorDetector

# 🔥 Behavior Detector Init
behavior = BehaviorDetector()

# ======================================
# 🔥 GLOBAL TRACKER
# ======================================
file_changes = []
THRESHOLD = 10        # files per window
TIME_WINDOW = 5       # seconds


# ======================================
# 🔥 KILL ALL SUSPICIOUS PROCESSES
# ======================================
def emergency_kill():
    print("🚨 ZERO-DAY ATTACK DETECTED — KILLING PROCESSES")

    for proc in psutil.process_iter(['pid', 'name']):
        try:
            pname = proc.info['name'] or ""

            # ❗ Skip important system processes
            if pname.lower() in ["system", "explorer.exe", "svchost.exe"]:
                continue

            print(f"🚫 Killing: {pname}")
            proc.terminate()

        except:
            pass


# ======================================
# 🔥 HANDLER
# ======================================
class ZeroDayHandler(FileSystemEventHandler):

    def detect_attack(self):
        global file_changes

        now = time.time()

        # remove old events
        file_changes[:] = [t for t in file_changes if now - t < TIME_WINDOW]

        if len(file_changes) > THRESHOLD:
            return True

        return False

    def on_created(self, event):
        if event.is_directory:
            return

        filepath = event.src_path

        print(f"📁 New File: {filepath}")

        # ======================================
        # 🔥 BEHAVIOR TRACKING
        # ======================================
        behavior.record_event()

        if behavior.is_ransomware_behavior():
            print("🚨 MASS FILE ATTACK DETECTED!")
            emergency_kill()
            print("🛑 SYSTEM LOCKDOWN TRIGGERED")
            return

        # ======================================
        # 🔍 ML DETECTION
        # ======================================
        try:
            features = extract_features(filepath)
            result, risk, level = predict(features)

            print(f"🧠 ML → {result} ({risk}%)")

            if risk > 90:
                print("🚨 HIGH RISK FILE DETECTED")
                emergency_kill()

        except Exception as e:
            print("❌ ML Error:", e)

    def on_modified(self, event):
        if event.is_directory:
            return

        filepath = event.src_path

        # 🔥 Track file change
        file_changes.append(time.time())

        print(f"📄 Modified: {filepath}")

        # ======================================
        # 🚨 ZERO-DAY DETECTION
        # ======================================
        if self.detect_attack():
            print("🚨 RAPID FILE MODIFICATION DETECTED!")
            emergency_kill()
            print("🛑 SYSTEM LOCKDOWN TRIGGERED")
            return


# ======================================
# 🚀 START MONITOR
# ======================================
def start_zero_day(folder="uploads"):

    os.makedirs(folder, exist_ok=True)

    observer = Observer()
    observer.schedule(ZeroDayHandler(), folder, recursive=True)
    observer.start()

    print("🛡️ ZERO-DAY PROTECTION ACTIVE")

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
    start_zero_day()