import time
from collections import deque

class BehaviorDetector:
    def __init__(self):
        self.events = deque(maxlen=200)
        self.last_check = time.time()

    def record_event(self):
        self.events.append(time.time())

    def is_ransomware_behavior(self):
        now = time.time()

        # 🔥 consider last 5 seconds
        recent = [t for t in self.events if now - t < 5]
        count = len(recent)

        # ✅ SAFE ZONE
        if count < 15:
            return False

        # ⚠ SUSPICIOUS
        elif 15 <= count < 40:
            return "Suspicious"

        # 🚨 HIGH RISK (LIKELY RANSOMWARE)
        elif count >= 40:
            return "Ransomware"

        return False