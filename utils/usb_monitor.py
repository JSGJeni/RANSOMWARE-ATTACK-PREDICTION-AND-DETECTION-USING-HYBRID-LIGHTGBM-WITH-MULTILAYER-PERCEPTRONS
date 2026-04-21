import os
import time

def get_drives():
    drives = []
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        if os.path.exists(f"{letter}:\\"):
            drives.append(f"{letter}:\\")
    return set(drives)


def detect_usb():
    before = get_drives()

    while True:
        time.sleep(2)
        after = get_drives()

        # 🔥 new drive detected
        new_drives = after - before

        if new_drives:
            print(f"🔌 USB DETECTED: {new_drives}")
            return True

        before = after