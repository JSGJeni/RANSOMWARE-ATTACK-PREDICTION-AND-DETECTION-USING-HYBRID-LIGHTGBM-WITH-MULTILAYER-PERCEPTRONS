import shutil
import os

SANDBOX_DIR = "sandbox"

def run_sandbox(filepath):
    os.makedirs(SANDBOX_DIR, exist_ok=True)

    filename = os.path.basename(filepath)
    sandbox_path = os.path.join(SANDBOX_DIR, filename)

    shutil.copy(filepath, sandbox_path)

    print(f"🧪 Running sandbox for {filename}")

    # 🔥 simulate behavior check
    size = os.path.getsize(sandbox_path)

    if size > 50000:
        return "Suspicious"
    
    return "Clean"