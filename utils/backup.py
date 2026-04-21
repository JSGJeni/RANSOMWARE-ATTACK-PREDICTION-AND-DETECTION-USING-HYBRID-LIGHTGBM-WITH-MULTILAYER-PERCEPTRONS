import shutil
import os

BACKUP_FOLDER = "backup"

def backup_file(filepath):
    os.makedirs(BACKUP_FOLDER, exist_ok=True)

    filename = os.path.basename(filepath)
    backup_path = os.path.join(BACKUP_FOLDER, filename)

    try:
        shutil.copy(filepath, backup_path)
        print(f"💾 Backup created: {backup_path}")
    except:
        pass