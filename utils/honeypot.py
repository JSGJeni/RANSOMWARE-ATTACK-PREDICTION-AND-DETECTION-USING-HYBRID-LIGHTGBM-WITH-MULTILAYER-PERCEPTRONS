import os

HONEYPOT_FILES = [
    "uploads/secret.txt",
    "uploads/bank_data.docx",
    "uploads/passwords.txt"
]

def create_honeypots():
    for file in HONEYPOT_FILES:
        if not os.path.exists(file):
            with open(file, "w") as f:
                f.write("DO NOT TOUCH")


def check_honeypot_trigger():
    for file in HONEYPOT_FILES:
        if os.path.exists(file):
            size = os.path.getsize(file)
            if size != 12:  # modified
                return True
    return False