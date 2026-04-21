# Fake sample threat DB (you can expand)
KNOWN_BAD_HASHES = {
    "5d41402abc4b2a76b9719d911017c592",
    "e99a18c428cb38d5f260853678922e03"
}

def is_known_malicious(file_hash):
    return file_hash in KNOWN_BAD_HASHES