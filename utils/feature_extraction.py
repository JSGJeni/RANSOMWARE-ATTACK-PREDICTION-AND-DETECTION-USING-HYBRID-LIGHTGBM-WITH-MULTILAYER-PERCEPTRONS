import os
import math

# ======================================
# 🔹 ENTROPY (REAL ENCRYPTION DETECTION)
# ======================================
def calculate_entropy(file_path):
    try:
        with open(file_path, "rb") as f:
            data = f.read()

        if not data:
            return 0

        freq = [0] * 256
        for b in data:
            freq[b] += 1

        entropy = 0
        for count in freq:
            if count == 0:
                continue
            p = count / len(data)
            entropy -= p * math.log2(p)

        return round(entropy, 2)

    except Exception as e:
        print("Entropy error:", e)
        return 0


# ======================================
# 🔹 FILE EXTENSION CHECK
# ======================================
def get_extension_score(file_path):
    suspicious_ext = [".exe", ".dll", ".bat", ".js", ".vbs"]
    ext = os.path.splitext(file_path)[1].lower()
    return 1 if ext in suspicious_ext else 0


# ======================================
# 🔹 BINARY KEYWORD DETECTION
# ======================================
def keyword_score(file_path):
    keywords = [b"encrypt", b"decrypt", b"ransom", b"bitcoin"]

    try:
        with open(file_path, "rb") as f:
            data = f.read().lower()

        return sum(1 for k in keywords if k in data)

    except Exception as e:
        print("Keyword error:", e)
        return 0


# ======================================
# 🔹 TEXT RANSOM NOTE DETECTION
# ======================================
def detect_ransom_keywords(file_path):
    keywords = ["encrypted", "bitcoin", "decrypt", "ransom"]

    try:
        with open(file_path, "r", errors="ignore") as f:
            content = f.read().lower()

        return sum(1 for k in keywords if k in content)

    except Exception as e:
        print("Text keyword error:", e)
        return 0


# ======================================
# 🔹 FILE SIGNATURE CHECK (EXE DETECTION)
# ======================================
def signature_score(file_path):
    try:
        with open(file_path, "rb") as f:
            header = f.read(4)

        return 1 if header.startswith(b"MZ") else 0

    except Exception as e:
        print("Signature error:", e)
        return 0


# ======================================
# 🔥 MAIN FEATURE EXTRACTION FUNCTION
# ======================================
def extract_features(file_path):
    try:
        size = os.path.getsize(file_path)
        entropy = calculate_entropy(file_path)

        # 🔹 Simulated behavioral features
        api_calls = min(150, int(entropy * 10 + size / 1000))
        registry = int(entropy * 2)
        network = int(entropy * 3 + size / 5000)
        cpu = min(100, int(entropy * 8))
        file_mod = min(300, int(size / 200))

        # 🔹 Advanced detection features
        ext_score = get_extension_score(file_path)
        key_score = keyword_score(file_path)
        sig_score = signature_score(file_path)
        ransom_text_score = detect_ransom_keywords(file_path)

        features = [
            size,
            entropy,
            api_calls,
            registry,
            network,
            cpu,
            file_mod,
            ext_score,
            key_score,
            sig_score,
            ransom_text_score
        ]

        print("🔍 Extracted Features:", features)

        return features

    except Exception as e:
        print("❌ Feature extraction error:", e)
        return [0] * 11