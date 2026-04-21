from collections import Counter

def generate_stats(history):
    results = [row[2] for row in history]
    risk_levels = [row[4] for row in history]
    file_types = [row[1].split(".")[-1] for row in history]

    return {
        "safe": results.count("Safe"),
        "ransomware": results.count("Ransomware"),
        "high": risk_levels.count("High"),
        "medium": risk_levels.count("Medium"),
        "low": risk_levels.count("Low"),
        "top_file_types": Counter(file_types).most_common(5)
    }