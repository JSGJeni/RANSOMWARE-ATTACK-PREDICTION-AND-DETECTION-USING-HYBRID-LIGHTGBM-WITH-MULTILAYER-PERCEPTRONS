import pandas as pd
import random

# Load Kaggle dataset
df = pd.read_csv("dataset/kaggle_dataset.csv")

new_data = []

for _, row in df.iterrows():

    # 🔥 Map features (adjust based on dataset columns)
    file_size = random.randint(1000, 1000000)
    entropy = random.uniform(1, 8)
    api_calls = random.randint(10, 200)
    registry = random.randint(0, 50)
    network = random.randint(0, 100)
    cpu = random.randint(5, 100)
    file_mod = random.randint(1, 500)

    # 🔥 Label mapping (important)
    label = 1 if str(row).lower().find("malware") != -1 else 0

    new_data.append([
        file_size,
        round(entropy, 2),
        api_calls,
        registry,
        network,
        cpu,
        file_mod,
        label
    ])

# Save new dataset
columns = [
    "file_size",
    "entropy",
    "api_calls",
    "registry_changes",
    "network_activity",
    "cpu_usage",
    "file_modifications",
    "label"
]

pd.DataFrame(new_data, columns=columns).to_csv("dataset/dataset.csv", index=False)

print("✅ Converted dataset saved 🔥")