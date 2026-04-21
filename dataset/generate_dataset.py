import pandas as pd
import random

data = []

for _ in range(2000):   # 🔥 more data = better model

    label = random.choice([0, 1])

    if label == 1:  # 🔥 RANSOMWARE
        row = [
            random.randint(30000, 120000),          # file_size
            round(random.uniform(6.5, 8.5), 2),     # entropy
            random.randint(80, 180),                # api_calls
            random.randint(10, 30),                 # registry_changes
            random.randint(20, 60),                 # network_activity
            random.randint(70, 100),                # cpu_usage
            random.randint(100, 400),               # file_modifications
            random.choice([0, 1]),                  # ext_score
            random.randint(1, 3),                   # key_score
            random.choice([0, 1]),                  # sig_score
            random.randint(0, 2),                   # ransom_text_score
            1
        ]

    else:  # ✅ SAFE
        row = [
            random.randint(1000, 40000),
            round(random.uniform(1.0, 5.0), 2),
            random.randint(5, 50),
            random.randint(0, 5),
            random.randint(0, 10),
            random.randint(5, 40),
            random.randint(1, 80),
            0,
            random.randint(0, 1),
            0,
            0,
            0
        ]

    data.append(row)


columns = [
    "file_size",
    "entropy",
    "api_calls",
    "registry_changes",
    "network_activity",
    "cpu_usage",
    "file_modifications",
    "ext_score",
    "key_score",
    "sig_score",
    "ransom_text_score",
    "label"
]

df = pd.DataFrame(data, columns=columns)
df.to_csv("dataset/dataset.csv", index=False)

print("✅ Advanced dataset generated (balanced + realistic) 🔥")