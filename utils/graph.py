import matplotlib
matplotlib.use("Agg")   # ✅ STEP 5 FIX (IMPORTANT - no GUI crash)

import matplotlib.pyplot as plt
import os
from collections import Counter
import numpy as np


# ======================================
# 🔥 MAIN GRAPH FUNCTION
# ======================================
def generate_graph(history):
    try:
        if not history:
            print("⚠️ No history → graph skip")
            return

        os.makedirs("static", exist_ok=True)

        print("📊 Generating graphs...")

        # ======================================
        # 🔹 PIE CHART
        # ======================================
        results = [row[2] for row in history]
        count = Counter(results)

        plt.figure(figsize=(5, 5))
        plt.pie(
            [count.get("Safe", 0), count.get("Ransomware", 0)],
            labels=["Safe", "Ransomware"],
            autopct="%1.1f%%"
        )
        plt.title("Threat Distribution")
        plt.savefig("static/pie.png")
        plt.close()

        # ======================================
        # 🔹 LINE CHART (DATE TREND)
        # ======================================
        dates = []

        for row in history:
            try:
                dates.append(row[7][:10])  # YYYY-MM-DD
            except:
                continue

        trend = Counter(dates)

        sorted_dates = sorted(trend.keys())
        values = [trend[d] for d in sorted_dates]

        if sorted_dates:
            plt.figure(figsize=(6, 4))
            plt.plot(sorted_dates, values, marker='o')
            plt.xticks(rotation=45)
            plt.title("Scan Trend Over Time")
            plt.tight_layout()
            plt.savefig("static/line.png")
            plt.close()

        # ======================================
        # 🔹 BAR CHART (TOP RISKS)
        # ======================================
        try:
            top = sorted(history, key=lambda x: x[3], reverse=True)[:5]

            if top:
                names = [row[1] for row in top]
                risks = [row[3] for row in top]

                plt.figure(figsize=(6, 4))
                plt.barh(names, risks)
                plt.title("Top Risk Files")
                plt.xlabel("Risk %")
                plt.savefig("static/top.png")
                plt.close()
        except Exception as e:
            print("⚠️ Bar chart error:", e)

        # ======================================
        # 🔥 HEATMAP
        # ======================================
        generate_heatmap(history)

        print("✅ All graphs generated successfully")

    except Exception as e:
        print("❌ Graph error:", e)


# ======================================
# 🔥 HEATMAP FUNCTION
# ======================================
def generate_heatmap(history):
    try:
        risks = [row[3] for row in history if isinstance(row[3], (int, float))]

        if not risks:
            print("⚠️ No risk data → heatmap skip")
            return

        matrix = np.array(risks).reshape(-1, 1)

        plt.figure(figsize=(4, 6))
        plt.imshow(matrix, aspect='auto')
        plt.colorbar()
        plt.title("Risk Heatmap")
        plt.savefig("static/heatmap.png")
        plt.close()

    except Exception as e:
        print("❌ Heatmap error:", e)