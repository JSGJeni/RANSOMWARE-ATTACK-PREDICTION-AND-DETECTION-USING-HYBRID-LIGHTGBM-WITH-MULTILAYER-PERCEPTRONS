import joblib
import numpy as np

_lgb_model = None
_mlp_model = None
_rf_model = None
_scaler = None


# ======================================
# 🔹 LOAD MODELS (ONCE ONLY)
# ======================================
def load_models():
    global _lgb_model, _mlp_model, _rf_model, _scaler

    if _lgb_model is None or _mlp_model is None or _rf_model is None or _scaler is None:
        try:
            _lgb_model = joblib.load("model/lgb.pkl")
            _mlp_model = joblib.load("model/mlp.pkl")
            _rf_model = joblib.load("model/rf.pkl")
            _scaler = joblib.load("model/scaler.pkl")

            print("✅ All models (LGB + MLP + RF) loaded")

        except Exception as e:
            print("❌ Error loading models:", e)

    return _lgb_model, _mlp_model, _rf_model, _scaler


# ======================================
# 🔥 PREDICTION ENGINE (FINAL FIXED)
# ======================================
def predict(features):
    lgb, mlp, rf, scaler = load_models()

    if lgb is None or mlp is None or rf is None or scaler is None:
        return "Error", 0, "Unknown"

    try:
        features = np.array(features).reshape(1, -1)

        # 🔥 Scale for MLP
        features_scaled = scaler.transform(features)

        # ======================================
        # 🔹 MODEL PROBABILITIES
        # ======================================
        prob_lgb = float(lgb.predict_proba(features)[0][1])
        prob_mlp = float(mlp.predict_proba(features_scaled)[0][1])
        prob_rf = float(rf.predict_proba(features)[0][1])

        # ======================================
        # 🔥 ENSEMBLE (WEIGHTED)
        # ======================================
        avg_prob = (0.5 * prob_lgb) + (0.3 * prob_mlp) + (0.2 * prob_rf)

        # ======================================
        # 🔥 FIX 2 — OVERCONFIDENCE CONTROL
        # ======================================
        if avg_prob > 0.98:
            avg_prob = 0.90
        elif avg_prob < 0.02:
            avg_prob = 0.10

        # ======================================
        # 🔥 FIX 4 — FALSE POSITIVE REDUCTION
        # ======================================
        entropy = features[0][1]

        if entropy < 5:
            avg_prob *= 0.4

        # 🔥 HARD SAFE RULE (VERY IMPORTANT)
        if entropy < 4 and features[0][8] == 0:
            return "Safe", 10, "Low"

        # ======================================
        # 🔥 FIX 3 — SMART CLASSIFICATION
        # ======================================
        risk = int(avg_prob * 100)

        if avg_prob >= 0.75:
            result = "Ransomware"
        elif avg_prob >= 0.55:
            result = "Suspicious"
        else:
            result = "Safe"

        # ======================================
        # 🔥 RULE-BASED BOOST (CONTROLLED)
        # ======================================
        ext_score = features[0][7]
        key_score = features[0][8]
        sig_score = features[0][9]
        ransom_text_score = features[0][10]

        # 🚨 Only strong signals trigger ransomware
        if ransom_text_score >= 1:
            risk = max(risk, 90)
            result = "Ransomware"

        elif key_score >= 3:
            risk = max(risk, 85)
            result = "Ransomware"

        elif ext_score == 1 and sig_score == 1 and entropy > 6:
            risk = max(risk, 75)
            result = "Suspicious"

        # 🔥 entropy boost (but controlled)
        if entropy > 7.5:
            risk = max(risk, 70)

        # ======================================
        # 🔹 FINAL LEVEL
        # ======================================
        if risk >= 85:
            level = "High"
        elif risk >= 60:
            level = "Medium"
        else:
            level = "Low"

        # ======================================
        # 🔥 FINAL SAFETY CHECK
        # ======================================
        # Prevent images/videos being marked as ransomware
        if entropy < 6 and risk < 70:
            result = "Safe"
            level = "Low"

        # ======================================
        # 🔥 DEBUG (REMOVE LATER IF NEEDED)
        # ======================================
        print(f"🧠 LGB: {prob_lgb:.2f} | MLP: {prob_mlp:.2f} | RF: {prob_rf:.2f}")
        print(f"🔥 Final Prob: {avg_prob:.2f} | Risk: {risk} | Result: {result}")

        return result, risk, level

    except Exception as e:
        print("❌ Prediction error:", e)
        return "Error", 0, "Unknown"