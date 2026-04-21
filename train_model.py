import os
import pandas as pd
import joblib

from lightgbm import LGBMClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.ensemble import RandomForestClassifier

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, classification_report


# ======================================
# 🔹 CREATE MODEL FOLDER
# ======================================
os.makedirs("model", exist_ok=True)


# ======================================
# 🔹 LOAD DATASET
# ======================================
data = pd.read_csv("dataset/dataset.csv")

print("✅ Dataset loaded:", data.shape)


# ======================================
# 🔹 VALIDATION (IMPORTANT 🔥)
# ======================================
if "label" not in data.columns:
    raise Exception("❌ 'label' column missing in dataset")

data = data.fillna(0)
data = data.drop_duplicates()

print("✅ Cleaned dataset:", data.shape)


# ======================================
# 🔹 FEATURES & LABEL
# ======================================
X = data.drop("label", axis=1)
y = data["label"]

print("✅ Features:", list(X.columns))


# ======================================
# 🔹 TRAIN / TEST SPLIT
# ======================================
X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)


# ======================================
# 🔹 SCALING (FOR MLP)
# ======================================
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)


# ======================================
# 🔹 MODELS (OPTIMIZED 🔥)
# ======================================

# 🔥 LightGBM
lgb = LGBMClassifier(
    n_estimators=200,
    learning_rate=0.05,
    max_depth=6,
    class_weight="balanced"
)

# 🔥 MLP
mlp = MLPClassifier(
    hidden_layer_sizes=(128, 64),
    max_iter=600,
    alpha=0.0005,
    random_state=42
)

# 🔥 RandomForest (FINAL)
rf = RandomForestClassifier(
    n_estimators=200,
    max_depth=10,
    class_weight="balanced",
    random_state=42
)


# ======================================
# 🔹 TRAIN
# ======================================
print("\n🚀 Training models...\n")

lgb.fit(X_train, y_train)
mlp.fit(X_train_scaled, y_train)
rf.fit(X_train, y_train)


# ======================================
# 🔹 PREDICTION
# ======================================
lgb_pred = lgb.predict(X_test)
mlp_pred = mlp.predict(X_test_scaled)
rf_pred = rf.predict(X_test)


# ======================================
# 🔹 ACCURACY
# ======================================
lgb_acc = accuracy_score(y_test, lgb_pred)
mlp_acc = accuracy_score(y_test, mlp_pred)
rf_acc = accuracy_score(y_test, rf_pred)

print("🔹 LightGBM Accuracy:", lgb_acc)
print("🔹 MLP Accuracy:", mlp_acc)
print("🔹 RandomForest Accuracy:", rf_acc)


# ======================================
# 🔥 ENSEMBLE (WEIGHTED 🔥)
# ======================================
print("\n🔥 Creating Ensemble Model...\n")

lgb_prob = lgb.predict_proba(X_test)[:, 1]
mlp_prob = mlp.predict_proba(X_test_scaled)[:, 1]
rf_prob = rf.predict_proba(X_test)[:, 1]

# 🔥 Weighted ensemble (better than average)
ensemble_prob = (0.5 * lgb_prob) + (0.3 * mlp_prob) + (0.2 * rf_prob)

ensemble_pred = (ensemble_prob > 0.5).astype(int)

ensemble_acc = accuracy_score(y_test, ensemble_pred)

print("🔥 Ensemble Accuracy:", ensemble_acc)


# ======================================
# 🔹 REPORT
# ======================================
print("\n📊 LightGBM Report:\n", classification_report(y_test, lgb_pred, zero_division=0))
print("\n📊 MLP Report:\n", classification_report(y_test, mlp_pred, zero_division=0))
print("\n📊 RandomForest Report:\n", classification_report(y_test, rf_pred, zero_division=0))
print("\n📊 Ensemble Report:\n", classification_report(y_test, ensemble_pred, zero_division=0))


# ======================================
# 🔥 FEATURE IMPORTANCE
# ======================================
print("\n🔥 Feature Importance (LightGBM):")

for name, score in zip(X.columns, lgb.feature_importances_):
    print(f"{name}: {score}")


# ======================================
# 🔥 MODEL QUALITY CHECK
# ======================================
best_acc = max(lgb_acc, mlp_acc, rf_acc, ensemble_acc)

if best_acc < 0.7:
    print("⚠️ Warning: Low accuracy")
else:
    print("✅ Model looks good!")


# ======================================
# 🔹 SAVE MODELS
# ======================================
joblib.dump(lgb, "model/lgb.pkl")
joblib.dump(mlp, "model/mlp.pkl")
joblib.dump(rf, "model/rf.pkl")
joblib.dump(scaler, "model/scaler.pkl")

print("\n✅ All models saved successfully 🔥")