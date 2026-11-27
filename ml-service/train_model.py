import os
import json
import joblib
import pandas as pd

from feature_extraction import extract_features

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)


# STEP 1: Load dataset
DATASET_PATH = "dataset/urls.csv"

df = pd.read_csv(DATASET_PATH, encoding="utf-8-sig")

print("Dataset loaded successfully!")
print("Dataset shape:", df.shape)


# STEP 2: Validate dataset
if "url" not in df.columns or "label" not in df.columns:
    raise ValueError("Dataset must contain url and label columns")

if df["url"].isnull().any() or df["label"].isnull().any():
    raise ValueError("Dataset contains missing values")

if set(df["label"].unique()) != {0, 1}:
    raise ValueError(
        "Labels must contain both 0 (legitimate) and 1 (phishing)"
    )


# STEP 3: Extract URL features
print("\nExtracting URL features...")

feature_rows = []

for url in df["url"]:
    features = extract_features(url)
    feature_rows.append(features)

X = pd.DataFrame(feature_rows)
y = df["label"].astype(int)

feature_names = list(X.columns)

print("Feature extraction completed!")
print("Total features:", len(feature_names))


# STEP 4: Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.25,
    random_state=42,
    stratify=y
)

print("\nTraining records:", len(X_train))
print("Testing records:", len(X_test))


# STEP 5: Create Random Forest model
model = RandomForestClassifier(
    n_estimators=200,
    random_state=42,
    class_weight="balanced"
)


# STEP 6: Train model
print("\nTraining Random Forest model...")

model.fit(X_train, y_train)

print("Model training completed!")


# STEP 7: Evaluate model
predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)
precision = precision_score(
    y_test, predictions, zero_division=0
)
recall = recall_score(
    y_test, predictions, zero_division=0
)
f1 = f1_score(
    y_test, predictions, zero_division=0
)

cm = confusion_matrix(y_test, predictions)

print("\n========== MODEL EVALUATION ==========")

print("Accuracy:", round(accuracy * 100, 2), "%")
print("Precision:", round(precision * 100, 2), "%")
print("Recall:", round(recall * 100, 2), "%")
print("F1-Score:", round(f1 * 100, 2), "%")

print("\nClassification Report:")

print(
    classification_report(
        y_test,
        predictions,
        target_names=["Legitimate", "Phishing"],
        zero_division=0
    )
)

print("\nConfusion Matrix:")
print(cm)


# STEP 8: Feature importance
importance_df = pd.DataFrame({
    "Feature": feature_names,
    "Importance": model.feature_importances_
})

importance_df = importance_df.sort_values(
    by="Importance",
    ascending=False
)

print("\n========== TOP 10 IMPORTANT FEATURES ==========")
print(importance_df.head(10).to_string(index=False))


# STEP 9: Save evaluation reports
os.makedirs("reports", exist_ok=True)

evaluation_report = {
    "accuracy": round(accuracy * 100, 2),
    "precision": round(precision * 100, 2),
    "recall": round(recall * 100, 2),
    "f1_score": round(f1 * 100, 2),
    "confusion_matrix": cm.tolist(),
    "total_records": int(len(df)),
    "training_records": int(len(X_train)),
    "testing_records": int(len(X_test)),
    "total_features": int(len(feature_names))
}

with open(
    "reports/model_evaluation.json",
    "w",
    encoding="utf-8"
) as file:
    json.dump(evaluation_report, file, indent=4)

importance_df.to_csv(
    "reports/feature_importance.csv",
    index=False
)

print("\nEvaluation report saved!")
print("Location: reports/model_evaluation.json")

print("Feature importance saved!")
print("Location: reports/feature_importance.csv")


# STEP 10: Save trained model
os.makedirs("models", exist_ok=True)

model_data = {
    "model": model,
    "feature_names": feature_names
}

joblib.dump(
    model_data,
    "models/phishing_model.pkl"
)

print("\nModel saved successfully!")
print("Location: models/phishing_model.pkl")

print("\n========== TRAINING COMPLETED ==========")