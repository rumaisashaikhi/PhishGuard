
import pandas as pd
import joblib
import os

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

print("========== PHISHGUARD THRESHOLD ANALYSIS ==========")

# 1. Load cleaned dataset
df = pd.read_csv("data/processed/cleaned_emails.csv")

X = df["email_text"]
y = df["label"]

# 2. Recreate the original test split
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# 3. Load existing combined model
model = joblib.load("models/phishguard_combined.pkl")

print("\nCombined model loaded successfully.")

# 4. Get phishing probabilities
probabilities = model.predict_proba(X_test)[:, 1]

# 5. Test different thresholds
thresholds = [
    0.30,
    0.35,
    0.40,
    0.45,
    0.50,
    0.55,
    0.60,
    0.65,
    0.70
]

results = []

print("\n========== THRESHOLD COMPARISON ==========")

for threshold in thresholds:

    predictions = (probabilities >= threshold).astype(int)

    matrix = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1]
    )

    false_positives = matrix[0][1]
    false_negatives = matrix[1][0]

    accuracy = accuracy_score(y_test, predictions)

    precision = precision_score(
        y_test,
        predictions,
        zero_division=0
    )

    recall = recall_score(
        y_test,
        predictions,
        zero_division=0
    )

    f1 = f1_score(
        y_test,
        predictions,
        zero_division=0
    )

    results.append({
        "Threshold": threshold,
        "Accuracy": round(accuracy * 100, 2),
        "Phishing Precision": round(precision * 100, 2),
        "Phishing Recall": round(recall * 100, 2),
        "Phishing F1": round(f1 * 100, 2),
        "False Positives": false_positives,
        "False Negatives": false_negatives
    })

    print(f"\nThreshold: {threshold:.2f}")
    print("Accuracy:", round(accuracy * 100, 2), "%")
    print("Phishing Precision:", round(precision * 100, 2), "%")
    print("Phishing Recall:", round(recall * 100, 2), "%")
    print("Phishing F1:", round(f1 * 100, 2), "%")
    print("False Positives:", false_positives)
    print("False Negatives:", false_negatives)

# 6. Save comparison
results_df = pd.DataFrame(results)

os.makedirs("data/processed", exist_ok=True)

results_df.to_csv(
    "data/processed/threshold_comparison.csv",
    index=False
)

print("\n========== FINAL COMPARISON TABLE ==========")
print(results_df.to_string(index=False))

print("\nSaved to: data/processed/threshold_comparison.csv")

print("\n========== ANALYSIS COMPLETED ==========")
