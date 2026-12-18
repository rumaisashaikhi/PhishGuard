
import pandas as pd
import joblib

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

print("========== PHISHGUARD INDEPENDENT THRESHOLD VALIDATION ==========")

# 1. Load existing 50-email validation dataset
df = pd.read_csv(
    "data/processed/advanced_validation_results.csv"
)

# 2. Load existing combined model
model = joblib.load("models/phishguard_combined.pkl")

print("\nCombined model loaded successfully.")
print("Validation emails:", len(df))

# 3. Generate fresh probabilities using the model
probabilities = model.predict_proba(
    df["email_text"]
)[:, 1]

actual_labels = df["expected_label"].astype(int)

# 4. Compare thresholds
thresholds = [0.40, 0.50]

results = []

for threshold in thresholds:

    predictions = (
        probabilities >= threshold
    ).astype(int)

    matrix = confusion_matrix(
        actual_labels,
        predictions,
        labels=[0, 1]
    )

    false_positives = matrix[0][1]
    false_negatives = matrix[1][0]

    accuracy = accuracy_score(
        actual_labels,
        predictions
    )

    precision = precision_score(
        actual_labels,
        predictions,
        zero_division=0
    )

    recall = recall_score(
        actual_labels,
        predictions,
        zero_division=0
    )

    f1 = f1_score(
        actual_labels,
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

    print(f"\n========== THRESHOLD {threshold:.2f} ==========")

    print("Accuracy:", round(accuracy * 100, 2), "%")
    print("Phishing Precision:", round(precision * 100, 2), "%")
    print("Phishing Recall:", round(recall * 100, 2), "%")
    print("Phishing F1:", round(f1 * 100, 2), "%")

    print("False Positives:", false_positives)
    print("False Negatives:", false_negatives)

    print("\nConfusion Matrix:")
    print(matrix)

    print("\nClassification Report:")

    print(classification_report(
        actual_labels,
        predictions,
        labels=[0, 1],
        target_names=["Safe Email", "Phishing Email"],
        zero_division=0
    ))

# 5. Save comparison
comparison = pd.DataFrame(results)

comparison.to_csv(
    "data/processed/independent_threshold_comparison.csv",
    index=False
)

# 6. Save detailed predictions at both thresholds
details = df[
    ["email_text", "expected_label", "category"]
].copy()

details["phishing_probability"] = probabilities

for threshold in thresholds:

    column_name = f"prediction_at_{int(threshold * 100)}"

    details[column_name] = (
        probabilities >= threshold
    ).astype(int)

details.to_csv(
    "data/processed/independent_threshold_details.csv",
    index=False
)

print("\n========== FINAL COMPARISON ==========")
print(comparison.to_string(index=False))

print("\nSaved comparison:")
print("data/processed/independent_threshold_comparison.csv")

print("\nSaved detailed predictions:")
print("data/processed/independent_threshold_details.csv")

print("\n========== VALIDATION COMPLETED ==========")
