
import pandas as pd
import re
import joblib
import os

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

print("========== PHISHGUARD MODEL COMPARISON ==========")

# 1. Load cleaned dataset
df = pd.read_csv("data/processed/cleaned_emails.csv")

X = df["email_text"]
y = df["label"]

# 2. Same train/test split for every model
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# 3. Original word-based model
baseline = Pipeline([
    ("tfidf", TfidfVectorizer(
        max_features=50000,
        ngram_range=(1, 2),
        min_df=2,
        sublinear_tf=True
    )),
    ("classifier", LogisticRegression(
        max_iter=1000,
        random_state=42
    ))
])

# 4. Artifact reduction experiment
def remove_artifacts(text):
    text = text.lower()
    text = re.sub(r"\benron\b", " ", text)
    text = re.sub(r"\b(?:19|20)\d{2}\b", " ", text)
    return text


artifact_model = Pipeline([
    ("tfidf", TfidfVectorizer(
        preprocessor=remove_artifacts,
        max_features=50000,
        ngram_range=(1, 2),
        min_df=2,
        sublinear_tf=True
    )),
    ("classifier", LogisticRegression(
        max_iter=1000,
        random_state=42
    ))
])

# 5. Character-level TF-IDF model
character_model = Pipeline([
    ("tfidf", TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        max_features=50000,
        min_df=2,
        sublinear_tf=True
    )),
    ("classifier", LogisticRegression(
        max_iter=1000,
        random_state=42
    ))
])

# 6. Combined word + character model
combined_features = FeatureUnion([
    ("word_features", TfidfVectorizer(
        max_features=50000,
        ngram_range=(1, 2),
        min_df=2,
        sublinear_tf=True
    )),
    ("character_features", TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        max_features=50000,
        min_df=2,
        sublinear_tf=True
    ))
])

combined_model = Pipeline([
    ("features", combined_features),
    ("classifier", LogisticRegression(
        max_iter=1000,
        random_state=42
    ))
])

# 7. Compare all four models
models = {
    "Original Word Baseline": baseline,
    "Artifact Reduction": artifact_model,
    "Character TF-IDF": character_model,
    "Combined Word + Character": combined_model
}

comparison_results = []

# Create models folder if it does not exist
os.makedirs("models", exist_ok=True)

# 8. Train and evaluate models
for name, model in models.items():

    print(f"\n\n========== {name.upper()} ==========")

    print("Training model...")

    model.fit(X_train, y_train)

    predictions = model.predict(X_test)

    # 9. Save false negatives and combined model
    if name == "Combined Word + Character":

        results = pd.DataFrame({
            "email_text": X_test,
            "actual_label": y_test,
            "predicted_label": predictions,
            "phishing_probability": model.predict_proba(X_test)[:, 1]
        })

        missed_emails = results[
            (results["actual_label"] == 1) &
            (results["predicted_label"] == 0)
        ]

        missed_emails.to_csv(
            "data/processed/combined_false_negatives.csv",
            index=False
        )

        print("\nRemaining false negatives:", len(missed_emails))
        print("Saved combined false negatives.")

        # Save trained combined model
        joblib.dump(
            model,
            "models/phishguard_combined.pkl"
        )

        print("Combined model saved successfully.")

    # 10. Calculate evaluation metrics
    matrix = confusion_matrix(y_test, predictions)

    false_positives = matrix[0][1]
    false_negatives = matrix[1][0]

    report = classification_report(
        y_test,
        predictions,
        target_names=["Safe Email", "Phishing Email"],
        output_dict=True
    )

    accuracy = accuracy_score(y_test, predictions)

    phishing_precision = report["Phishing Email"]["precision"]
    phishing_recall = report["Phishing Email"]["recall"]
    phishing_f1 = report["Phishing Email"]["f1-score"]

    comparison_results.append({
        "Model": name,
        "Accuracy": round(accuracy * 100, 2),
        "Phishing Precision": round(phishing_precision * 100, 2),
        "Phishing Recall": round(phishing_recall * 100, 2),
        "Phishing F1": round(phishing_f1 * 100, 2),
        "False Positives": false_positives,
        "False Negatives": false_negatives
    })

    print("\nAccuracy:", round(accuracy * 100, 2), "%")

    print("\nClassification Report:")

    print(classification_report(
        y_test,
        predictions,
        target_names=["Safe Email", "Phishing Email"]
    ))

    print("\nConfusion Matrix:")
    print(matrix)

# 11. Final comparison table
print("\n\n========== FINAL MODEL COMPARISON ==========")

comparison_df = pd.DataFrame(comparison_results)

print(comparison_df.to_string(index=False))

print("\n========== COMPARISON COMPLETED ==========")
