
import pandas as pd
import numpy as np
import joblib
import os

from sklearn.model_selection import train_test_split

print("========== PHISHGUARD FALSE POSITIVE INVESTIGATION ==========")

# 1. Load the cleaned dataset
df = pd.read_csv("data/processed/cleaned_emails.csv")

X = df["email_text"]
y = df["label"]

# 2. Recreate the exact test split used during model comparison
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# 3. Load the existing combined model
model = joblib.load("models/phishguard_combined.pkl")

print("\nCombined model loaded successfully.")

# 4. Predict test emails
predictions = model.predict(X_test)
probabilities = model.predict_proba(X_test)[:, 1]

# 5. Create results
results = pd.DataFrame({
    "email_text": X_test.values,
    "actual_label": y_test.values,
    "predicted_label": predictions,
    "phishing_probability": probabilities
})

# 6. Find false positives
# Actual label = 0 (Safe)
# Predicted label = 1 (Phishing)

false_positives = results[
    (results["actual_label"] == 0) &
    (results["predicted_label"] == 1)
].copy()

os.makedirs("data/processed", exist_ok=True)

false_positives.to_csv(
    "data/processed/combined_false_positives.csv",
    index=False
)

print("\n========== FALSE POSITIVE SUMMARY ==========")

print("Total test emails:", len(results))
print("False positives:", len(false_positives))

print(
    "Saved to: data/processed/combined_false_positives.csv"
)

# 7. Get model components
feature_union = model.named_steps["features"]
classifier = model.named_steps["classifier"]

feature_names = feature_union.get_feature_names_out()
coefficients = classifier.coef_[0]

# 8. Investigate individual false positives
print("\n========== FALSE POSITIVE DETAILS ==========")

for index, (_, row) in enumerate(
    false_positives.head(10).iterrows(),
    start=1
):

    email = row["email_text"]

    # Transform email into model features
    transformed_email = feature_union.transform([email])

    # Calculate feature contributions
    contributions = (
        transformed_email.multiply(coefficients)
        .toarray()
        .flatten()
    )

    positive_indices = np.argsort(contributions)[-5:][::-1]
    negative_indices = np.argsort(contributions)[:5]

    print(f"\n\n----- FALSE POSITIVE {index} -----")

    print(
        "Phishing probability:",
        round(row["phishing_probability"] * 100, 2),
        "%"
    )

    print("\nEmail preview:")
    print(email[:700].replace("\n", " "))

    print("\nTop features pushing towards PHISHING:")

    for feature_index in positive_indices:
        if contributions[feature_index] > 0:
            print(
                feature_names[feature_index],
                "->",
                round(contributions[feature_index], 4)
            )

    print("\nTop features pushing towards SAFE:")

    for feature_index in negative_indices:
        if contributions[feature_index] < 0:
            print(
                feature_names[feature_index],
                "->",
                round(contributions[feature_index], 4)
            )

print("\n========== INVESTIGATION COMPLETED ==========")
