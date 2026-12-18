
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split

print("========== PHISHGUARD FALSE NEGATIVE INVESTIGATION ==========")

# 1. Load cleaned dataset
df = pd.read_csv("data/processed/cleaned_emails.csv")

X = df["email_text"]
y = df["label"]

# 2. Recreate the exact same test split used during training
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# 3. Load original baseline model
model = joblib.load("models/phishguard_baseline.pkl")

# 4. Generate predictions and probabilities
predictions = model.predict(X_test)
probabilities = model.predict_proba(X_test)

# 5. Store test results
results = pd.DataFrame({
    "email_text": X_test,
    "actual_label": y_test,
    "predicted_label": predictions,
    "phishing_probability": probabilities[:, 1]
})

# 6. Find false negatives
false_negatives = results[
    (results["actual_label"] == 1) &
    (results["predicted_label"] == 0)
].copy()

# 7. Sort by lowest phishing probability
false_negatives = false_negatives.sort_values(
    by="phishing_probability"
)

print("\nTotal test emails:", len(results))
print("False negatives:", len(false_negatives))

print("\n========== MISSED PHISHING EMAILS ==========")

# Display first 10 examples
for number, (_, row) in enumerate(
    false_negatives.head(10).iterrows(),
    start=1
):
    print(f"\nEMAIL {number}")
    print("Phishing probability:",
          round(row["phishing_probability"] * 100, 2), "%")
    print("Email preview:")
    print(row["email_text"][:1000])
    print("-" * 60)

# 8. Save all false negatives for further investigation
false_negatives.to_csv(
    "data/processed/false_negatives.csv",
    index=False
)

print("\nAll false negatives saved to:")
print("data/processed/false_negatives.csv")

print("\nINVESTIGATION COMPLETED!")
