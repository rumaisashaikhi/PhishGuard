
import pandas as pd
import joblib

print("========== PHISHGUARD ADVANCED ERROR INVESTIGATION ==========")

# 1. Load model and validation results
model = joblib.load("models/phishguard_combined.pkl")

df = pd.read_csv(
    "data/processed/advanced_validation_results.csv"
)

# 2. Select incorrectly classified emails
errors = df[
    df["expected_label"] != df["predicted_label"]
].copy()

print("\nTotal incorrect predictions:", len(errors))

# 3. Get model components
features = model.named_steps["features"]
classifier = model.named_steps["classifier"]

# Get feature names from both vectorizers
feature_names = features.get_feature_names_out()

# Get model coefficients
coefficients = classifier.coef_[0]

# 4. Investigate every incorrect email
for number, (_, row) in enumerate(errors.iterrows(), start=1):

    email = row["email_text"]

    # Transform email into model features
    email_features = features.transform([email])

    # Calculate contribution of each feature
    contributions = email_features.multiply(
        coefficients
    ).tocoo()

    feature_contributions = []

    for feature_index, contribution in zip(
        contributions.col,
        contributions.data
    ):

        feature_contributions.append({
            "feature": feature_names[feature_index],
            "contribution": contribution
        })

    contribution_df = pd.DataFrame(
        feature_contributions
    )

    # Sort positive and negative contributions
    positive = contribution_df.sort_values(
        "contribution",
        ascending=False
    ).head(8)

    negative = contribution_df.sort_values(
        "contribution",
        ascending=True
    ).head(8)

    expected = (
        "Phishing" if row["expected_label"] == 1 else "Safe"
    )

    predicted = (
        "Phishing" if row["predicted_label"] == 1 else "Safe"
    )

    print("\n" + "=" * 65)

    print(f"EMAIL {number}")

    print("Category:", row["category"])
    print("Expected:", expected)
    print("Predicted:", predicted)

    print(
        "Phishing probability:",
        round(row["phishing_probability"] * 100, 2),
        "%"
    )

    print("\nEmail text:")
    print(email)

    print("\nTop features pushing prediction towards PHISHING:")

    for _, feature in positive.iterrows():

        print(
            feature["feature"],
            "->",
            round(feature["contribution"], 4)
        )

    print("\nTop features pushing prediction towards SAFE:")

    for _, feature in negative.iterrows():

        print(
            feature["feature"],
            "->",
            round(feature["contribution"], 4)
        )

print("\n========== INVESTIGATION COMPLETED ==========")
