
import joblib

# Load trained model
model = joblib.load("models/phishguard_baseline.pkl")

# Test emails
test_emails = [
    "Hi my friend! how are you?",
    "Hello, I hope you are doing well. I wanted to share the meeting notes with you.",
    "URGENT: Your bank account has been suspended. Verify your identity immediately using this link."
]

# Access TF-IDF and Logistic Regression
vectorizer = model.named_steps["tfidf"]
classifier = model.named_steps["classifier"]

print("========== PHISHGUARD MODEL INVESTIGATION ==========")

for email in test_emails:

    features = vectorizer.transform([email])

    prediction = model.predict([email])[0]
    probabilities = model.predict_proba([email])[0]

    print("\nEmail:", email)

    print("Prediction:",
          "Phishing" if prediction == 1 else "Safe")

    print("Safe probability:", round(probabilities[0] * 100, 2), "%")
    print("Phishing probability:", round(probabilities[1] * 100, 2), "%")

    # Calculate contribution of individual features
    contributions = features.multiply(classifier.coef_[0]).toarray()[0]

    feature_names = vectorizer.get_feature_names_out()

    important_indices = contributions.argsort()[::-1][:10]

    print("\nWords pushing prediction towards PHISHING:")

    for index in important_indices:

        if contributions[index] > 0:
            print(
                feature_names[index],
                "->",
                round(contributions[index], 4)
            )

    print("-" * 50)