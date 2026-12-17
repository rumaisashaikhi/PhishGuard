
import joblib

print("========== PHISHGUARD EMAIL DETECTOR ==========")

# Load trained model
model = joblib.load("models/phishguard_baseline.pkl")

print("\nPhishGuard is ready!")
print("Paste an email below.")
print("Type 'exit' to close.\n")

while True:

    email = input("Enter email content: ")

    if email.lower() == "exit":
        print("PhishGuard closed.")
        break

    if not email.strip():
        print("Please enter some email text.")
        continue

    # Predict email category
    prediction = model.predict([email])[0]

    # Get prediction confidence
    probabilities = model.predict_proba([email])[0]
    confidence = probabilities[prediction] * 100

    if prediction == 1:
        print("\nWARNING: PHISHING EMAIL DETECTED!")
    else:
        print("\nRESULT: EMAIL CLASSIFIED AS SAFE")

    print("Confidence:", round(confidence, 2), "%")
    print("-" * 45)