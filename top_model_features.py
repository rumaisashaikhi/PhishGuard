
import joblib
import pandas as pd

model = joblib.load("models/phishguard_baseline.pkl")

vectorizer = model.named_steps["tfidf"]
classifier = model.named_steps["classifier"]

feature_names = vectorizer.get_feature_names_out()
coefficients = classifier.coef_[0]

features = pd.DataFrame({
    "word_or_phrase": feature_names,
    "phishing_weight": coefficients
})

print("========== TOP PHISHING FEATURES ==========")

print(
    features.nlargest(25, "phishing_weight")
    .to_string(index=False)
)

print("\n========== TOP SAFE FEATURES ==========")

print(
    features.nsmallest(25, "phishing_weight")
    .to_string(index=False)
)
