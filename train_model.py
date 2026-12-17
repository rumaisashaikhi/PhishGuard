
import pandas as pd
import os
import joblib

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

print("========== PHISHGUARD MODEL TRAINING ==========")

# Load cleaned dataset
df = pd.read_csv("data/processed/cleaned_emails.csv")

print("\nDataset loaded:", len(df), "emails")

# Separate input text and target labels
X = df["email_text"]
y = df["label"]

# Split into training and testing data
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining emails:", len(X_train))
print("Testing emails:", len(X_test))

# Build ML pipeline
model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            max_features=50000,
            ngram_range=(1, 2),
            min_df=2,
            sublinear_tf=True
        )
    ),
    (
        "classifier",
        LogisticRegression(
            max_iter=1000,
            random_state=42
        )
    )
])

# Train model
print("\nTraining model... Please wait.")

model.fit(X_train, y_train)

# Generate predictions
predictions = model.predict(X_test)

# Evaluate model
print("\n========== MODEL EVALUATION ==========")

accuracy = accuracy_score(y_test, predictions)

print("\nAccuracy:", round(accuracy * 100, 2), "%")

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        target_names=["Safe Email", "Phishing Email"]
    )
)

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

# Save trained model
os.makedirs("models", exist_ok=True)

joblib.dump(model, "models/phishguard_baseline.pkl")

print("\nModel saved to: models/phishguard_baseline.pkl")

print("\nPHISHGUARD TRAINING COMPLETED!")
