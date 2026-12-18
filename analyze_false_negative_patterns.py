
import pandas as pd
import joblib
import re

print("========== PHISHGUARD FALSE NEGATIVE ANALYSIS ==========")

# 1. Load combined model's missed phishing emails
df = pd.read_csv(
    "data/processed/combined_false_negatives.csv"
)

# 2. Load trained combined model
model = joblib.load(
    "models/phishguard_combined.pkl"
)

# 3. Get word and character vectorizers
word_vectorizer = model.named_steps["features"].transformer_list[0][1]
char_vectorizer = model.named_steps["features"].transformer_list[1][1]

# 4. Calculate basic email statistics
df["character_count"] = df["email_text"].str.len()
df["word_count"] = df["email_text"].str.split().str.len()

# 5. Analyze recognized word features
word_features = word_vectorizer.transform(df["email_text"])

df["recognized_word_features"] = word_features.getnnz(axis=1)

# 6. Analyze recognized character features
char_features = char_vectorizer.transform(df["email_text"])

df["recognized_character_features"] = char_features.getnnz(axis=1)

print("\nTotal missed emails:", len(df))

# 7. Display statistical summary
print("\n========== STATISTICS ==========")

print(
    df[
        [
            "character_count",
            "word_count",
            "recognized_word_features",
            "recognized_character_features"
        ]
    ].describe().round(2)
)

# 8. Display emails with lowest word feature counts
print("\n========== LOWEST WORD FEATURE COUNTS ==========")

lowest = df.sort_values(
    "recognized_word_features"
).head(10)

for number, (_, row) in enumerate(lowest.iterrows(), start=1):

    print(f"\nEMAIL {number}")

    print("Words:", row["word_count"])

    print(
        "Word features:",
        row["recognized_word_features"]
    )

    print(
        "Character features:",
        row["recognized_character_features"]
    )

    print(
        "Phishing probability:",
        round(row["phishing_probability"] * 100, 2),
        "%"
    )

    print("Preview:", row["email_text"][:400])

    print("-" * 50)

# 9. Analyze missed emails by phishing probability
print("\n========== PROBABILITY ANALYSIS ==========")

df["probability_group"] = pd.cut(
    df["phishing_probability"],
    bins=[0, 0.30, 0.40, 0.50],
    labels=[
        "Low Risk Score",
        "Medium Risk Score",
        "Near Decision Boundary"
    ],
    include_lowest=True
)

print("\nProbability group distribution:")

print(
    df["probability_group"].value_counts()
)

# 10. Display highest phishing probabilities
print("\n========== HIGHEST PHISHING PROBABILITY ==========")

highest = df.sort_values(
    "phishing_probability",
    ascending=False
).head(5)

for number, (_, row) in enumerate(highest.iterrows(), start=1):

    print(f"\nEMAIL {number}")

    print(
        "Phishing probability:",
        round(row["phishing_probability"] * 100, 2),
        "%"
    )

    print("Preview:", row["email_text"][:400])

    print("-" * 50)

# 11. Investigate suspicious email indicators

print("\n========== SUSPICIOUS PATTERN ANALYSIS ==========")

# URLs
df["url_count"] = df["email_text"].apply(
    lambda text: len(
        re.findall(r"https?://|www\.", text, flags=re.IGNORECASE)
    )
)

# Email addresses
df["email_address_count"] = df["email_text"].apply(
    lambda text: len(
        re.findall(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            text
        )
    )
)

# Numbers
df["number_count"] = df["email_text"].apply(
    lambda text: len(re.findall(r"\d+", text))
)

# Special characters
df["special_character_count"] = df["email_text"].apply(
    lambda text: len(
        re.findall(r"[^a-zA-Z0-9\s]", text)
    )
)

# Non-ASCII characters
df["non_ascii_count"] = df["email_text"].apply(
    lambda text: sum(1 for char in text if ord(char) > 127)
)

# Long random-looking character sequences
df["long_character_sequences"] = df["email_text"].apply(
    lambda text: len(
        re.findall(r"[A-Za-z0-9]{15,}", text)
    )
)

# Suspicious keyword indicators
suspicious_keywords = [
    "verify",
    "password",
    "account",
    "login",
    "bank",
    "urgent",
    "click",
    "confirm",
    "security",
    "payment",
    "suspended",
    "update"
]

def count_suspicious_keywords(text):

    text = text.lower()

    return sum(
        len(re.findall(r"\b" + re.escape(word) + r"\b", text))
        for word in suspicious_keywords
    )

df["suspicious_keyword_count"] = df["email_text"].apply(
    count_suspicious_keywords
)

# Display suspicious pattern statistics
pattern_columns = [
    "url_count",
    "email_address_count",
    "number_count",
    "special_character_count",
    "non_ascii_count",
    "long_character_sequences",
    "suspicious_keyword_count"
]

print("\nSuspicious indicator statistics:")

print(
    df[pattern_columns].describe().round(2)
)

# 12. Show emails containing URLs
print("\n========== EMAILS CONTAINING URLS ==========")

url_emails = df[df["url_count"] > 0]

print("Emails containing URLs:", len(url_emails))

for number, (_, row) in enumerate(
    url_emails.head(5).iterrows(),
    start=1
):

    print(f"\nEMAIL {number}")

    print("URL count:", row["url_count"])

    print("Preview:", row["email_text"][:400])

    print("-" * 50)

# 13. Save complete analysis
output_path = (
    "data/processed/combined_false_negative_patterns.csv"
)

df.to_csv(
    output_path,
    index=False
)

print("\n========== ANALYSIS SAVED ==========")

print("Total analyzed emails:", len(df))

print("Saved to:", output_path)

print("\nPHISHGUARD FALSE NEGATIVE ANALYSIS COMPLETED!")
