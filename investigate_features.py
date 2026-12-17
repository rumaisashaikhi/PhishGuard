
import pandas as pd

df = pd.read_csv("data/processed/cleaned_emails.csv")

# Words/features identified during model investigation
keywords = ["friend", "hello", "you", "your", "urgent", "account", "bank"]

print("========== PHISHGUARD FEATURE INVESTIGATION ==========")

for word in keywords:

    matches = df[
        df["email_text"].str.contains(
            rf"\b{word}\b",
            case=False,
            na=False,
            regex=True
        )
    ]

    print(f"\nKeyword: {word}")
    print("Total emails containing word:", len(matches))

    if len(matches) > 0:
        print("\nLabel distribution:")
        print(
            matches["label"]
            .value_counts()
            .rename(index={0: "Safe", 1: "Phishing"})
        )

        print("\nPercentage distribution:")
        print(
            (matches["label"].value_counts(normalize=True) * 100)
            .round(2)
        )

print("\nInvestigation completed!")
