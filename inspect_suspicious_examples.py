
import pandas as pd

df = pd.read_csv("data/processed/cleaned_emails.csv")

keywords = ["hello", "friend"]

print("========== SUSPICIOUS TRAINING EXAMPLES ==========")

for keyword in keywords:

    print(f"\n\n========== KEYWORD: {keyword.upper()} ==========")

    matches = df[
        df["email_text"].str.contains(
            rf"\b{keyword}\b",
            case=False,
            na=False,
            regex=True
        )
    ]

    for label, category in [(0, "SAFE"), (1, "PHISHING")]:

        examples = matches[matches["label"] == label]

        print(f"\n--- {category} EXAMPLES ---")
        print("Total:", len(examples))

        for i, email in enumerate(
            examples["email_text"].head(5),
            start=1
        ):
            print(f"\nExample {i}:")
            print(email[:700])
            print("-" * 50)

print("\nInvestigation completed!")
