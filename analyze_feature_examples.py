
import pandas as pd

df = pd.read_csv("data/processed/cleaned_emails.csv")

keywords = [
    "enron",
    "2002",
    "2005",
    "your",
    "you",
    "hello",
    "free",
    "click here"
]

print("========== FEATURE CONTEXT INVESTIGATION ==========")

for keyword in keywords:

    matches = df[
        df["email_text"].str.contains(
            keyword,
            case=False,
            na=False,
            regex=False
        )
    ]

    print(f"\n\nFEATURE: {keyword}")
    print("Total matching emails:", len(matches))

    for label, category in [(0, "SAFE"), (1, "PHISHING")]:

        examples = matches[matches["label"] == label]

        print(f"\n--- {category} ---")
        print("Count:", len(examples))

        for i, email in enumerate(
            examples["email_text"].head(3),
            start=1
        ):
            print(f"\nExample {i}:")
            print(email[:500])
            print("-" * 40)

print("\nInvestigation completed!")
