
import pandas as pd

df = pd.read_csv("data/raw/phishing_emails.csv")

# Clean text temporarily for investigation
df["Email Text"] = df["Email Text"].fillna("").astype(str).str.strip()

print("========== PHISHGUARD DATA INVESTIGATION ==========")

# 1. Find emails with conflicting labels
valid = df[df["Email Text"] != ""]
label_counts = valid.groupby("Email Text")["Email Type"].nunique()
conflicting_texts = label_counts[label_counts > 1].index

print("\n1. CONFLICTING EMAILS:", len(conflicting_texts))

for i, email in enumerate(conflicting_texts, start=1):
    records = valid[valid["Email Text"] == email]
    print(f"\nConflict {i}")
    print("Labels:", records["Email Type"].unique())
    print("Email preview:", email[:500])

# 2. Find the 10 longest emails
df["email_length"] = df["Email Text"].str.len()

print("\n2. TEN LONGEST EMAILS:")

longest = df.nlargest(10, "email_length")

for index, row in longest.iterrows():
    print("\n------------------------------")
    print("Original row:", index)
    print("Length:", row["email_length"])
    print("Label:", row["Email Type"])
    print("Preview:", row["Email Text"][:300])

print("\nInvestigation completed!")
