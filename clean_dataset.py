
import pandas as pd

print("PHISHGUARD: DATA CLEANING STARTED")

# Load original dataset
df = pd.read_csv("data/raw/phishing_emails.csv")

original_records = len(df)

print("\nOriginal records:", original_records)

# 1. Remove missing email content
df = df.dropna(subset=["Email Text"]).copy()

# 2. Remove empty email content
df["Email Text"] = df["Email Text"].astype(str).str.strip()
df = df[df["Email Text"] != ""].copy()

# 3. Standardize labels
df["Email Type"] = df["Email Type"].astype(str).str.strip()

# 4. Convert labels into numerical values
# 0 = Safe Email
# 1 = Phishing Email

df["label"] = df["Email Type"].map({
    "Safe Email": 0,
    "Phishing Email": 1
})

# Check for unexpected labels
if df["label"].isna().any():
    raise ValueError("Unexpected email category found!")

# 5. Remove conflicting email labels
conflicts = df.groupby("Email Text")["label"].nunique()
conflicting_emails = conflicts[conflicts > 1].index

print("\nConflicting emails:", len(conflicting_emails))

df = df[~df["Email Text"].isin(conflicting_emails)].copy()

# 6. Remove extremely large emails
df["email_length"] = df["Email Text"].str.len()

large_emails = (df["email_length"] > 1_000_000).sum()

print("Extremely large emails removed:", large_emails)

df = df[df["email_length"] <= 1_000_000].copy()

# 7. Remove duplicate email content
duplicates = df["Email Text"].duplicated().sum()

print("\nDuplicate email content:", duplicates)

df = df.drop_duplicates(subset=["Email Text"]).copy()

# 8. Keep required columns
clean_df = df[["Email Text", "label"]].copy()

clean_df.columns = ["email_text", "label"]

# 9. Save cleaned dataset
clean_df.to_csv(
    "data/processed/cleaned_emails.csv",
    index=False
)

print("\n========== CLEANING COMPLETED ==========")

print("Original records:", original_records)
print("Final records:", len(clean_df))
print("Records removed:", original_records - len(clean_df))

print("\nFinal category distribution:")
print(clean_df["label"].value_counts())

print("\nSaved to: data/processed/cleaned_emails.csv")