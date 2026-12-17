
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

# Load original and cleaned datasets
raw = pd.read_csv("data/raw/phishing_emails.csv")
df = pd.read_csv("data/processed/cleaned_emails.csv")

print("========== PHISHGUARD DATA ANALYSIS ==========")

# 1. Check empty and missing emails
missing = raw["Email Text"].isna().sum()
empty = (
    raw["Email Text"]
    .fillna("")
    .astype(str)
    .str.strip()
    .eq("")
    .sum()
)

print("\nMissing emails:", missing)
print("Empty or blank emails (including missing):", empty)

# 2. Check duplicate email content
duplicates = raw["Email Text"].duplicated().sum()
print("\nDuplicate email content:", duplicates)

# 3. Check conflicting labels
valid = raw.dropna(subset=["Email Text", "Email Type"]).copy()
valid["Email Text"] = valid["Email Text"].astype(str).str.strip()
valid = valid[valid["Email Text"] != ""]

label_counts = valid.groupby("Email Text")["Email Type"].nunique()
conflicts = (label_counts > 1).sum()

print("Email texts with conflicting labels:", conflicts)

# 4. Check final dataset size
print("\nOriginal records:", len(raw))
print("Cleaned records:", len(df))
print("Records removed:", len(raw) - len(df))

# 5. Email length analysis
df["email_length"] = df["email_text"].astype(str).str.len()

print("\nEmail length statistics:")
print(df.groupby("label")["email_length"].describe())

# 6. Visualise category distribution
plt.figure(figsize=(8, 5))
sns.countplot(data=df, x="label")
plt.title("PhishGuard: Email Category Distribution")
plt.xlabel("0 = Safe, 1 = Phishing")
plt.ylabel("Number of Emails")
plt.savefig("data/processed/category_distribution.png")
plt.close()

# 7. Visualise email length
plt.figure(figsize=(9, 5))
sns.boxplot(data=df, x="label", y="email_length")
plt.title("Email Length: Safe vs Phishing")
plt.xlabel("0 = Safe, 1 = Phishing")
plt.ylabel("Characters")
plt.ylim(0, df["email_length"].quantile(0.95))
plt.savefig("data/processed/email_length.png")
plt.close()

print("\nAnalysis completed!")
print("Charts saved in data/processed/")
