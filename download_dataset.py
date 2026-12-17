
from datasets import load_dataset
import pandas as pd

print("Downloading PhishGuard email dataset...")

# Load the public dataset
dataset = load_dataset(
    "zefang-liu/phishing-email-dataset",
    split="train"
)

# Convert to Pandas DataFrame
df = dataset.to_pandas()

# Save original dataset
df.to_csv(
    "data/raw/phishing_emails.csv",
    index=False
)

print("\nDataset downloaded successfully!")
print("Total emails:", len(df))
print("\nDataset columns:")
print(df.columns.tolist())

print("\nEmail categories:")
print(df["Email Type"].value_counts())

print("\nFirst 5 records:")
print(df[["Email Text", "Email Type"]].head())
