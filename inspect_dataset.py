
import pandas as pd

# Load our downloaded dataset
df = pd.read_csv("data/raw/phishing_emails.csv")

print("========== PHISHGUARD DATASET REPORT ==========")

# 1. Dataset size
print("\n1. Dataset Shape:")
print(df.shape)

# 2. Column information
print("\n2. Dataset Columns:")
print(df.columns.tolist())

# 3. Missing values
print("\n3. Missing Values:")
print(df.isnull().sum())

# 4. Duplicate records
print("\n4. Duplicate Records:")
print(df.duplicated().sum())

# 5. Email category distribution
print("\n5. Email Categories:")
print(df["Email Type"].value_counts())

# 6. Sample emails
print("\n6. Sample Email Records:")
print(df[["Email Text", "Email Type"]].head(3))

print("\n========== REPORT COMPLETED ==========")
