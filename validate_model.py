
import pandas as pd
import joblib

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

print("========== PHISHGUARD ADVANCED VALIDATION ==========")

# 1. Load combined model
model = joblib.load("models/phishguard_combined.pkl")

print("\nCombined model loaded successfully.")

# Labels:
# 0 = Safe Email
# 1 = Phishing Email

# 2. Create 50 challenging test emails
# These are manually written synthetic examples.
# They are not taken from the training dataset.

test_emails = [

    # ================= SAFE EMAILS: 25 =================

    {
        "email_text": "Dear customer, your monthly bank statement is now available in your online banking account. Regards, Customer Support.",
        "expected_label": 0,
        "category": "Legitimate bank notification"
    },
    {
        "email_text": "Your scheduled payment of 5000 PKR was successfully processed. Thank you for using our banking service.",
        "expected_label": 0,
        "category": "Legitimate payment"
    },
    {
        "email_text": "Hi Ahmed, please review the attached project report before our meeting tomorrow.",
        "expected_label": 0,
        "category": "Business communication"
    },
    {
        "email_text": "Your password was successfully changed. If you made this change, no further action is required.",
        "expected_label": 0,
        "category": "Legitimate password notification"
    },
    {
        "email_text": "Thank you for subscribing to our monthly technology newsletter. Read our latest articles at https://example.com/news.",
        "expected_label": 0,
        "category": "Newsletter with URL"
    },
    {
        "email_text": "Dear team, the office will remain closed on Friday due to scheduled maintenance.",
        "expected_label": 0,
        "category": "Office announcement"
    },
    {
        "email_text": "Your electricity bill for December is available. Please visit the official customer portal to view your statement.",
        "expected_label": 0,
        "category": "Legitimate billing"
    },
    {
        "email_text": "Hello Sara, I have attached the meeting minutes and action items from today's discussion.",
        "expected_label": 0,
        "category": "Business attachment"
    },
    {
        "email_text": "Your delivery is scheduled for tomorrow. You can check the shipment progress using the tracking page on our official website.",
        "expected_label": 0,
        "category": "Delivery notification"
    },
    {
        "email_text": "We received your support request. Our technical team will respond within two working days.",
        "expected_label": 0,
        "category": "Customer support"
    },
    {
        "email_text": "The quarterly financial report has been uploaded to the company SharePoint folder.",
        "expected_label": 0,
        "category": "Internal company update"
    },
    {
        "email_text": "Dear member, your appointment is confirmed for Monday at 10 AM. Please arrive fifteen minutes early.",
        "expected_label": 0,
        "category": "Appointment confirmation"
    },
    {
        "email_text": "Your account login was successful from your registered device. Contact support if you do not recognize this activity.",
        "expected_label": 0,
        "category": "Legitimate login alert"
    },
    {
        "email_text": "Please find the training schedule attached. Let me know if you need any changes.",
        "expected_label": 0,
        "category": "Training communication"
    },
    {
        "email_text": "The software update is ready. You can read the release notes at https://example.com/releases.",
        "expected_label": 0,
        "category": "Software update with URL"
    },
    {
        "email_text": "Hi team, please share your availability for next week's project planning session.",
        "expected_label": 0,
        "category": "Meeting request"
    },
    {
        "email_text": "Your refund request has been received. We will notify you once the review is complete.",
        "expected_label": 0,
        "category": "Legitimate refund update"
    },
    {
        "email_text": "Dear employee, your annual leave balance has been updated in the HR portal.",
        "expected_label": 0,
        "category": "HR notification"
    },
    {
        "email_text": "Thank you for contacting us. Your reference number is 483920. Please keep it for future communication.",
        "expected_label": 0,
        "category": "Support reference"
    },
    {
        "email_text": "The network maintenance activity has been completed successfully. All office services are operational.",
        "expected_label": 0,
        "category": "IT notification"
    },
    {
        "email_text": "Hi, are we still meeting for lunch tomorrow? Please confirm when you get a chance.",
        "expected_label": 0,
        "category": "Casual communication"
    },
    {
        "email_text": "Your monthly subscription will renew on January 5 according to your selected payment plan.",
        "expected_label": 0,
        "category": "Subscription reminder"
    },
    {
        "email_text": "Please review the updated security policy on the company intranet and share your feedback.",
        "expected_label": 0,
        "category": "Security policy update"
    },
    {
        "email_text": "We have received your job application. Our recruitment team will contact shortlisted candidates.",
        "expected_label": 0,
        "category": "Recruitment notification"
    },
    {
        "email_text": "The invoice for your recent purchase is attached. Please contact our accounts department if you notice any discrepancy.",
        "expected_label": 0,
        "category": "Legitimate invoice"
    },

    # ================= PHISHING EMAILS: 25 =================

    {
        "email_text": "Your bank account will be permanently blocked unless you provide your online banking password immediately.",
        "expected_label": 1,
        "category": "Bank impersonation"
    },
    {
        "email_text": "We noticed unusual activity. Open https://example.com/verify and enter your account credentials to restore access.",
        "expected_label": 1,
        "category": "Credential theft"
    },
    {
        "email_text": "Your mailbox storage is full. Send your password to our administrator to prevent email deactivation.",
        "expected_label": 1,
        "category": "Email account theft"
    },
    {
        "email_text": "I am the company director. Purchase gift cards immediately and send me the codes. Keep this request confidential.",
        "expected_label": 1,
        "category": "Business email compromise"
    },
    {
        "email_text": "Your salary payment is pending. Reply with your bank account number, PIN and verification code to receive it.",
        "expected_label": 1,
        "category": "Financial information theft"
    },
    {
        "email_text": "Your account access has been restricted. Visit https://example.com/login immediately to confirm your identity.",
        "expected_label": 1,
        "category": "Fake login page"
    },
    {
        "email_text": "Congratulations, you have been selected for a prize. Pay a small processing fee to receive your reward.",
        "expected_label": 1,
        "category": "Prize scam"
    },
    {
        "email_text": "Please review this document and enable macros to view the protected information.",
        "expected_label": 1,
        "category": "Malicious attachment lure"
    },
    {
        "email_text": "Your payment failed. Reply with your full card number, expiry date and security code to complete the transaction.",
        "expected_label": 1,
        "category": "Payment information theft"
    },
    {
        "email_text": "IT department notice: We need your current password to complete an urgent security audit.",
        "expected_label": 1,
        "category": "IT impersonation"
    },
    {
        "email_text": "Your tax refund is waiting. Submit your personal details and banking information to receive the money.",
        "expected_label": 1,
        "category": "Tax refund scam"
    },
    {
        "email_text": "The CEO has approved an urgent confidential transfer. Send the funds to the new account details below.",
        "expected_label": 1,
        "category": "Fake executive request"
    },
    {
        "email_text": "Your cloud account will expire today. Confirm your password and recovery code to avoid losing your files.",
        "expected_label": 1,
        "category": "Cloud account theft"
    },
    {
        "email_text": "We could not deliver your parcel. Pay the outstanding fee using this unverified payment page: https://example.com/parcel.",
        "expected_label": 1,
        "category": "Delivery fee scam"
    },
    {
        "email_text": "Dear user, your account has been selected for a mandatory verification. Provide your password and one time code.",
        "expected_label": 1,
        "category": "Verification scam"
    },
    {
        "email_text": "Can you help me with something? I am travelling and need you to transfer money to this account urgently.",
        "expected_label": 1,
        "category": "Impersonation without keywords"
    },
    {
        "email_text": "Please open the attached invoice and sign in to your email account to view the document.",
        "expected_label": 1,
        "category": "Document phishing"
    },
    {
        "email_text": "Your payroll details have changed. Send your employee login and password so we can verify the update.",
        "expected_label": 1,
        "category": "Payroll impersonation"
    },
    {
        "email_text": "We are unable to process your account. Reply with your banking PIN to complete a routine verification.",
        "expected_label": 1,
        "category": "Banking PIN theft"
    },
    {
        "email_text": "Your social media profile has received a complaint. Provide your login details to prevent permanent removal.",
        "expected_label": 1,
        "category": "Social media impersonation"
    },
    {
        "email_text": "Kindly send the six digit code you just received. I need it to finish setting up your account.",
        "expected_label": 1,
        "category": "Verification code theft"
    },
    {
        "email_text": "Your business account needs reactivation. Visit https://example.com/secure and submit your login information.",
        "expected_label": 1,
        "category": "Business account phishing"
    },
    {
        "email_text": "We have an important confidential matter. Please send your personal identification details and bank information.",
        "expected_label": 1,
        "category": "Personal data theft"
    },
    {
        "email_text": "Your recent transaction is under investigation. Provide your card PIN and password to cancel the transaction.",
        "expected_label": 1,
        "category": "Transaction scam"
    },
    {
        "email_text": "Please update your account recovery details using this link. Failure to respond will result in account closure.",
        "expected_label": 1,
        "category": "Account recovery phishing"
    }
]

# 3. Convert test examples into a DataFrame
df = pd.DataFrame(test_emails)

X_test = df["email_text"]
y_expected = df["expected_label"]

print("\nTotal test emails:", len(df))
print("Safe emails:", (y_expected == 0).sum())
print("Phishing emails:", (y_expected == 1).sum())

# 4. Generate predictions
predictions = model.predict(X_test)

probabilities = model.predict_proba(X_test)[:, 1]

df["predicted_label"] = predictions
df["phishing_probability"] = probabilities

# 5. Compare expected and predicted labels
df["prediction_result"] = (
    df["expected_label"] == df["predicted_label"]
).map({
    True: "CORRECT",
    False: "INCORRECT"
})

# 6. Display individual results
print("\n========== INDIVIDUAL TEST RESULTS ==========")

for index, row in df.iterrows():

    expected = (
        "Phishing" if row["expected_label"] == 1 else "Safe"
    )

    predicted = (
        "Phishing" if row["predicted_label"] == 1 else "Safe"
    )

    print(f"\nEMAIL {index + 1}")
    print("Category:", row["category"])
    print("Expected:", expected)
    print("Predicted:", predicted)

    print(
        "Phishing probability:",
        round(row["phishing_probability"] * 100, 2),
        "%"
    )

    print("Result:", row["prediction_result"])
    print("Email:", row["email_text"])
    print("-" * 60)

# 7. Overall evaluation
accuracy = accuracy_score(y_expected, predictions)

matrix = confusion_matrix(
    y_expected,
    predictions,
    labels=[0, 1]
)

correct = (
    df["prediction_result"] == "CORRECT"
).sum()

incorrect = (
    df["prediction_result"] == "INCORRECT"
).sum()

print("\n========== ADVANCED VALIDATION SUMMARY ==========")

print("Total test emails:", len(df))
print("Correct predictions:", correct)
print("Incorrect predictions:", incorrect)

print(
    "Validation accuracy:",
    round(accuracy * 100, 2),
    "%"
)

print("\nConfusion Matrix:")
print(matrix)

print("\nClassification Report:")

print(
    classification_report(
        y_expected,
        predictions,
        labels=[0, 1],
        target_names=["Safe Email", "Phishing Email"],
        zero_division=0
    )
)

# 8. Category-wise performance
print("\n========== CATEGORY-WISE RESULTS ==========")

category_results = df.groupby("category").agg(
    total_emails=("prediction_result", "count"),
    correct=("prediction_result", lambda x: (x == "CORRECT").sum())
)

category_results["accuracy"] = (
    category_results["correct"] /
    category_results["total_emails"] * 100
).round(2)

print(category_results.to_string())

# 9. Show incorrect predictions
print("\n========== INCORRECT PREDICTIONS ==========")

mistakes = df[
    df["prediction_result"] == "INCORRECT"
]

if len(mistakes) == 0:
    print("No incorrect predictions found.")
else:
    for _, row in mistakes.iterrows():

        print("\nCategory:", row["category"])
        print("Expected label:", row["expected_label"])
        print("Predicted label:", row["predicted_label"])

        print(
            "Phishing probability:",
            round(row["phishing_probability"] * 100, 2),
            "%"
        )

        print("Email:", row["email_text"])

# 10. Save complete results
output_path = (
    "data/processed/advanced_validation_results.csv"
)

df.to_csv(output_path, index=False)

print("\nResults saved to:", output_path)

print("\n========== ADVANCED VALIDATION COMPLETED ==========")
