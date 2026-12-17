
import streamlit as st
import joblib
from datetime import datetime

# Page configuration
st.set_page_config(
    page_title="PhishGuard | Email Security",
    page_icon="🛡️",
    layout="wide"
)

# Load trained model
@st.cache_resource
def load_model():
    return joblib.load("models/phishguard_baseline.pkl")

model = load_model()

# Initialize scan history
if "scan_history" not in st.session_state:
    st.session_state.scan_history = []

# Custom styling
st.markdown("""
<style>
.stApp {
    background-color: #0b1020;
    color: #ffffff;
}
.main-title {
    font-size: 42px;
    font-weight: 800;
    color: #a78bfa;
}
.subtitle {
    color: #a1a1aa;
    font-size: 16px;
}
</style>
""", unsafe_allow_html=True)

# Header
st.markdown(
    '<div class="main-title">🛡️ PhishGuard</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="subtitle">AI-Powered Phishing Email Detection System</div>',
    unsafe_allow_html=True
)

st.divider()

# Sidebar
with st.sidebar:
    st.title("🛡️ PhishGuard")
    st.caption("Email Security Platform")
    st.divider()

    st.markdown("### Model Information")
    st.write("Algorithm: Logistic Regression")
    st.write("Features: TF-IDF")
    st.write("Training records: 14,016")
    st.write("Test accuracy: 98.09%")
    st.write("Minimum text length: 5 words")

    st.divider()
    st.caption("PhishGuard | Version 1.2")

# Security metrics
total_scans = len(st.session_state.scan_history)

phishing_count = sum(
    item["Result"] == "Phishing"
    for item in st.session_state.scan_history
)

safe_count = sum(
    item["Result"] == "Safe"
    for item in st.session_state.scan_history
)

st.subheader("Security Overview")

col1, col2, col3 = st.columns(3)

col1.metric("Total Scanned", total_scans)
col2.metric("Phishing Detected", phishing_count)
col3.metric("Safe Emails", safe_count)

st.divider()

# Main scanner
st.subheader("Email Threat Scanner")

st.write(
    "Paste an email message below to analyze its potential phishing risk."
)

email_text = st.text_area(
    "Email Content",
    height=250,
    placeholder="Paste your email content here..."
)

if st.button("🔍 Scan Email", use_container_width=True):

    if not email_text.strip():
        st.warning("Please enter email content first.")

    else:
        word_count = len(email_text.split())

        # Check whether enough text is available
        if word_count < 5:
            st.warning(
                "Insufficient email content. Please provide "
                "a longer message for meaningful analysis."
            )

        else:
            # Model prediction
            prediction = model.predict([email_text])[0]
            probabilities = model.predict_proba([email_text])[0]
            confidence = probabilities[prediction] * 100

            result = "Phishing" if prediction == 1 else "Safe"

            # Save scan information
            scan_record = {
                "Time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "Result": result,
                "Confidence": f"{confidence:.2f}%"
            }

            st.session_state.scan_history.insert(0, scan_record)

            # Display results
            st.divider()
            st.subheader("Scan Results")

            if prediction == 1:
                st.error("🚨 PHISHING EMAIL DETECTED")
                st.write(
                    "This email contains patterns associated "
                    "with phishing emails."
                )
            else:
                st.success("✅ EMAIL CLASSIFIED AS SAFE")
                st.write(
                    "The model classified this email as safe. "
                    "This does not guarantee that it is harmless."
                )

            st.metric("Model Confidence", f"{confidence:.2f}%")

            st.progress(float(confidence / 100))

            st.caption(
                "Confidence represents the model's prediction "
                "probability, not a verified security guarantee."
            )

            # Technical details
            with st.expander("View technical prediction details"):

                st.write("Predicted class:", int(prediction))

                st.write(
                    "Safe email probability:",
                    f"{probabilities[0] * 100:.2f}%"
                )

                st.write(
                    "Phishing email probability:",
                    f"{probabilities[1] * 100:.2f}%"
                )

                st.divider()
                st.write("DEBUG — Raw probabilities:", probabilities)

# Scan history
st.divider()
st.subheader("📋 Recent Scan History")

if st.session_state.scan_history:

    for item in st.session_state.scan_history:
        st.write(
            f"🕒 {item['Time']} | "
            f"Result: {item['Result']} | "
            f"Confidence: {item['Confidence']}"
        )

    st.divider()

    if st.button("🗑️ Clear Scan History"):
        st.session_state.scan_history = []
        st.rerun()

else:
    st.info("No emails have been scanned in this session yet.")

st.divider()

st.caption(
    "PhishGuard is a research prototype. Always verify suspicious "
    "messages independently."
)
