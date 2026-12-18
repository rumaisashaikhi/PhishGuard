
import streamlit as st
import joblib
import re
from datetime import datetime

# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="PhishGuard | Email Security",
    page_icon="🛡️",
    layout="wide"
)

# ==========================================
# LOAD MODEL
# ==========================================

@st.cache_resource
def load_model():
    return joblib.load("models/phishguard_combined.pkl")


model = load_model()

# ==========================================
# SESSION STATE
# ==========================================

if "scan_history" not in st.session_state:
    st.session_state.scan_history = []

if "last_scan" not in st.session_state:
    st.session_state.last_scan = None


# ==========================================
# CREDENTIAL THEFT DETECTION
# ==========================================

def detect_credential_theft(email):

    text = email.lower()

    sensitive_terms = (
        r"(?:password|passcode|login credentials|"
        r"employee login|username|otp|one[- ]time password|"
        r"security code|verification code)"
    )

    request_verbs = (
        r"(?:send|share|provide|disclose|"
        r"email|text|forward|reply with|"
        r"give us|tell us|submit)"
    )

    patterns = [
        rf"\b{request_verbs}\b.{{0,120}}\b{sensitive_terms}\b",

        rf"\b(?:please\s+)?{request_verbs}\b.{{0,60}}\b(?:your|the|employee|account)\b.{{0,30}}\b{sensitive_terms}\b",

        rf"\b(?:we|hr|payroll|it|support|our team)\b.{{0,40}}\b(?:need|required|require|request|asking for)\b.{{0,60}}\b{sensitive_terms}\b",

        rf"\b{sensitive_terms}\b.{{0,50}}\b(?:must be sent|should be sent|send it to us|shared with us)\b"
    ]

    detected_requests = []

    negation_pattern = (
        r"\b(?:never|do not|don't|"
        r"should not|shouldn't|must not|mustn't|"
        r"cannot|can't|avoid|not to)\b"
        r"[\s\S]{0,60}$"
    )

    for pattern in patterns:

        for match in re.finditer(pattern, text):

            verb_match = re.search(
                rf"\b{request_verbs}\b",
                match.group(0)
            )

            if not verb_match:
                continue

            clause_start = max(
                text.rfind(".", 0, match.start()),
                text.rfind("!", 0, match.start()),
                text.rfind("?", 0, match.start()),
                text.rfind(";", 0, match.start()),
                text.rfind("\n", 0, match.start())
            ) + 1

            verb_start = match.start() + verb_match.start()

            preceding_text = text[
                clause_start:verb_start
            ]

            if re.search(
                negation_pattern,
                preceding_text
            ):
                continue

            detected_requests.append(
                match.group(0).strip()
            )

    return list(dict.fromkeys(detected_requests))


# ==========================================
# PROTECTIVE LANGUAGE DETECTION
# ==========================================

def detect_protective_warning(email):

    text = email.lower()

    protective_pattern = (
        r"\b(?:never|do not|don't|"
        r"should not|shouldn't|must not|mustn't|"
        r"cannot|can't|avoid)\b"
        r"[\s\S]{0,50}"
        r"\b(?:share|send|provide|disclose|"
        r"email|text|forward|reply with)\b"
        r"[\s\S]{0,100}"
        r"\b(?:passwords?|passcodes?|"
        r"login credentials|credentials|"
        r"otps?|one[- ]time passwords?|"
        r"security codes?|verification codes?)\b"
    )

    warnings = []

    for match in re.finditer(protective_pattern, text):

        warnings.append(match.group(0).strip())

    return list(dict.fromkeys(warnings))


# ==========================================
# SUSPICIOUS INDICATOR DETECTION
# ==========================================

def detect_indicators(email):

    text = email.lower()

    indicators = []

    patterns = {
        "Urgent language": [
            "urgent",
            "immediately",
            "act now",
            "suspended",
            "expires today",
            "action required",
            "limited time"
        ],

        "Credential-related language": [
            "password",
            "login credentials",
            "verify your account",
            "sign in",
            "one-time password",
            "otp",
            "security code"
        ],

        "Financial language": [
            "bank account",
            "payment",
            "refund",
            "wire transfer",
            "invoice",
            "credit card"
        ],

        "Suspicious link indicators": [
            "http://",
            "https://",
            "bit.ly",
            "tinyurl.com",
            "click here"
        ],

        "Attachment references": [
            "attached file",
            "open the attachment",
            "enable macros",
            ".exe",
            ".zip",
            ".docm"
        ]
    }

    for category, keywords in patterns.items():

        matches = [
            keyword
            for keyword in keywords
            if keyword in text
        ]

        if matches:

            indicators.append({
                "category": category,
                "matches": matches
            })

    return indicators


# ==========================================
# RISK LEVEL
# ==========================================

def get_risk_level(probability, credential_theft):

    if credential_theft:
        return "High", "🔴"

    elif probability >= 0.70:
        return "High", "🔴"

    elif probability >= 0.50:
        return "Elevated", "🟠"

    elif probability >= 0.30:
        return "Moderate", "🟡"

    else:
        return "Low", "🟢"


# ==========================================
# CUSTOM STYLING
# ==========================================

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


# ==========================================
# HEADER
# ==========================================

st.markdown(
    '<div class="main-title">🛡️ PhishGuard</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="subtitle">'
    'AI-Powered Phishing Email Detection System'
    '</div>',
    unsafe_allow_html=True
)

st.divider()


# ==========================================
# SIDEBAR
# ==========================================

with st.sidebar:

    st.title("🛡️ PhishGuard")
    st.caption("Email Security Platform")

    st.divider()

    st.markdown("### Model Information")

    st.write("Algorithm: Logistic Regression")
    st.write("Features: Word + Character TF-IDF")
    st.write("Training records: 14,016")
    st.write("Test accuracy: 98.52%")
    st.write("Phishing precision: 98.53%")
    st.write("Phishing recall: 97.48%")

    st.divider()

    st.markdown("### Detection Settings")

    st.write("ML decision threshold: 50%")
    st.write("Minimum text length: 5 words")
    st.write("Credential theft detection: Enabled")
    st.write("Protective language detection: Enabled")

    st.divider()

    st.caption("Model: Combined Word + Character")
    st.caption("PhishGuard | Version 3.4")


# ==========================================
# EMAIL SCANNER
# ==========================================

st.subheader("Email Threat Scanner")

st.write(
    "Paste an email message below to analyze its "
    "potential phishing risk."
)

email_text = st.text_area(
    "Email Content",
    height=250,
    placeholder="Paste your email content here..."
)

if st.button("🔍 Scan Email", use_container_width=True):

    if not email_text.strip():

        st.warning("Please enter email content first.")

    elif len(email_text.split()) < 5:

        st.warning(
            "Insufficient email content. "
            "Please provide at least 5 words."
        )

    else:

        # 1. MACHINE LEARNING PREDICTION

        probabilities = model.predict_proba([email_text])[0]

        phishing_probability = float(probabilities[1])

        ml_prediction = int(
            phishing_probability >= 0.50
        )

        ml_result = (
            "Phishing"
            if ml_prediction == 1
            else "Safe"
        )

        # 2. SECURITY RULES

        credential_requests = detect_credential_theft(
            email_text
        )

        credential_theft = len(credential_requests) > 0

        protective_warnings = detect_protective_warning(
            email_text
        )

        indicators = detect_indicators(email_text)

        # Do not apply a protective override if
        # other suspicious indicator categories exist.
        non_credential_indicators = [
            item for item in indicators
            if item["category"] != "Credential-related language"
        ]

        protective_override = (
            len(protective_warnings) > 0
            and not credential_theft
            and not non_credential_indicators
        )

        # 3. FINAL SECURITY ASSESSMENT

        if credential_theft:

            final_result = "Phishing"

            assessment_reason = (
                "The message appears to request sensitive "
                "authentication information."
            )

        elif protective_override:

            final_result = "Safe"

            assessment_reason = (
                "The message contains protective security "
                "advice against sharing passwords or "
                "authentication codes. No direct credential "
                "disclosure request or other suspicious "
                "indicator category was identified."
            )

        else:

            final_result = ml_result

            assessment_reason = (
                "No direct credential disclosure request "
                "or qualifying protective-language override "
                "was identified."
            )

        # 4. RISK ASSESSMENT

        risk_level, risk_icon = get_risk_level(
            phishing_probability,
            credential_theft
        )

        # 5. SCAN HISTORY

        scan_record = {
            "Time": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "ML Result": ml_result,
            "Final Assessment": final_result,
            "Risk": risk_level,
            "Phishing Probability": (
                f"{phishing_probability * 100:.2f}%"
            )
        }

        st.session_state.scan_history.insert(
            0,
            scan_record
        )

        # 6. SAVE LATEST SCAN

        st.session_state.last_scan = {
            "ml_prediction": ml_prediction,
            "ml_result": ml_result,
            "probabilities": probabilities,
            "phishing_probability": phishing_probability,
            "final_result": final_result,
            "assessment_reason": assessment_reason,
            "credential_theft": credential_theft,
            "credential_requests": credential_requests,
            "protective_warnings": protective_warnings,
            "protective_override": protective_override,
            "risk_level": risk_level,
            "risk_icon": risk_icon,
            "indicators": indicators
        }


# ==========================================
# SECURITY DASHBOARD
# ==========================================

total_scans = len(st.session_state.scan_history)

phishing_count = sum(
    item["Final Assessment"] == "Phishing"
    for item in st.session_state.scan_history
)

safe_count = sum(
    item["Final Assessment"] == "Safe"
    for item in st.session_state.scan_history
)

st.subheader("Security Overview")

col1, col2, col3 = st.columns(3)

col1.metric("Total Scanned", total_scans)
col2.metric("Phishing Detected", phishing_count)
col3.metric("Safe Emails", safe_count)

st.divider()


# ==========================================
# SCAN RESULTS
# ==========================================

if st.session_state.last_scan is not None:

    scan = st.session_state.last_scan

    st.subheader("Latest Scan Results")

    if scan["final_result"] == "Phishing":

        if scan["credential_theft"]:

            st.error(
                "🚨 CREDENTIAL THEFT ATTEMPT DETECTED"
            )

        else:

            st.error(
                "🚨 PHISHING EMAIL DETECTED"
            )

    else:

        st.success(
            "✅ EMAIL CLASSIFIED AS SAFE"
        )

    st.write(scan["assessment_reason"])

    col1, col2 = st.columns(2)

    col1.metric("ML Prediction", scan["ml_result"])

    col2.metric(
        "Final Security Assessment",
        scan["final_result"]
    )

    col1, col2 = st.columns(2)

    col1.metric(
        "Phishing Probability",
        f"{scan['phishing_probability'] * 100:.2f}%"
    )

    col2.metric(
        "ML Risk Level",
        f"{scan['risk_icon']} {scan['risk_level']}"
    )

    st.progress(scan["phishing_probability"])

    st.caption(
        "Phishing probability is the ML model's estimated score. "
        "The final assessment can also include security-rule "
        "overrides. ML risk level remains based on the model score."
    )

    # PROTECTIVE LANGUAGE DETAILS

    if scan["protective_override"]:

        st.subheader("🛡️ Protective Language Analysis")

        st.success(
            "This message appears to advise employees "
            "against disclosing sensitive authentication information."
        )

        st.write("**Detected protective wording:**")

        for warning in scan["protective_warnings"]:
            st.write(f"• {warning}")

        st.info(
            "A protective-language override was applied. "
            "The ML model's original prediction is still shown "
            "separately above."
        )

    # CREDENTIAL THEFT DETAILS

    if scan["credential_theft"]:

        st.subheader("🚨 Credential Theft Analysis")

        st.error(
            "This message contains a request to disclose "
            "sensitive authentication information."
        )

        st.write("**Detected request patterns:**")

        for request in scan["credential_requests"]:
            st.write(f"• {request}")

        st.warning(
            "Legitimate HR, payroll and IT personnel should "
            "never ask employees to disclose their passwords "
            "or one-time security codes."
        )

    # SUSPICIOUS INDICATORS

    st.subheader("Suspicious Indicators")

    if scan["indicators"]:

        for indicator in scan["indicators"]:

            st.markdown(f"**{indicator['category']}**")

            st.write(", ".join(indicator["matches"]))

    else:

        st.info(
            "No indicators from the basic keyword checks were detected."
        )

    st.caption(
        "Keyword indicators are supporting signals, not proof "
        "of phishing. Their absence does not guarantee safety."
    )

    # TECHNICAL DETAILS

    with st.expander("View Technical Prediction Details"):

        st.write("ML prediction:", scan["ml_result"])
        st.write("Final assessment:", scan["final_result"])

        st.write(
            "Safe email probability:",
            f"{scan['probabilities'][0] * 100:.2f}%"
        )

        st.write(
            "Phishing email probability:",
            f"{scan['probabilities'][1] * 100:.2f}%"
        )

        st.write("ML decision threshold: 50%")

        st.write(
            "Credential theft rule triggered:",
            "Yes" if scan["credential_theft"] else "No"
        )

        st.write(
            "Protective language override:",
            "Yes" if scan["protective_override"] else "No"
        )

        st.write(
            "Model: Combined Word + Character TF-IDF"
        )


# ==========================================
# SCAN HISTORY
# ==========================================

st.divider()

st.subheader("📋 Recent Scan History")

if st.session_state.scan_history:

    st.dataframe(
        st.session_state.scan_history,
        use_container_width=True,
        hide_index=True
    )

    if st.button("🗑️ Clear Scan History"):

        st.session_state.scan_history = []
        st.session_state.last_scan = None

        st.rerun()

else:

    st.info(
        "No emails have been scanned in this session yet."
    )


# ==========================================
# FOOTER
# ==========================================

st.divider()

st.caption(
    "PhishGuard is a research prototype. "
    "Always verify suspicious messages independently."
)
