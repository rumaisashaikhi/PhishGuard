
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
# REMOVE DUPLICATE / OVERLAPPING MATCHES
# ==========================================

def remove_overlapping_matches(matches):

    unique_matches = list(dict.fromkeys(
        item.strip() for item in matches if item.strip()
    ))

    filtered_matches = []

    for current in unique_matches:

        current_normalized = re.sub(
            r"\s+", " ", current.lower()
        ).strip()

        is_contained = False

        for other in unique_matches:

            if current == other:
                continue

            other_normalized = re.sub(
                r"\s+", " ", other.lower()
            ).strip()

            if current_normalized in other_normalized:
                is_contained = True
                break

        if not is_contained:
            filtered_matches.append(current)

    return filtered_matches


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

            preceding_text = text[clause_start:verb_start]

            if re.search(negation_pattern, preceding_text):
                continue

            detected_requests.append(match.group(0).strip())

    return remove_overlapping_matches(detected_requests)


# ==========================================
# PROTECTIVE LANGUAGE DETECTION
# ==========================================

def detect_protective_warning(email):

    text = email.lower()

    action_words = (
        r"(?:share|shared|sharing|send|sent|sending|"
        r"provide|provided|providing|disclose|disclosed|"
        r"disclosing|email|emailed|text|forward|forwarded|"
        r"submit|submitted|reveal|revealed)"
    )

    sensitive_terms = (
        r"(?:passwords?|passcodes?|"
        r"login credentials|credentials|"
        r"otps?|one[- ]time passwords?|"
        r"security codes?|verification codes?|"
        r"authentication codes?)"
    )

    active_patterns = [
        rf"\b(?:never|do not|don't|"
        rf"should not|shouldn't|must not|mustn't|"
        rf"cannot|can't|avoid)\b"
        rf"[\s\S]{{0,60}}"
        rf"\b{action_words}\b"
        rf"[\s\S]{{0,100}}"
        rf"\b{sensitive_terms}\b",

        rf"\b{sensitive_terms}\b"
        rf"[\s\S]{{0,80}}"
        rf"\b(?:must|should|can|may)\b"
        rf"[\s\S]{{0,25}}"
        rf"\b(?:never|not|n't)\b"
        rf"[\s\S]{{0,30}}"
        rf"\b(?:be\s+)?(?:shared|sent|provided|disclosed|"
        rf"emailed|forwarded|submitted|revealed)\b",

        rf"\b{sensitive_terms}\b"
        rf"[\s\S]{{0,50}}"
        rf"\b(?:are|is|should|must|ought)\b"
        rf"[\s\S]{{0,30}}"
        rf"\b(?:never|not|n't)\b"
        rf"[\s\S]{{0,30}}"
        rf"\b(?:shared|sent|provided|disclosed|revealed)\b"
    ]

    warnings = []

    for pattern in active_patterns:

        for match in re.finditer(pattern, text):
            warnings.append(match.group(0).strip())

    return remove_overlapping_matches(warnings)


# ==========================================
# LEGITIMATE PASSWORD-CHANGE NOTIFICATION
# ==========================================

def detect_legitimate_password_notification(email):

    text = email.lower()

    successful_change_patterns = [
        r"\bpassword\s+(?:was\s+)?successfully\s+changed\b",
        r"\byour\s+password\s+has\s+been\s+changed\b",
        r"\bpassword\s+change\s+(?:was\s+)?successful\b",
        r"\byour\s+password\s+change\s+is\s+complete\b"
    ]

    independent_action_patterns = [
        r"\bif\s+you\s+did\s+not\s+(?:make|request|initiate)\s+"
        r"(?:this\s+)?(?:change|request)\b",

        r"\bif\s+you\s+don't\s+recognize\s+this\s+change\b",

        r"\bif\s+this\s+wasn't\s+you\b",

        r"\bif\s+you\s+didn't\s+change\s+your\s+password\b"
    ]

    official_support_patterns = [
        r"\bofficial\s+(?:company\s+)?portal\b",
        r"\bofficial\s+(?:company\s+)?website\b",
        r"\bcontact\s+(?:the\s+)?(?:it\s+)?helpdesk\b",
        r"\bcontact\s+(?:your\s+)?it\s+support\b",
        r"\bcontact\s+support\s+through\b"
    ]

    has_successful_change = any(
        re.search(pattern, text)
        for pattern in successful_change_patterns
    )

    has_independent_action_warning = any(
        re.search(pattern, text)
        for pattern in independent_action_patterns
    )

    has_official_support = any(
        re.search(pattern, text)
        for pattern in official_support_patterns
    )

    # Require a successful password-change notification
    # and at least one independent security context signal.

    if (
        has_successful_change
        and (
            has_independent_action_warning
            or has_official_support
        )
    ):

        return [
            "Successful password-change notification",
            "Independent security guidance or official support reference"
        ]

    return []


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
            "limited time",
            "without delay"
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

        "Payroll and salary context": [
            "payroll",
            "salary",
            "salary statement",
            "monthly salary",
            "salary details",
            "salary information",
            "payslip",
            "pay slip",
            "employee salary"
        ],

        "Suspicious link indicators": [
            "http://",
            "https://",
            "bit.ly",
            "tinyurl.com",
            "click here"
        ],

        "Attachment references": [
            "attached document",
            "attached file",
            "attached statement",
            "attached payslip",
            "attached invoice",
            "download the attachment",
            "download attached",
            "download the attached",
            "open the attachment",
            "open attached",
            "view the attached",
            "see attached",
            "attachment included",
            "file attached",
            "enable macros",
            ".exe",
            ".zip",
            ".docm"
        ]
    }

    for category, keywords in patterns.items():

        matches = []

        for keyword in keywords:

            pattern = (
                r"(?<!\w)"
                + re.escape(keyword)
                + r"(?!\w)"
            )

            if re.search(pattern, text):
                matches.append(keyword)

        if matches:

            indicators.append({
                "category": category,
                "matches": matches
            })

    return indicators


# ==========================================
# ML RISK LEVEL
# ==========================================

def get_risk_level(probability):

    if probability >= 0.70:
        return "High", "🔴"

    elif probability >= 0.50:
        return "Elevated", "🟠"

    elif probability >= 0.30:
        return "Moderate", "🟡"

    else:
        return "Low", "🟢"


# ==========================================
# SECURITY DECISION ENGINE
# ==========================================

def get_security_decision(
    phishing_probability,
    credential_theft,
    protective_warnings,
    indicators,
    legitimate_password_notification
):

    categories = [
        item["category"]
        for item in indicators
    ]

    # Rule 1: Direct credential disclosure request

    if credential_theft:

        return (
            "Phishing",
            "Credential disclosure request detected."
        )

    # Rule 2: Attachment combined with payroll
    # or financial context, even without urgency.

    has_attachment = (
        "Attachment references" in categories
    )

    has_urgency = (
        "Urgent language" in categories
    )

    has_payroll_context = (
        "Payroll and salary context" in categories
    )

    has_financial_context = (
        "Financial language" in categories
    )

    has_suspicious_link = (
        "Suspicious link indicators" in categories
    )

    has_sensitive_context = (
        has_payroll_context or has_financial_context
    )

    if has_attachment and (
        has_sensitive_context or has_suspicious_link
    ):

        return (
            "Manual Review",
            "An attachment reference appears alongside "
            "payroll or financial context, or a suspicious "
            "link. Verify the sender and attachment."
        )

    # Rule 3: Protective language with other suspicious
    # indicators requires further review.

    other_suspicious_indicators = [
        category for category in categories
        if category != "Credential-related language"
    ]

    if protective_warnings and other_suspicious_indicators:

        return (
            "Manual Review",
            "Protective wording and other suspicious "
            "indicators appear together."
        )

    # Rule 4: Protective wording with a high ML score.

    if protective_warnings and phishing_probability >= 0.70:

        return (
            "Manual Review",
            "Protective wording was detected, but the ML "
            "model produced a high phishing score."
        )

    # Rule 5: Protective wording with lower ML score.

    if protective_warnings:

        return (
            "Safe",
            "Protective security wording detected without "
            "a direct credential request or other "
            "suspicious indicator category."
        )

    # Rule 6: Recognized legitimate password-change
    # notification with no direct credential request.

    if legitimate_password_notification:

        return (
            "Manual Review" if phishing_probability >= 0.70 else "Safe",
            "A password-change notification with independent "
            "security guidance was detected. Verify the "
            "notification through the official company portal."
            if phishing_probability < 0.70
            else
            "A password-change notification was detected, "
            "but the ML model produced a high phishing score. "
            "Verify it through the official company portal."
        )

    # Rule 7: Use ML prediction.

    if phishing_probability >= 0.50:

        return (
            "Phishing",
            "The machine learning model classified "
            "this email as phishing."
        )

    return (
        "Safe",
        "The machine learning model classified "
        "this email as safe."
    )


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
    st.write("High ML score threshold: 70%")
    st.write("Minimum text length: 5 words")
    st.write("Credential theft detection: Enabled")
    st.write("Protective language detection: Enabled")
    st.write("Context-based attachment review: Enabled")
    st.write("Password-change context detection: Enabled")

    st.divider()

    st.caption("Model: Combined Word + Character")
    st.caption("PhishGuard | Version 3.8")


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

        legitimate_password_notification = (
            detect_legitimate_password_notification(email_text)
        )

        indicators = detect_indicators(email_text)

        # 3. FINAL SECURITY DECISION

        final_result, assessment_reason = get_security_decision(
            phishing_probability,
            credential_theft,
            protective_warnings,
            indicators,
            legitimate_password_notification
        )

        # 4. ML RISK LEVEL

        risk_level, risk_icon = get_risk_level(
            phishing_probability
        )

        # 5. SCAN HISTORY

        scan_record = {
            "Time": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "ML Result": ml_result,
            "Final Assessment": final_result,
            "ML Risk": risk_level,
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
            "legitimate_password_notification": (
                legitimate_password_notification
            ),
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

review_count = sum(
    item["Final Assessment"] == "Manual Review"
    for item in st.session_state.scan_history
)

st.subheader("Security Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Scanned", total_scans)
col2.metric("Phishing Detected", phishing_count)
col3.metric("Safe Emails", safe_count)
col4.metric("Manual Review", review_count)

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

    elif scan["final_result"] == "Manual Review":

        st.warning(
            "⚠️ MANUAL REVIEW REQUIRED"
        )

    else:

        st.success(
            "✅ EMAIL CLASSIFIED AS SAFE"
        )

    st.write(scan["assessment_reason"])

    col1, col2 = st.columns(2)

    col1.metric(
        "ML Prediction",
        scan["ml_result"]
    )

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
        "ML risk level represents the model's phishing score. "
        "Final security assessment also considers rule-based "
        "evidence. Manual Review means the result is uncertain "
        "and requires human verification."
    )

    # PROTECTIVE LANGUAGE DETAILS

    if scan["protective_warnings"]:

        st.subheader("🛡️ Protective Language Analysis")

        st.info(
            "The message contains wording that advises "
            "against disclosing sensitive authentication information."
        )

        for warning in scan["protective_warnings"]:
            st.write(f"• {warning}")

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

    # PASSWORD-CHANGE NOTIFICATION DETAILS

    if scan["legitimate_password_notification"]:

        st.subheader("🔐 Password-Change Notification Analysis")

        st.info(
            "A password-change notification with independent "
            "security guidance was detected. Verify the event "
            "through your official company portal."
        )

        for item in scan["legitimate_password_notification"]:
            st.write(f"• {item}")

    # MANUAL REVIEW DETAILS

    if scan["final_result"] == "Manual Review":

        st.subheader("⚠️ Why Manual Review?")

        st.warning(
            "The message contains a combination of signals "
            "that requires human verification. This does not "
            "automatically prove that the email is malicious."
        )

        st.write(
            "Verify the sender, links, attachments and "
            "message context independently before trusting it."
        )

    # SUSPICIOUS INDICATORS

    st.subheader("Suspicious Indicators")

    if scan["indicators"]:

        for indicator in scan["indicators"]:

            st.markdown(
                f"**{indicator['category']}**"
            )

            st.write(
                ", ".join(indicator["matches"])
            )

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

        st.write(
            "Final security assessment:",
            scan["final_result"]
        )

        st.write(
            "Assessment reason:",
            scan["assessment_reason"]
        )

        st.write(
            "Safe email probability:",
            f"{scan['probabilities'][0] * 100:.2f}%"
        )

        st.write(
            "Phishing email probability:",
            f"{scan['probabilities'][1] * 100:.2f}%"
        )

        st.write("ML decision threshold: 50%")
        st.write("High ML score threshold: 70%")

        st.write(
            "Credential theft rule triggered:",
            "Yes" if scan["credential_theft"] else "No"
        )

        st.write(
            "Protective language detected:",
            "Yes" if scan["protective_warnings"] else "No"
        )

        st.write(
            "Password-change context detected:",
            "Yes" if scan["legitimate_password_notification"] else "No"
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
