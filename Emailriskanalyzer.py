import re
from urllib.parse import urlparse

# 1. Define Risk Indicators
URGENT_KEYWORDS = [
    "urgent", "action required", "immediately", "compromised", 
    "suspend", "unauthorized", "verify your account", "pay now"
]

SENSITIVE_KEYWORDS = [
    "password", "social security", "ssn", "credit card", 
    "pin", "bank account", "routing number", "tax id"
]

def analyze_email(subject, body):
    risk_score = 0
    flags = []
    
    # --- Check 1: Urgent Language ---
    content_lower = f"{subject.lower()} {body.lower()}"
    found_urgent = [kw for kw in URGENT_KEYWORDS if kw in content_lower]
    if found_urgent:
        risk_score += 3
        flags.append(f"Urgent/Threatening language detected: {found_urgent}")
        
    # --- Check 2: Sensitive Data Prompts ---
    found_sensitive = [kw for kw in SENSITIVE_KEYWORDS if kw in content_lower]
    if found_sensitive:
        risk_score += 4
        flags.append(f"Requests sensitive information: {found_sensitive}")
        
    # --- Check 3: Link Analysis ---
    # Regex to find URLs
    url_pattern = r'https?://[^\s<>"]+|www\.[^\s<>"]+'
    urls = re.findall(url_pattern, body)
    
    if urls:
        risk_score += 1 # Base risk for having links
        suspicious_urls = []
        
        for url in urls:
            parsed_url = urlparse(url)
            domain = parsed_url.netloc if parsed_url.netloc else parsed_url.path
            
            # Flag IP addresses instead of domain names, or overly long subdomains
            if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
                risk_score += 4
                suspicious_urls.append(f"{url} (IP address used instead of domain)")
            elif domain.count('.') > 3:
                risk_score += 2
                suspicious_urls.append(f"{url} (Too many subdomains)")
                
        if suspicious_urls:
            flags.append(f"Suspicious links found: {suspicious_urls}")
        else:
            flags.append(f"Contains {len(urls)} standard link(s).")

    # --- Check 4: ALL CAPS Subject (Common in Spam) ---
    if subject.isupper() and len(subject) > 5:
        risk_score += 2
        flags.append("Subject line is in ALL CAPS.")

    # --- Determine Risk Level ---
    if risk_score >= 7:
        risk_level = "🔴 HIGH RISK (Potential Phishing/Scam)"
    elif 3 <= risk_score < 7:
        risk_level = "🟡 MEDIUM RISK (Proceed with Caution)"
    else:
        risk_level = "🟢 LOW RISK"
        
    return risk_level, risk_score, flags


# --- Test Case 1: Phishing Email ---
phishing_subject = "URGENT: Your Bank Account Has Been Suspended!"
phishing_body = """
Dear Customer,
We detected unauthorized login attempts. Verify your account immediately by clicking here:
http://192.168.1.105/login/secure-bank-update/auth
Please enter your password and credit card details to confirm your identity.
"""

# --- Test Case 2: Safe Email ---
safe_subject = "Project Update Meeting"
safe_body = """
Hi Team,
Just a reminder that our weekly synchronization meeting is scheduled for tomorrow at 10 AM.
The agenda is attached. See you there!
"""

# --- Run the Analyzer ---
print("=== EMAIL RISK ANALYZER TEST ===\n")

for i, (subj, body) in enumerate([(phishing_subject, phishing_body), (safe_subject, safe_body)], 1):
    level, score, reasons = analyze_email(subj, body)
    print(f"--- Email #{i} ---")
    print(f"Subject: {subj}")
    print(f"Risk Rating: {level} (Score: {score})")
    if reasons:
        print("Flags Raised:")
        for r in reasons:
            print(f"  - {r}")
    print("\n" + "="*40 + "\n")