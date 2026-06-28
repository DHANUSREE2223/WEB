from flask import Flask, render_template, request, jsonify, redirect, url_for
import os
import pickle
import json
from urllib.parse import urlparse, parse_qs
from feature_extraction import extract_features
import pymongo
from datetime import datetime
import re
import requests

app = Flask(__name__)

cache = {}

# MongoDB Setup
try:
    client = pymongo.MongoClient("mongodb://localhost:27017/", serverSelectionTimeoutMS=2000)
    db = client["phishing_audit"]
    history_col = db["analysis_history"]
    # Check if connection is successful
    client.server_info()
    print("✅ Connected to MongoDB")
except Exception as e:
    print(f"❌ MongoDB Connection failed: {e}")
    history_col = None

def save_to_db(data):
    if history_col is not None:
        try:
            document = data.copy()
            document["timestamp"] = datetime.now()
            history_col.insert_one(document)
            print("💾 Saved to MongoDB")
        except Exception as e:
            print(f"⚠️ Failed to save to MongoDB: {e}")

# Load trained model
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
model_path = os.path.join(BASE_DIR, "phishing_model.pkl")

with open(model_path, "rb") as f:
    model = pickle.load(f)


# ---------------- KNOWLEDGE BASE ----------------
app_insights = {
    "gamma.app": {
        "name": "Gamma AI",
        "logo": "https://gamma.app/favicon.ico",
        "purpose": "A new medium for presenting ideas, powered by AI. It creates beautiful presentations, websites, and documents automatically.",
        "audience": "Students, Professionals, Marketers, and Content Creators.",
        "usage": [
            "Sign up using an email or Google account.",
            "Type a topic or paste an outline.",
            "Gamma's AI generates a full presentation with text and images.",
            "Edit the content using the drag-and-drop editor."
        ],
        "safety_tips": [
            "🔒 **Phishing Check:** Always verify the URL is exactly <b>gamma.app</b> before logging in.",
            "❌ **Avoid Threats:** Do not download 'cracked' versions of Gamma from third-party sites.",
            "⚠️ **Data Safety:** Do not enter sensitive PII (passwords, credit cards) into AI prompts.",
            "✅ **Best Practice:** Use Google Login to avoid creating new weak passwords."
        ]
    },
    "google.com": {
        "name": "Google Search",
        "logo": "https://www.google.com/favicon.ico",
        "purpose": "The world's most popular search engine for finding information on the internet.",
        "audience": "Everyone.",
        "usage": ["Type queries to find websites, images, and news."],
        "safety_tips": [
            "🔒 **Phishing Check:** Ensure the URL starts with <b>google.com</b>, not <i>goog1e.com</i>.",
            "❌ **Avoid Threats:** Be careful with 'Sponsored' top results; they can sometimes be lookalike sites.",
            "⚠️ **Scam Alert:** Google will never call you asking for your password or 2FA code.",
            "✅ **Security:** Enable 2-Step Verification on your Google Account."
        ]
    },
    "ilovepdf.com": {
        "name": "iLovePDF",
        "logo": "https://www.ilovepdf.com/img/favicons/favicon.ico",
        "purpose": "A free online tool to merge, split, compress, convert, and manage PDF files.",
        "audience": "Students, Office Workers, and anyone working with documents.",
        "usage": [
            "Upload your PDF file.",
            "Select the tool (e.g., Merge, Split, Compressed).",
            "Download the processed PDF.",
            "Files are automatically deleted from servers after a short time."
        ],
        "safety_tips": [
            "🔒 **Official Site:** Ensure you are on <b>ilovepdf.com</b>.",
            "❌ **Privacy:** Avoid uploading highly sensitive/confidential legal documents to any free public cloud converter.",
            "⚠️ **Imposters:** Watch out for fake desktop apps claiming to be iLovePDF.",
            "✅ **Validation:** Check the file extension of downloaded files (should be .pdf, not .exe)."
        ]
    },
    "chatgpt.com": {
        "name": "ChatGPT",
        "logo": "https://chatgpt.com/favicon.ico",
        "purpose": "A state-of-the-art AI language model that can chat, write, code, and solve problems.",
        "audience": "Everyone from students to professionals.",
        "usage": [
            "Log in via OpenAI, Google, or Microsoft account.",
            "Type your prompt or question in the chat box.",
            "Review AI-generated responses for accuracy.",
            "Use the 'Memory' feature to save preferences."
        ],
        "safety_tips": [
            "🔒 **Authentic URL:** Only use <b>chatgpt.com</b>. Watch out for clones like <i>chat-gpt-ai.com</i>.",
            "❌ **No Sensitive Data:** Do not share API keys, passwords, or personal secrets in prompts.",
            "⚠️ **Scam Apps:** Avoid browser extensions that claim 'better ChatGPT' but steal credentials.",
            "✅ **Official Tools:** Use official OpenAI apps rather than third-party wrappers."
        ]
    }
}

# ---------------- LOGIN ----------------
@app.route("/")
def login():
    return render_template("login.html")

@app.route("/login", methods=["POST"])
def login_submit():
    cache["user"] = {
        "username": request.form["username"],
        "age": request.form["age"],
        "gender": request.form["gender"]
    }
    return redirect(url_for("detect"))

# ---------------- DETECTION ----------------
@app.route("/detect")
def detect():
    return render_template("detect.html")

@app.route("/predict", methods=["POST"])
def predict():
    url = request.form["url"]
    favicon = None
    
    # --- INPUT VALIDATION ---
    email_regex = r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$'
    url_regex = r'^(https?:\/\/)?([\da-z\.-]+)\.([a-z\.]{2,6})([\/\w \.-]*)*\/?$'
    
    is_email = re.match(email_regex, url)
    # Basic URL check: must contain a dot and not be just numbers
    is_url = re.match(url_regex, url.lower()) and not url.isdigit()

    if not is_email and not is_url:
        return jsonify({
            "type": "error",
            "result": "INVALID INPUT",
            "threat": "N/A",
            "advice": "<b>ERROR:</b> Please enter a valid URL (e.g., google.com) or a valid Email address.",
            "error_msg": "The input provided does not match a standard URL or Email format."
        }), 400

    if is_email:
        # --- REAL-TIME EMAIL AUDIT FLOW ---
        email = url.lower()
        is_breached = False
        breach_count = 0
        leaks = []
        source = "Real-Time API (XposedOrNot)"

        try:
            # Call XposedOrNot API
            api_url = f"https://api.xposedornot.com/v1/check-email/{email}"
            response = requests.get(api_url, timeout=5)
            
            if response.status_code == 200:
                data = response.json()
                breach_list = data.get("breaches", [[]])[0]
                breach_count = len(breach_list)
                is_breached = breach_count > 0
                
                # Format leaks for display
                for b in breach_list[:5]: # Take top 5
                    leaks.append({"site": b, "details": "Exposure found in public data breach."})
            elif response.status_code == 404:
                # No breach found
                is_breached = False
            else:
                # Fallback to simulation if API fails/throttles
                source = "Simulation (API Offline/Throttled)"
                is_breached = len(email) % 2 == 0
                breach_count = len(email) % 5 + 1 if is_breached else 0
                if is_breached:
                    leaks = [{"site": "Adobe (Simulated)", "details": "Email, Password Hint"}]
        except Exception as e:
            print(f"⚠️ API Error: {e}")
            source = "Simulation (Connection Error)"
            is_breached = len(email) % 2 == 0
            breach_count = len(email) % 5 + 1 if is_breached else 0

        # Privacy Risk Assessment
        privacy_risks = {
            "identity": breach_count > 2,
            "financial": breach_count > 4,
            "credentials": is_breached,
            "media": "@gmail.com" in email or "@yahoo.com" in email
        }

        # Numerical Scoring
        penalty = 0
        if privacy_risks["identity"]: penalty += 15
        if privacy_risks["financial"]: penalty += 30
        if privacy_risks["credentials"]: penalty += 20
        if privacy_risks["media"]: penalty += 10
        penalty += (breach_count * 5)
        
        safe_score = max(0, min(100, 100 - penalty))
        danger_score = 100 - safe_score

        threat_level = "HIGH RISK" if danger_score > 60 else "MEDIUM RISK" if is_breached else "LOW RISK"
        advice = "<b>ACTION REQUIRED:</b> Live audit found your email in breaches. Change passwords and enable 2FA." if is_breached else "Live audit: Your email looks safe from major public breaches."

        analysis_result = {
            "type": "email",
            "email": email,
            "result": "EXPOSED" if is_breached else "NOT EXPOSED",
            "source": source,
            "threat": threat_level,
            "breach_count": breach_count,
            "leaks": leaks,
            "privacy_risks": privacy_risks,
            "safe_score": safe_score,
            "danger_score": danger_score,
            "advice": advice,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }

        cache["analysis"] = analysis_result
        save_to_db(analysis_result)
        return jsonify(analysis_result)

    # --- URL PHISHING DETECTION FLOW (Original) ---
    features, analysis_data = extract_features(url)
    
    # Domain extraction for whitelisting and display
    try:
        domain = urlparse(url).netloc
        if not domain:
            domain = url.split('/')[0]
    except:
        domain = "Unknown"

    favicon = f"https://{domain}/favicon.ico"
    
    # Whitelist Check
    whitelist = ["google.com", "youtube.com", "facebook.com", "amazon.com", 
                 "wikipedia.org", "instagram.com", "linkedin.com", "twitter.com",
                 "gmail.com", "github.com"]
    
    domain_base = domain.lower().replace("www.", "")
    is_whitelisted = domain_base in whitelist or domain_base in app_insights
    app_info = app_insights.get(domain_base, None)

    analysis_reasons = []
    if analysis_data["length"] > 75: analysis_reasons.append("URL length is suspicious (too long).")
    if analysis_data["ip_present"]: analysis_reasons.append("URL uses an IP address instead of a domain name.")
    if analysis_data["at_symbol"]: analysis_reasons.append("URL contains '@' symbol.")
    if analysis_data["hyphens"]: analysis_reasons.append("Domain name contains hyphens.")

    # Model Prediction
    prediction = model.predict([features])[0]
    probability = model.predict_proba([features])[0]
    
    safe = round(probability[0] * 100, 2)
    dangerous = round(probability[1] * 100, 2)

    # Search Query Extraction
    try:
        parsed_url = urlparse(url)
        query_params = parse_qs(parsed_url.query)
        if 'q' in query_params:
            search_query = query_params['q'][0].lower().replace("+", " ")
            analysis_reasons.append(f"<b>Search Content:</b> Searching for '<i>{search_query}</i>'.")
            for key, info in app_insights.items():
                if info["name"].lower().split()[0] in search_query:
                    app_info = info
                    analysis_reasons.append(f"<b>Smart Guide:</b> Detected <b>{info['name']}</b> info.")
                    break
    except: pass

    # Overwrite if strictly whitelisted
    if is_whitelisted and not analysis_reasons:
        prediction = -1 
        safe = 99.9; dangerous = 0.1
        advice = "<b>SAFE:</b> This is a verified legitimate domain."
        analysis_reasons = ["<b>Trust:</b> Verified safe by whitelist."]
    else:
        if prediction == 1: advice = "<b>CRITICAL WARNING:</b> Highly suspicious URL. Do not enter data."
        elif dangerous > 30: advice = "<b>CAUTION:</b> suspicious characteristics detected."
        else: advice = "<b>LIKELY SAFE:</b> The URL looks standard."

    cache["analysis"] = {
        "type": "url",
        "url": url,
        "domain": domain,
        "safe_score": safe,
        "danger_score": dangerous,
        "features": analysis_data,
        "reasons": analysis_reasons,
        "advice": advice,
        "result": "FAKE / PHISHING" if prediction == 1 else "REAL / LEGITIMATE",
        "threat": "HIGH RISK" if prediction == 1 else "LOW RISK",
        "app_info": app_info
    }

    # Save to MongoDB
    save_to_db(cache["analysis"])

    return jsonify({
        "type": "url",
        "result": cache["analysis"]["result"],
        "threat": cache["analysis"]["threat"],
        "confidence": max(safe, dangerous),
        "safe_score": safe,
        "danger_score": dangerous,
        "domain": domain,
        "favicon": favicon,
        "details": analysis_data,
        "reasons": analysis_reasons,
        "advice": advice,
        "safe_score": safe,
        "danger_score": dangerous,
        "has_guide": True if app_info else False,
        "app_info": app_info
    })

# ---------------- ANALYSIS ----------------
@app.route("/analysis")
def analysis():
    if "analysis" not in cache:
        return redirect(url_for("detect"))

    return render_template(
        "analysis.html",
        data=json.dumps(cache["analysis"]),
        cache_url=cache["analysis"].get("url") or cache["analysis"].get("email"),
        cache_domain=cache["analysis"].get("domain") or "Email Audit"
    )

# ---------------- DASHBOARD ----------------
@app.route("/dashboard")
def dashboard():
    if "analysis" not in cache:
        return redirect(url_for("detect"))
    
    return render_template(
        "dashboard.html",
        data=json.dumps(cache["analysis"]),
        cache_url=cache["analysis"].get("url") or cache["analysis"].get("email"),
        cache_domain=cache["analysis"].get("domain") or "Email Audit",
        app_info=cache["analysis"].get("app_info")
    )

# ---------------- WEBSITE INFO (Standalone Page) ----------------
@app.route("/website-info")
def website_info():
    if "analysis" not in cache:
        return redirect(url_for("detect"))
    
    return render_template(
        "website_info.html",
        data=cache["analysis"],
        app_info=cache["analysis"].get("app_info")
    )

# ---------------- ABOUT & GUIDE (Redirecting to Dashboard) ----------------
@app.route("/about")
def about():
    return redirect(url_for("dashboard"))

if __name__ == "__main__":
    app.run(debug=True)
