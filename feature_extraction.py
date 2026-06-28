import re
from urllib.parse import urlparse

def extract_features(url):
    features = []
    
    # Feature for UI display
    analysis_data = {
        "length": len(url),
        "dots": url.count('.'),
        "at_symbol": 1 if "@" in url else 0,
        "hyphens": 1 if "-" in url else 0,
        "https_status": 1 if "https" in url else 0,
        "ip_present": 1 if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url) else 0,
        "domain_len": 0
    }

    # Features for Model (Quantized to -1, 0, 1 based on UCI Phishing Dataset rules)
    # 1. IP Address (1 if not present, -1 if present)
    f_ip = -1 if analysis_data["ip_present"] else 1
    
    # 2. URL Length (1 if <54, 0 if 54-75, -1 if >75)
    if len(url) < 54:
        f_len = 1
    elif 54 <= len(url) <= 75:
        f_len = 0
    else:
        f_len = -1
        
    # 3. Shortining Service (Not implemented, assume Safe 1 for now or skip) -> Skip
    
    # 3. At Symbol (1 if not present, -1 if present)
    f_at = -1 if analysis_data["at_symbol"] else 1
    
    # 4. Prefix Suffix (Hyphen in domain) (1 if not present, -1 if present)
    domain_part = urlparse(url).netloc
    analysis_data["domain_len"] = len(domain_part)
    f_hyphen = -1 if "-" in domain_part else 1
    
    # 5. Sub Domain (Dots in domain)
    # 1 if dots=1, 0 if dots=2, -1 if dots>2 (Approximation)
    dots = domain_part.count('.')
    if dots <= 1:
        f_dots = 1
    elif dots == 2:
        f_dots = 0
    else:
        f_dots = -1
        
    # 6. HTTPS token (1 if https in domain part (bad) or no https? 
    # Actually checking if protocol is https. Standard: 1 if https, -1 if http)
    f_https = 1 if url.startswith("https") else -1

    # Features list must match the columns we train on
    # Order: [IP, Length, At, Hyphen, Dots, HTTPS]
    features = [f_ip, f_len, f_at, f_hyphen, f_dots, f_https]

    return features, analysis_data
