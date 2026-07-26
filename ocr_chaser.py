import os
import ast
import time
import easyocr
import warnings
import textwrap
import re
from urllib.parse import urlparse
from brand_config import BRAND_CONFIG

# Keep terminal clean
warnings.filterwarnings('ignore')
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3' 

print("[*] Waking up Deep Learning OCR Engine...")
reader = easyocr.Reader(['en'], gpu=False, verbose=False) 

# --- NEW HELPER: STRICT DOMAIN CHECKER ---
def check_domain_security(url, authorized_domains):
    try:
        # Ensure url can be parsed properly
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        # Extract the true hostname (e.g., www.google.com)
        hostname = urlparse(url).netloc.lower()
        
        for domain in authorized_domains:
            # It must either be the exact domain, or a direct subdomain of it (e.g., login.paypal.com)
            if hostname == domain or hostname.endswith('.' + domain):
                return True, hostname
        return False, hostname
    except:
        return False, "Unknown"

# --- NEW HELPER: EXACT WORD MATCHER ---
def is_exact_match(alias, text):
    # Matches the alias only if it's surrounded by non-word characters or string edges
    # This stops "processing" from triggering "ing"
    pattern = r'(?:\W|^)' + re.escape(alias) + r'(?:\W|$)'
    return re.search(pattern, text) is not None

# ... (Keep all your imports, check_domain_security, and is_exact_match functions the same) ...

# 1. CHANGE: Added url and image_file as parameters
def analyze_with_ocr(url, image_file):
    print(f"\n[*] INITIATING OCR THREAT CHASE...")
    time.sleep(0.5)

    # 2. CHANGE: We no longer need to read info.txt, we just use the 'url' parameter
    landing_url = url.lower()
    print(f"[*] Target URL identified: {landing_url}")

    # 3. CHANGE: We pass the 'image_file' directly to EasyOCR instead of a path
    if image_file is None:
        print(f"[-] ERROR: Screenshot missing.")
        return "Unknown", 0.0, "Unknown", False, "No Image", 0.0

    print(f"[*] Extracting text and telemetry from uploaded image...")
    
    start_time = time.time()
    # EasyOCR can read bytes directly, which is what Streamlit provides!
    extracted_data = reader.readtext(image_file.read(), detail=1) 
    
    full_page_text = ""
    text_blocks = []
    
    for (bbox, text, prob) in extracted_data:
        full_page_text += text.lower() + " "
        text_blocks.append((text.lower(), prob))
        
    scan_duration = time.time() - start_time
    total_blocks = len(text_blocks)

    print("\n" + "-"*75)
    print(" 📜 INTERMEDIATE STEP 1: RAW OCR TEXT DUMP")
    print("-"*75)
    wrapped_text = textwrap.fill(full_page_text, width=73)
    print(f" {wrapped_text}")
    print("-"*75)

    predicted_brand = "Unknown"
    is_phishing = False
    verdict_reason = "No monitored brand aliases detected in screenshot text."
    matched_alias = None
    matched_confidence = 0.0
    true_hostname = "Unknown"

    print("\n" + "-"*75)
    print(" ⚙️  INTERMEDIATE STEP 2: ALIAS & DOMAIN LOGIC")
    print("-"*75)

    for brand_name, config in BRAND_CONFIG.items():
        for alias in config["aliases"]:
            
            # THE FIX: Using Regex to check for exact word match
            if is_exact_match(alias, full_page_text):
                predicted_brand = brand_name
                matched_alias = alias
                
                for block_text, prob in text_blocks:
                    if is_exact_match(alias, block_text):
                        matched_confidence = prob
                        break
                
                if matched_confidence == 0.0 and total_blocks > 0:
                    matched_confidence = sum([p for _, p in text_blocks]) / total_blocks
                
                print(f" [+] TRIGGER: Found exact alias '{alias}' belonging to brand '{brand_name}'.")
                print(f" [*] VALIDATING: Checking if URL domains match authorized list: {config['domains']}")
                
                # THE FIX: Using the strict URL parser
                is_authorized, true_hostname = check_domain_security(landing_url, config["domains"])
                
                if not is_authorized:
                    print(f" [-] CONFLICT: True Hostname '{true_hostname}' is unauthorized!")
                    is_phishing = True
                    verdict_reason = f"Domain '{true_hostname}' is impersonating '{brand_name}'. It is NOT present in the authorized list: {config['domains']}."
                else:
                    print(f" [+] SECURE: True Hostname '{true_hostname}' is authorized.")
                    verdict_reason = f"VERIFIED: The domain '{true_hostname}' is officially authorized to host '{brand_name}' content."
                break 
                
        if predicted_brand != "Unknown":
            break 

    if predicted_brand == "Unknown":
        print(" [-] No known brand aliases found in the text dump.")
        _, true_hostname = check_domain_security(landing_url, []) # just to get the hostname for the UI

    print("\n" + "═"*75)
    print(" 👁️‍🗨️ PHISH-CHASER: OCR THREAT ANALYSIS REPORT")
    print("═"*75)
    
    print(f" [TEXT AI]         BRAND READ FROM PAGE : {predicted_brand}")
    if matched_alias:
        print(f" [MATCHED ALIAS]   '{matched_alias}' (AI Confidence: {matched_confidence*100:.2f}%)")
    print(f" [TARGET URL]      {landing_url[:60]}...")
    print(f" [TRUE HOSTNAME]   {true_hostname}")
    print(f" [SCAN METRICS]    Analyzed {total_blocks} text blocks in {scan_duration:.2f} seconds")

    print("-" * 75)
    if is_phishing:
        print(f" 🚩 VERDICT        : 🛑 PHISHING DETECTED")
        print(f" 📝 THREAT TYPE    : Text-Based Brand Impersonation")
        print(f" 🔍 ANALYSIS       : {verdict_reason}")
        print(f" 📉 RISK LEVEL     : CRITICAL")
    elif predicted_brand != "Unknown":
        print(f" ✅ VERDICT        : CLEAN / AUTHORIZED")
        print(f" 📝 STATUS         : {verdict_reason}")
        print(f" 📉 RISK LEVEL     : LOW")
    else:
        print(f" ⚪ VERDICT        : UNKNOWN (NO THREAT DETECTED)")
        print(f" 🔍 ANALYSIS       : {verdict_reason}")
    print("═"*75 + "\n")
    return predicted_brand, matched_confidence, true_hostname, is_phishing, full_page_text, scan_duration

# ... (Keep your __main__ block at the bottom, but you can comment it out since we are running it from app.py now) ...
if __name__ == "__main__":
    test_target = r"E:\phishing website\phish_sample_30k\LinkedIn Corporation+2020-05-30-13`16`15"
    if os.path.exists(test_target):
        analyze_with_ocr(test_target)
    else:
        print("[-] Invalid folder path.")