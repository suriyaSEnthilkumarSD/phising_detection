import pandas as pd
import re
import math
from urllib.parse import urlparse

# --- Mathematical Entropy Function ---
def calculate_entropy(text):
    if not text:
        return 0
    entropy = 0
    for x in set(text):
        p_x = float(text.count(x)) / len(text)
        entropy += - p_x * math.log2(p_x)
    return entropy

# --- The Core Extraction Engine ---
def extract_all_features(url):
    # Ensure scheme exists for parser
    if not url.startswith(('http://', 'https://')):
        url_to_parse = 'http://' + url
    else:
        url_to_parse = url
        
    parsed = urlparse(url_to_parse)
    domain = parsed.netloc
    path = parsed.path
    query = parsed.query
    fragment = parsed.fragment
    
    special_chars = r'[@_!#$%^&*()<>?/\|}{~:=]'
    domain_parts = domain.split('.')
    subdomains = domain_parts[:-2] if len(domain_parts) > 2 else []
    
    features = {
        # --- URL-Based Features ---
        'url_length': len(url),
        'num_dots_url': url.count('.'),
        'has_repeated_digits_url': 1 if re.search(r'\d{3,}', url) else 0,
        'num_special_chars_url': len(re.findall(special_chars, url)),
        'num_hyphens_url': url.count('-'),
        'num_slashes_url': url.count('/'),
        'num_underscores_url': url.count('_'),
        'num_question_marks_url': url.count('?'),
        'num_equal_signs_url': url.count('='),
        'num_dollar_signs_url': url.count('$'),
        'num_exclamation_marks_url': url.count('!'),
        'num_hashtags_url': url.count('#'),
        'num_percent_signs_url': url.count('%'),
        
        # --- Domain-Based Features ---
        'domain_length': len(domain),
        'num_hyphens_domain': domain.count('-'),
        'has_special_chars_domain': 1 if re.search(special_chars, domain) else 0,
        'num_special_chars_domain': len(re.findall(special_chars, domain)),
        
        # --- Subdomain-Based Features ---
        'num_subdomains': len(subdomains),
        'avg_subdomain_length': sum(len(sub) for sub in subdomains) / len(subdomains) if subdomains else 0,
        'subdomain_complexity': len(set("".join(subdomains))) if subdomains else 0,
        'has_hyphen_subdomain': 1 if any('-' in sub for sub in subdomains) else 0,
        'has_repeated_digits_subdomain': 1 if any(re.search(r'\d{3,}', sub) for sub in subdomains) else 0,
        
        # --- Path-Based Features ---
        'path_length': len(path),
        'has_query_in_path': 1 if len(query) > 0 else 0,
        'has_fragment_in_path': 1 if len(fragment) > 0 else 0,
        'has_anchor_in_url': 1 if '#' in url else 0,
        
        # --- Entropy & Protocol Features ---
        'entropy_url': calculate_entropy(url),
        'entropy_domain': calculate_entropy(domain),
        'is_https': 1 if url.startswith('https://') else 0
    }
    
    return features

# --- Execution Logic ---
print("Initializing extraction sequence for 119,680 URLs...")
df = pd.read_csv('real_raw_urls.csv')

# Extract features and convert to DataFrame
extracted_data = df['url'].apply(extract_all_features)
features_df = pd.DataFrame(extracted_data.tolist())

# Reattach labels
features_df['label'] = df['label']

# Export the final dataset
output_filename = 'conference_features.csv'
features_df.to_csv(output_filename, index=False)
print(f"Extraction complete. Target matrix saved as '{output_filename}'.")