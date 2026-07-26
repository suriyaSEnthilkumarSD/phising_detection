import pandas as pd
from sklearn.utils import shuffle

def build_balanced_dataset(phishtank_file, tranco_file, output_file):
    print("Initiating dataset ingestion and balancing sequence...")

    # --- 1. Process Malicious Data (PhishTank) ---
    phish_df = pd.read_csv(phishtank_file)
    # Extract just the URL column and assign the label 1 (Phishing)
    phish_df = phish_df[['url']].copy()
    phish_df['label'] = 1 
    
    malicious_count = len(phish_df)
    print(f"[+] Extracted {malicious_count} malicious URLs.")

    # --- 2. Process Benign Data (Tranco) ---
    # Tranco has no headers: Col 0 is Rank, Col 1 is Domain
    tranco_df = pd.read_csv(tranco_file, header=None, names=['rank', 'domain'])
    
    # Convert domains into valid URLs and assign label 0 (Benign)
    tranco_df['url'] = 'https://' + tranco_df['domain'].astype(str)
    tranco_df = tranco_df[['url']].copy()
    tranco_df['label'] = 0 

    # --- 3. Execute the Balancing Calculation ---
    # Randomly sample the exact same number of benign URLs as malicious URLs
    benign_sample = tranco_df.sample(n=malicious_count, random_state=42)
    print(f"[+] Sampled exactly {len(benign_sample)} benign URLs to achieve equilibrium.")

    # --- 4. Merge and Shuffle ---
    # Combine and shuffle to prevent the model from memorizing sequences
    combined_df = pd.concat([phish_df, benign_sample])
    final_df = shuffle(combined_df, random_state=42).reset_index(drop=True)

    # --- 5. Export the Clean Dataset ---
    final_df.to_csv(output_file, index=False)
    print(f"[+] Success. Final dataset saved to '{output_file}'.")
    print(f"[+] Total dimensions: {final_df.shape[0]} rows, {final_df.shape[1]} columns.")

# Trigger the function
build_balanced_dataset(r'E:\phishing website\datasets\datasets\phishtank.csv',r'E:\phishing website\datasets\datasets\tranco.csv', r'E:\phishing website\datasets\real_raw_urls(1).csv')