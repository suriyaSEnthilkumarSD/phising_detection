import os
import random
import time

# Import the engine you just built!
from ocr_chaser_org import analyze_with_ocr 

# Point this to your massive 30k sample folder
MASTER_DIRECTORY = r"E:\phishing website\phish_sample_30k"

def run_mass_scan(num_sites=20):
    print("\n" + "★"*75)
    print(f" 🚀 INITIATING MASS THREAT CHASE: SCANNING {num_sites} SITES")
    print("★"*75)
    time.sleep(2)

    # 1. Find all valid folders in the master directory
    if not os.path.exists(MASTER_DIRECTORY):
        print(f"[-] ERROR: Cannot find directory {MASTER_DIRECTORY}")
        return

    all_items = os.listdir(MASTER_DIRECTORY)
    all_folders = [f for f in all_items if os.path.isdir(os.path.join(MASTER_DIRECTORY, f))]
    
    if len(all_folders) == 0:
        print("[-] ERROR: No folders found in the target directory.")
        return

    # 2. Randomly select 20 unique folders so the demo is different every time!
    if len(all_folders) > num_sites:
        selected_folders = random.sample(all_folders, num_sites)
    else:
        selected_folders = all_folders

    # 3. Fire the OCR Engine at each folder
    for i, folder_name in enumerate(selected_folders):
        folder_path = os.path.join(MASTER_DIRECTORY, folder_name)
        
        print(f"\n\n" + "▼"*75)
        print(f" [▶] INITIATING TARGET {i+1} OF {len(selected_folders)} | DIR: {folder_name}")
        print("▼"*75)
        
        try:
            analyze_with_ocr(folder_path)
        except Exception as e:
            print(f" [-] ENGINE FAILURE ON THIS TARGET: {e}")
            
        # A short pause so the audience can actually read the results as they scroll
        time.sleep(1) 

    print("\n" + "★"*75)
    print(" 🏁 MASS BATCH SCAN COMPLETE")
    print("★"*75 + "\n")

if __name__ == "__main__":
    run_mass_scan(20)