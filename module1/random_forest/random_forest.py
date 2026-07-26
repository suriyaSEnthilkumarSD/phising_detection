import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
import matplotlib.pyplot as plt
import seaborn as sns
import joblib

print("Loading the mathematical matrix...")
df = pd.read_csv(r'E:\phishing website\datasets\conference_features.csv')

# --- 1. Prepare the Data ---
X = df.drop('label', axis=1)
y = df['label']

# Split into 80% training and 20% testing
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

print(f"Training on {len(X_train)} URLs, Testing on {len(X_test)} URLs...\n")

# --- 2. Initialize and Train Random Forest ---
# We use 200 trees and limit the depth to prevent overfitting
model = RandomForestClassifier(
    n_estimators=200,
    max_depth=15,
    random_state=42,
    n_jobs=-1  # Uses all your CPU cores
)

print("Training the Random Forest model. This will take a few seconds...")
model.fit(X_train, y_train)

# --- 3. Evaluate the Model ---
predictions = model.predict(X_test)
accuracy = accuracy_score(y_test, predictions)

print(f"\n=========================================")
print(f"RANDOM FOREST FINAL ACCURACY: {accuracy * 100:.2f}%")
print(f"=========================================\n")

print("Detailed Classification Report:")
print(classification_report(y_test, predictions))

from sklearn.metrics import confusion_matrix

# This will print the exact number of hits and misses
cm = confusion_matrix(y_test, predictions)
print(cm)
print("\nRaw Confusion Matrix (The exact counts):")
print(f"True Negatives (Safe sites caught): {cm[0][0]}")
print(f"False Positives (Safe sites labeled Phish): {cm[0][1]}")
print(f"False Negatives (Phish sites labeled Safe): {cm[1][0]}")
print(f"True Positives (Phish sites caught): {cm[1][1]}")

"""
# --- 4. Save the Model ---
model_filename = "random_forest_lexical_stage1.pkl"
joblib.dump(model, model_filename)
print(f"[+] Model successfully saved as '{model_filename}'.")

# --- 5. Generate Conference-Ready Visuals ---
importance = model.feature_importances_
feature_imp_df = pd.DataFrame({'Feature': X.columns, 'Importance': importance}).sort_values(by='Importance', ascending=False)

plt.figure(figsize=(12, 8))
# Added 'hue' and 'legend=False' to fix the seaborn warning!
sns.barplot(x='Importance', y='Feature', data=feature_imp_df.head(15), hue='Feature', palette='viridis', legend=False)
plt.title('Top 15 Most Important Features for Phishing Detection (Random Forest)')
plt.xlabel('Gini Importance')
plt.ylabel('Lexical & Entropy Features')
plt.tight_layout()

chart_filename = 'rf_feature_importance.png'
plt.savefig(chart_filename, dpi=300)
print(f"[+] Saved high-resolution feature importance chart as '{chart_filename}'.")
"""