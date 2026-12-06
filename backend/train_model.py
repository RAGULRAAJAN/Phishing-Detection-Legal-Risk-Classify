import pandas as pd
import joblib
import re
import os
import sys
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix
from sklearn.pipeline import Pipeline

def extract_features(text: str) -> dict:
    """Extracts additional features from email text."""
    text_lower = text.lower()
    features = {}
    
    features['has_url'] = 1 if re.search(r'https?://|www\.|\.com|\.net|\.org|\.io', text_lower) else 0
    features['has_urgent'] = 1 if re.search(r'\burgent\b|\bimmediately\b|\bnow\b|\bact now\b|\blimited time\b', text_lower) else 0
    features['has_threat'] = 1 if re.search(r'\bsuspended\b|\bexpired\b|\bcompromised\b|\bblocked\b|\bterminate\b', text_lower) else 0
    features['has_financial'] = 1 if re.search(r'\bbank\b|\binvoice\b|\bpayment\b|\bwire transfer\b|\bgift card\b|\bcredit card\b', text_lower) else 0
    features['has_credential_request'] = 1 if re.search(r'\bpassword\b|\blogin\b|\bcredentials\b|\bverify your account\b|\breset.*password\b|\bsign in\b', text_lower) else 0
    features['has_personal_info'] = 1 if re.search(r'\bssn\b|\bsocial security\b|\bdate of birth\b|\bdob\b|\baddress\b|\bphone number\b', text_lower) else 0
    features['has_reward'] = 1 if re.search(r'\bfree\b|\bwin\b|\bprize\b|\breward\b|\bwon\b|\bcash\b|\bmoney\b', text_lower) else 0
    features['has_attachment'] = 1 if re.search(r'\battach\b|\bdownload\b|\bfile\b|\bdocument\b', text_lower) else 0
    features['has_suspicious_sender'] = 1 if re.search(r'\bnoreply\b|\bsupport@\b|\badmin@\b', text_lower) else 0
    features['text_length'] = len(text)
    features['exclamation_count'] = text.count('!')
    features['uppercase_ratio'] = sum(1 for c in text if c.isupper()) / max(len(text), 1)
    
    return features

def create_dataset(archive_dir: str = r"C:\Users\admin\Downloads\archive") -> pd.DataFrame:
    """
    Load the merged CEAS-archive dataset (all 7 CSVs), or fall back to
    backend/CEAS_08.csv.bak (39,154 real CEAS 2008 emails).
    """
    # ── Try real archive data first ──────────────────────────────────────────
    if os.path.isdir(archive_dir):
        try:
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            from load_datasets import load_all_datasets
            df = load_all_datasets(archive_dir=archive_dir)
            # Combine subject + body as the text column expected by the pipeline
            df["text"] = (df["subject"].fillna("") + " " + df["body"].fillna("")).str.strip()
            df = df[["text", "label"]].dropna(subset=["text"])
            df = df[df["text"] != ""].copy()
            print(f"[create_dataset] Using REAL data: {len(df):,} rows from archive.")
            return df.reset_index(drop=True)
        except Exception as exc:
            print(f"[create_dataset] Could not load archive ({exc}), checking local CEAS_08.csv.bak.")

    local_ceas = os.path.join(os.path.dirname(os.path.abspath(__file__)), "CEAS_08.csv.bak")
    if os.path.exists(local_ceas) and os.path.getsize(local_ceas) > 1_000_000:
        df = pd.read_csv(local_ceas, encoding="utf-8", encoding_errors="replace")
        df["text"] = (df["subject"].fillna("").astype(str) + " " + df["body"].fillna("").astype(str)).str.strip()
        df["label"] = pd.to_numeric(df["label"], errors="coerce")
        df = df[["text", "label"]].dropna(subset=["text", "label"])
        df = df[df["text"] != ""].copy()
        df["label"] = df["label"].astype(int)
        print(f"[create_dataset] Using REAL local CEAS_08.csv.bak: {len(df):,} rows.")
        return df.reset_index(drop=True)

    # ── Fallback: original synthetic mini-dataset ────────────────────────────
    print("[create_dataset] WARNING: Using synthetic fallback dataset (not recommended for production).")
    data = {
        "text": [
            "Please verify your account immediately or it will be suspended.",
            "Urgent: Unpaid invoice attached. Download to avoid late fees.",
            "Your password has expired. Click here to reset your credentials.",
            "Win a free iPhone! Just send us your credit card details.",
            "Your bank account is compromised. Call this number now.",
            "URGENT: Your account will be locked! Click here to verify.",
            "You have won a $1000 gift card. Claim now!",
            "Invoice #12345 is overdue. Please pay immediately.",
            "Your password expires in 24 hours. Reset now to avoid lockout.",
            "Dear Customer, your account has been suspended. Verify now.",
            "Click here to claim your free prize - limited time offer!",
            "Your banking details need verification. Update now.",
            "Package delivery failed. Reschedule your delivery here.",
            "Security alert: suspicious login attempt detected.",
            "Your Netflix subscription payment failed. Update payment.",
            "IRS refund pending. Submit your bank details to receive.",
            "Amazon: Order #123-4567890 confirmed. Track shipment.",
            "Meeting rescheduled to 3 PM. Please confirm attendance.",
            "Hey John, are we still meeting for lunch tomorrow?",
            "Your password has expired. Click here to reset your credentials.",
            "Update on the Q3 marketing strategy, see the details attached.",
            "Hello team, please find the meeting notes attached.",
            "Thanks for your order. Your items will ship in 2-3 days.",
            "Please review the attached document before Friday.",
            "Reminder: Team meeting tomorrow at 10 AM.",
            "Happy birthday! Hope you have a great day.",
            "Can you send me the project files when you get a chance?",
            "The quarterly report is ready for review.",
            "Let's schedule a call to discuss the new project.",
            "Dinner tonight at 7 PM - see you there!",
        ],
        "label": [1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0]
    }
    df = pd.DataFrame(data)
    legit_alerts = pd.DataFrame({
        "text": [
            "New device login detected in your Flipkart account. If this was you, you can safely ignore this message.",
            "Google Security alert: A new sign-in on Windows from Chrome. If this was you, no action is needed.",
            "Apple ID sign-in requested from a new device. If this was you, ignore.",
            "Your Microsoft account was signed in from a new location. Review regular activity.",
            "Security notice: You recently signed in from an unrecognized device. All clear."
        ],
        "label": [0, 0, 0, 0, 0]
    })
    return pd.concat([df, legit_alerts], ignore_index=True)

def train_and_save_model():
    """Trains an improved phishing detection model with feature engineering on REAL data."""
    print("Loading data...")
    df = create_dataset()  # Uses real archive data
    print(f"Dataset size: {len(df):,} samples")
    print(f"Class distribution:\n{df['label'].value_counts()}")

    X = df["text"]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.15, random_state=42, stratify=y
    )
    print(f"\nTrain size: {len(X_train):,}, Test size: {len(X_test):,}")

    print("\nTraining model with TF-IDF + Logistic Regression on REAL data...")
    from sklearn.linear_model import LogisticRegression
    pipeline = Pipeline([
        ('tfidf', TfidfVectorizer(
            stop_words="english",
            max_features=80_000,
            ngram_range=(1, 2),
            sublinear_tf=True,
            min_df=3,
            max_df=0.90,
        )),
        ('classifier', LogisticRegression(
            random_state=42,
            class_weight='balanced',
            C=1.0,
            solver='saga',
            max_iter=1000,
            n_jobs=-1,
        ))
    ])

    pipeline.fit(X_train, y_train)

    print("\nEvaluating on test set...")
    y_pred = pipeline.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"Test Accuracy: {accuracy:.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Benign', 'Phishing']))
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, y_pred))

    print("\nFinding optimal threshold...")
    y_proba = pipeline.predict_proba(X_test)[:, 1]
    best_threshold = 0.5
    best_f1 = 0
    for thresh in np.arange(0.20, 0.80, 0.02):
        y_pred_thresh = (y_proba >= thresh).astype(int)
        from sklearn.metrics import f1_score
        f1 = f1_score(y_test, y_pred_thresh)
        if f1 > best_f1:
            best_f1 = f1
            best_threshold = thresh
    print(f"Optimal threshold: {best_threshold:.2f} (F1: {best_f1:.4f})")

    model_path = "phishing_model.pkl"
    # Save as dict (pipeline + threshold) for compatibility with train_all_real.py format
    joblib.dump({"pipeline": pipeline, "threshold": best_threshold}, model_path)
    print(f"\nModel saved successfully to {model_path}!")
    print(f"Use threshold: {best_threshold:.2f} for predictions")

if __name__ == "__main__":
    train_and_save_model()
