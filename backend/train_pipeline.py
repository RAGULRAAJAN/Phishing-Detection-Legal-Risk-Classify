import os
import joblib
import pandas as pd
import numpy as np
import json
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, recall_score
import torch

def generate_mock_data(n_samples=1000):
    np.random.seed(42)
    # 0 = Ham, 1 = Phishing
    y = np.random.choice([0, 1], size=n_samples, p=[0.7, 0.3])
    
    # Feature generation with some separability
    X = pd.DataFrame({
        "subject_len": np.where(y == 1, np.random.normal(50, 20, n_samples), np.random.normal(30, 10, n_samples)).astype(int),
        "has_sender": np.where(y == 1, np.random.choice([0, 1], p=[0.2, 0.8], size=n_samples), 1),
        "num_attachments": np.where(y == 1, np.random.poisson(lam=1.5, size=n_samples), np.random.poisson(lam=0.2, size=n_samples)),
        "PctExtHyperlinks": np.where(y == 1, np.random.beta(5, 2, n_samples), np.random.beta(2, 5, n_samples)),
        "PctExtNullSelfRedirectHyperlinksRT": np.where(y == 1, np.random.beta(6, 2, n_samples), np.random.beta(1, 6, n_samples)),
        "FrequentDomainNameMismatch": np.where(y == 1, np.random.choice([1, 0], p=[0.8, 0.2], size=n_samples), np.random.choice([1, 0], p=[0.1, 0.9], size=n_samples)),
        "total_links": np.random.poisson(lam=5, size=n_samples)
    })
    
    X["subject_len"] = X["subject_len"].clip(lower=0)
    X["body_text"] = "Sample email body for training." # Dummy for structural merge
    
    return X, y

def train_random_forest(X, y_train, savedir="."):
    print("Training Random Forest...")
    # Drop non-structural columns if present
    X_train = X.drop(columns=["body_text", "sender_email", "extracted_domains"], errors='ignore')
    
    rf = RandomForestClassifier(n_estimators=100, random_state=42)
    rf.fit(X_train, y_train)
    
    preds = rf.predict(X_train)
    print(f"RF Recall on training data: {recall_score(y_train, preds):.2f}")
    
    # Save model and a background sample for LIME
    joblib.dump({
        "model": rf,
        "X_train_bg": X_train.sample(n=min(50, len(X_train)), random_state=42).values
    }, f"{savedir}/rf_model.pkl")
    print("RF model saved.")

def train_isolation_forest(X, savedir="."):
    print("Training Isolation Forest...")
    model = IsolationForest(contamination=0.05, random_state=42)
    
    # Use only structural features
    structural_features = ["subject_len", "num_attachments", "total_links"]
    # Ensure columns exist, if not fallback to whatever structural features we have
    available = [f for f in structural_features if f in X.columns]
    X_struct = X[available]
    
    model.fit(X_struct)
    
    joblib.dump(model, f"{savedir}/if_model.pkl")
    print("Isolation Forest saved.")

def train_bert(
    texts,
    labels,
    savedir=".",
    is_mock=False,
    epochs=3,
    batch_size=16,
    learning_rate=3e-5,
    max_length=128,
    val_texts=None,
    val_labels=None,
):
    import time
    from transformers import AutoTokenizer, AutoModelForSequenceClassification
    from torch.utils.data import Dataset, DataLoader

    print(
        f"Training DistilBERT ({'Mock' if is_mock else 'Fine-Tuning'} | "
        f"samples={len(texts)}, epochs={epochs}, bs={batch_size}, lr={learning_rate}, max_len={max_length})..."
    )
    model_name = "distilbert-base-uncased"
    tokenizer = AutoTokenizer.from_pretrained(model_name, local_files_only=True)
    model = AutoModelForSequenceClassification.from_pretrained(
        model_name, num_labels=2, local_files_only=True
    )
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model.to(device)

    class TextClsDataset(Dataset):
        def __init__(self, txts, lbls):
            self.txts = [str(t) for t in txts]
            self.lbls = [int(y) for y in lbls]

        def __len__(self):
            return len(self.txts)

        def __getitem__(self, idx):
            return self.txts[idx], self.lbls[idx]

    def collate_fn(batch):
        b_texts = [x[0] for x in batch]
        b_labels = torch.tensor([x[1] for x in batch], dtype=torch.long)
        enc = tokenizer(
            b_texts, padding=True, truncation=True, max_length=max_length, return_tensors="pt"
        )
        return enc, b_labels

    loader = DataLoader(TextClsDataset(texts, labels), batch_size=batch_size, shuffle=True, collate_fn=collate_fn)
    optimizer = torch.optim.AdamW(model.parameters(), lr=learning_rate, weight_decay=0.01)

    t0 = time.perf_counter()
    model.train()
    for epoch in range(epochs):
        total_loss = 0.0
        for step, (enc, b_labels) in enumerate(loader, 1):
            enc = {k: v.to(device) for k, v in enc.items()}
            b_labels = b_labels.to(device)
            optimizer.zero_grad()
            out = model(**enc, labels=b_labels)
            out.loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            total_loss += out.loss.item()
        print(f"  Epoch {epoch + 1}/{epochs} | avg_loss={total_loss / max(len(loader), 1):.4f}")

    train_time_sec = round(time.perf_counter() - t0, 2)

    val_metrics = {}
    if val_texts is not None and val_labels is not None and len(val_texts) > 0:
        from sklearn.metrics import f1_score
        model.eval()
        val_loader = DataLoader(TextClsDataset(val_texts, val_labels), batch_size=32, shuffle=False, collate_fn=collate_fn)
        preds = []
        with torch.no_grad():
            for enc, _ in val_loader:
                enc = {k: v.to(device) for k, v in enc.items()}
                logits = model(**enc).logits
                preds.extend(torch.argmax(logits, dim=-1).cpu().tolist())
        val_metrics = {
            "val_samples": len(val_texts),
            "val_accuracy": round(float(accuracy_score(val_labels, preds)), 4),
            "val_f1": round(float(f1_score(val_labels, preds, zero_division=0)), 4),
        }
        print(f"  Validation: acc={val_metrics['val_accuracy']:.4f}, f1={val_metrics['val_f1']:.4f}")

    out_dir = os.path.join(savedir, "bert_model_dir")
    os.makedirs(out_dir, exist_ok=True)
    tokenizer.save_pretrained(out_dir)
    model.save_pretrained(out_dir)

    meta = {
        "base_model": model_name,
        "train_samples": len(texts),
        "epochs": epochs,
        "batch_size": batch_size,
        "learning_rate": learning_rate,
        "max_length": max_length,
        "device": str(device),
        "train_time_sec": train_time_sec,
        **val_metrics,
    }
    with open(os.path.join(out_dir, "training_metadata.json"), "w", encoding="utf-8") as mf:
        json.dump(meta, mf, indent=2)
    print(f"BERT model and training_metadata.json saved to {out_dir}.")

def load_feedback_data():
    feedback_path = "logs/feedback_retraining.jsonl"
    if not os.path.exists(feedback_path):
        return None, None
    
    print(f"Loading active learning feedback from {feedback_path}...")
    texts = []
    labels = []
    
    with open(feedback_path, "r", encoding="utf-8") as f:
        for line in f:
            try:
                data = json.loads(line)
                texts.append(data["original_text"])
                labels.append(1 if data["is_phishing_actually"] else 0)
            except:
                continue
            
    if not texts:
        return None, None
        
    print(f"  Extracted {len(texts)} feedback records.")
    
    from core.feature_extraction import extract_features_from_parts, extract_features_from_eml
    features_list = []
    for text in texts:
        try:
            if "From:" in text[:500] and "Subject:" in text[:500]:
                feat = extract_features_from_eml(text.encode('utf-8'))
            else:
                feat = extract_features_from_parts("internal@local", "Subject", text)
            features_list.append(feat)
        except Exception as e:
            print(f"  Warning: Skipping malformed feedback record: {e}")
            continue
        
    if not features_list:
        return None, None

    X_fb = pd.DataFrame(features_list)
    y_fb = np.array(labels[:len(features_list)])
    return X_fb, y_fb

def load_real_data(csv_path):
    """Legacy single-file loader. Kept for backward compatibility."""
    print(f"Loading real data from {csv_path}...")
    df = pd.read_csv(csv_path, encoding="utf-8", encoding_errors="replace")
    # Check for label column
    if "label" not in df.columns:
        print(f"  Error: 'label' column missing in {csv_path}")
        return None, None

    y = df["label"].values

    features_list = []
    from core.feature_extraction import extract_features_from_parts
    for idx, row in df.iterrows():
        body = str(row.get("body", ""))
        subject = str(row.get("subject", ""))
        sender = str(row.get("sender", ""))
        feat = extract_features_from_parts(sender, subject, body)
        features_list.append(feat)
        if idx % 1000 == 0 and idx > 0:
            print(f"  Processed {idx} records...")

    X = pd.DataFrame(features_list)
    return X, y


def load_all_real_data(archive_dir=r"C:\Users\admin\Downloads\archive"):
    """
    Load and merge all 7 CEAS-archive datasets, extract structural features.
    Returns (X_features_df, y_labels_array).
    """
    import sys, os
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from load_datasets import load_all_datasets
    from core.feature_extraction import extract_features_from_parts

    df = load_all_datasets(archive_dir=archive_dir)

    print(f"Extracting structural features from {len(df):,} rows...")
    features_list = []
    for i, (_, row) in enumerate(df.iterrows()):
        try:
            feat = extract_features_from_parts(
                str(row.get("sender", "")),
                str(row.get("subject", "")),
                str(row.get("body", "")),
            )
        except Exception:
            feat = {}
        features_list.append(feat)
        if i % 50_000 == 0 and i > 0:
            print(f"  ... {i:,} / {len(df):,}")

    X = pd.DataFrame(features_list)
    y = df["label"].values
    return X, y

if __name__ == "__main__":
    print("--- Phishing ML Pipeline Bootstrapper (Active Learning Enabled) ---")
    save_directory = "."

    # 1. Base Data Loading — try all 7 real datasets first
    ARCHIVE_DIR = r"C:\Users\admin\Downloads\archive"
    X_base, y_base = None, None

    if os.path.isdir(ARCHIVE_DIR):
        try:
            X_base, y_base = load_all_real_data(archive_dir=ARCHIVE_DIR)
            print(f"Loaded {len(X_base):,} rows from all real datasets.")
        except Exception as e:
            print(f"Could not load all-real data: {e}")

    # Fallback: real CEAS_08.csv.bak (39,154 emails), then CEAS_08.csv if non-placeholder
    if X_base is None:
        for csv_file in ("CEAS_08.csv.bak", "CEAS_08.csv"):
            if os.path.exists(csv_file) and os.path.getsize(csv_file) > 1_000_000:
                X_base, y_base = load_real_data(csv_file)
                break

    # Last resort: mock data
    if X_base is None:
        print("Real data not available. Using mock base data.")
        X_base, y_base = generate_mock_data(n_samples=500)

    # 2. Feedback Data Loading (Active Learning Loop)
    X_fb, y_fb = load_feedback_data()

    if X_fb is not None:
        print("Merging feedback data into training set...")
        X_full = pd.concat([X_base, X_fb], ignore_index=True)
        y_full = np.concatenate([y_base, y_fb])
    else:
        X_full, y_full = X_base, y_base

    # 3. Train RF & IF
    train_random_forest(X_full, y_full, savedir=save_directory)
    train_isolation_forest(X_full, savedir=save_directory)

    # 4. Train BERT (use stratified subset up to 2,000 samples with real hyperparameters)
    if "body_text" in X_full.columns:
        bert_texts = X_full["body_text"].tolist()
        bert_labels = y_full.tolist()
        if len(bert_texts) > 2000:
            X_b_tr, _, y_b_tr, _ = train_test_split(
                bert_texts, bert_labels, train_size=2000, random_state=42, stratify=bert_labels
            )
        else:
            X_b_tr, y_b_tr = bert_texts, bert_labels
        train_bert(X_b_tr, y_b_tr, savedir=save_directory, is_mock=False, epochs=2, batch_size=16, learning_rate=3e-5)
    else:
        raise RuntimeError("Real text data ('body_text') not found for DistilBERT training.")

    print("Pipeline training completed successfully with Active Learning data!")
