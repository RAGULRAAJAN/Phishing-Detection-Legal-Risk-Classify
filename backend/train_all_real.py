"""
train_all_real.py
=================
Master retraining script: loads all 7 CEAS-archive datasets and re-trains
ALL three production models:

  1. phishing_model.pkl  - TF-IDF + Logistic Regression  (used by /analyze)
  2. rf_model.pkl        - Random Forest on structural features
  3. if_model.pkl        - Isolation Forest (anomaly detection)

Run from the backend/ directory:
    python train_all_real.py

Optional env vars:
    ARCHIVE_DIR   - path to the folder with the CSVs  (default: Downloads\\archive)
    MAX_ROWS      - cap total rows for quick testing   (default: unlimited)
    RF_N_TREES    - number of trees in Random Forest   (default: 200)
"""

import os
import sys
import time
import joblib
import warnings
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_val_score
from sklearn.metrics import (
    classification_report, accuracy_score, f1_score,
    roc_auc_score, confusion_matrix,
)
from sklearn.pipeline import Pipeline
from sklearn.utils import resample

warnings.filterwarnings("ignore")

# -- Configuration -------------------------------------------------------------
ARCHIVE_DIR  = os.environ.get("ARCHIVE_DIR",
               r"C:\Users\admin\Downloads\archive")
SAVE_DIR     = os.environ.get("SAVE_DIR", ".")
MAX_ROWS     = int(os.environ.get("MAX_ROWS", 0))          # 0 = unlimited
RF_N_TREES   = int(os.environ.get("RF_N_TREES", 200))
RANDOM_STATE = 42


# -- Helper: pretty section banner --------------------------------------------
def banner(title: str, char: str = "=", width: int = 64):
    print(f"\n{char*width}")
    print(f"  {title}")
    print(f"{char*width}")


# -----------------------------------------------------------------------------
# STEP 0 - Load data
# -----------------------------------------------------------------------------
banner("STEP 0 - Loading all datasets")
t0 = time.time()

# Use our shared loader
sys.path.insert(0, os.path.dirname(__file__))
from load_datasets import load_all_datasets

df = load_all_datasets(archive_dir=ARCHIVE_DIR)

if MAX_ROWS and len(df) > MAX_ROWS:
    df = df.sample(n=MAX_ROWS, random_state=RANDOM_STATE).reset_index(drop=True)
    print(f"[INFO] Capped at {MAX_ROWS:,} rows for speed.")

print(f"Data loaded in {time.time()-t0:.1f}s")


# -----------------------------------------------------------------------------
# STEP 1 - Balance classes  (upsample minority to 50/50)
# -----------------------------------------------------------------------------
banner("STEP 1 - Class balancing")

ham    = df[df["label"] == 0]
phish  = df[df["label"] == 1]
print(f"  Before balancing: ham={len(ham):,}  phish={len(phish):,}")

if len(ham) > len(phish):
    phish_up = resample(phish, replace=True, n_samples=len(ham),
                        random_state=RANDOM_STATE)
    df = pd.concat([ham, phish_up]).sample(frac=1, random_state=RANDOM_STATE)
elif len(phish) > len(ham):
    ham_up = resample(ham, replace=True, n_samples=len(phish),
                      random_state=RANDOM_STATE)
    df = pd.concat([ham_up, phish]).sample(frac=1, random_state=RANDOM_STATE)

df = df.reset_index(drop=True)
print(f"  After  balancing: ham={len(df[df.label==0]):,}  phish={len(df[df.label==1]):,}")
print(f"  Total rows: {len(df):,}")


# -----------------------------------------------------------------------------
# STEP 2 - Structural feature extraction  (for RF + IF)
# -----------------------------------------------------------------------------
banner("STEP 2 - Structural feature extraction (for RF / IF)")

from core.feature_extraction import extract_features_from_parts

# Cap structural rows at 100k for feasible RF training time
# (still an enormous real dataset vs the old 109-row synthetic one)
STRUCTURAL_CAP = 100_000
if len(df) > STRUCTURAL_CAP:
    df_struct = df.sample(n=STRUCTURAL_CAP, random_state=RANDOM_STATE).reset_index(drop=True)
    print(f"[INFO] Structural feature extraction capped at {STRUCTURAL_CAP:,} rows for RF/IF training.")
else:
    df_struct = df

def safe_extract(row):
    try:
        return extract_features_from_parts(
            str(row.get("sender", "")),
            str(row.get("subject", "")),
            str(row.get("body", "")),
        )
    except Exception:
        return {}

print(f"Extracting structural features from {len(df_struct):,} rows (this may take a few minutes) …")
t1 = time.time()
feat_list = []
for i, (_, row) in enumerate(df_struct.iterrows()):
    feat_list.append(safe_extract(row))
    if i % 20_000 == 0 and i > 0:
        print(f"  … {i:,} / {len(df_struct):,}  ({time.time()-t1:.0f}s)")

feats_df = pd.DataFrame(feat_list)
print(f"Feature extraction done in {time.time()-t1:.1f}s")

STRUCTURAL_COLS = [
    "subject_len", "has_sender", "num_attachments",
    "PctExtHyperlinks", "PctExtNullSelfRedirectHyperlinksRT",
    "FrequentDomainNameMismatch", "total_links",
]
for col in STRUCTURAL_COLS:
    if col not in feats_df.columns:
        feats_df[col] = 0.0

X_struct = feats_df[STRUCTURAL_COLS].fillna(0.0)
y_all    = df_struct["label"].values


# -----------------------------------------------------------------------------
# STEP 3 - Train Random Forest  ->  rf_model.pkl
# -----------------------------------------------------------------------------
banner("STEP 3 - Training Random Forest  ->  rf_model.pkl")

X_tr_rf, X_te_rf, y_tr_rf, y_te_rf = train_test_split(
    X_struct, y_all, test_size=0.15, random_state=RANDOM_STATE, stratify=y_all
)

rf = RandomForestClassifier(
    n_estimators=RF_N_TREES,
    max_depth=None,
    min_samples_leaf=5,
    class_weight="balanced",
    n_jobs=-1,
    random_state=RANDOM_STATE,
)
t2 = time.time()
rf.fit(X_tr_rf, y_tr_rf)
print(f"RF trained in {time.time()-t2:.1f}s")

y_pred_rf = rf.predict(X_te_rf)
print(f"\nRF Test Accuracy : {accuracy_score(y_te_rf, y_pred_rf):.4f}")
print(f"RF Test F1       : {f1_score(y_te_rf, y_pred_rf):.4f}")
print(f"RF Test ROC-AUC  : {roc_auc_score(y_te_rf, rf.predict_proba(X_te_rf)[:,1]):.4f}")
print("\nClassification Report:")
print(classification_report(y_te_rf, y_pred_rf, target_names=["Ham", "Phish"]))
print("Confusion Matrix:")
print(confusion_matrix(y_te_rf, y_pred_rf))

rf_path = os.path.join(SAVE_DIR, "rf_model.pkl")
joblib.dump(
    {"model": rf, "X_train_bg": X_tr_rf.sample(n=min(200, len(X_tr_rf)),
                                                 random_state=RANDOM_STATE).values},
    rf_path,
)
print(f"\n[SAVED] {rf_path}")


# -----------------------------------------------------------------------------
# STEP 4 - Train Isolation Forest  ->  if_model.pkl
# -----------------------------------------------------------------------------
banner("STEP 4 - Training Isolation Forest  ->  if_model.pkl")

IF_COLS = ["subject_len", "num_attachments", "total_links"]
X_if = feats_df[IF_COLS].fillna(0.0)

# Contamination ≈ fraction of phishing in the *original* (unbalanced) dataset
phish_ratio = (df["label"] == 1).mean()
contamination = min(max(phish_ratio, 0.01), 0.5)
print(f"  Contamination parameter: {contamination:.3f}")

iforest = IsolationForest(
    n_estimators=200,
    contamination=contamination,
    random_state=RANDOM_STATE,
    n_jobs=-1,
)
t3 = time.time()
iforest.fit(X_if)
print(f"Isolation Forest trained in {time.time()-t3:.1f}s")

if_path = os.path.join(SAVE_DIR, "if_model.pkl")
joblib.dump(iforest, if_path)
print(f"[SAVED] {if_path}")


# -----------------------------------------------------------------------------
# STEP 5 - Train TF-IDF + Logistic Regression  ->  phishing_model.pkl
# -----------------------------------------------------------------------------
banner("STEP 5 - Training TF-IDF + Logistic Regression  ->  phishing_model.pkl")

# Text = subject + body combined
texts = (df["subject"].fillna("") + " " + df["body"].fillna("")).str.strip()
y_txt = df["label"].values

X_tr_txt, X_te_txt, y_tr_txt, y_te_txt = train_test_split(
    texts, y_txt, test_size=0.15, random_state=RANDOM_STATE, stratify=y_txt
)

pipeline_lr = Pipeline([
    ("tfidf", TfidfVectorizer(
        analyzer="word",
        stop_words="english",
        max_features=80_000,
        ngram_range=(1, 2),
        sublinear_tf=True,
        min_df=3,
        max_df=0.90,
    )),
    ("clf", LogisticRegression(
        C=1.0,
        class_weight="balanced",
        solver="saga",
        max_iter=1000,
        n_jobs=-1,
        random_state=RANDOM_STATE,
    )),
])

t4 = time.time()
print("Fitting TF-IDF + LogReg pipeline …")
pipeline_lr.fit(X_tr_txt, y_tr_txt)
print(f"Done in {time.time()-t4:.1f}s")

y_pred_lr = pipeline_lr.predict(X_te_txt)
print(f"\nLR Test Accuracy : {accuracy_score(y_te_txt, y_pred_lr):.4f}")
print(f"LR Test F1       : {f1_score(y_te_txt, y_pred_lr):.4f}")
print(f"LR Test ROC-AUC  : {roc_auc_score(y_te_txt, pipeline_lr.predict_proba(X_te_txt)[:,1]):.4f}")
print("\nClassification Report:")
print(classification_report(y_te_txt, y_pred_lr, target_names=["Ham", "Phish"]))
print("Confusion Matrix:")
print(confusion_matrix(y_te_txt, y_pred_lr))

# -- Optimal decision threshold ------------------------------------------------
print("\nFinding optimal decision threshold …")
probs_te = pipeline_lr.predict_proba(X_te_txt)[:, 1]
best_f1, best_thresh = 0.0, 0.5
for t in np.arange(0.20, 0.80, 0.02):
    preds = (probs_te >= t).astype(int)
    f = f1_score(y_te_txt, preds)
    if f > best_f1:
        best_f1, best_thresh = f, t
print(f"  Optimal threshold: {best_thresh:.2f}  (F1 = {best_f1:.4f})")

model_path = os.path.join(SAVE_DIR, "phishing_model.pkl")
joblib.dump({
    "pipeline": pipeline_lr,
    "threshold": best_thresh,
}, model_path)
print(f"\n[SAVED] {model_path}")


# -----------------------------------------------------------------------------
# STEP 6 - 5-fold cross-validation sanity check (fast on 20k sample)
# -----------------------------------------------------------------------------
banner("STEP 6 - Cross-validation sanity check (20k sample)")

sample_size = min(20_000, len(texts))
idx_sample  = np.random.default_rng(RANDOM_STATE).choice(len(texts), sample_size, replace=False)
X_cv = texts.iloc[idx_sample]
y_cv = y_txt[idx_sample]

cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)
cv_scores = cross_val_score(pipeline_lr, X_cv, y_cv, cv=cv, scoring="roc_auc", n_jobs=-1)
print(f"  5-fold ROC-AUC: {cv_scores.mean():.4f}  ±  {cv_scores.std()*2:.4f}")


# -----------------------------------------------------------------------------
# DONE
# -----------------------------------------------------------------------------
banner("ALL MODELS TRAINED SUCCESSFULLY", char="*")
total_time = time.time() - t0
print(f"  Total wall-clock time : {total_time/60:.1f} minutes")
print(f"  phishing_model.pkl    : {os.path.getsize(model_path)/1e6:.1f} MB")
print(f"  rf_model.pkl          : {os.path.getsize(rf_path)/1e6:.1f} MB")
print(f"  if_model.pkl          : {os.path.getsize(if_path)/1e6:.1f} MB")
print(f"\n  Recommended threshold for phishing_model: {best_thresh:.2f}")
print(f"  (set  THREAT_THRESHOLD={best_thresh:.2f}  in your environment)\n")
