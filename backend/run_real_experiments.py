"""
run_real_experiments.py
=======================
Reproducible real-data training, evaluation, and cascade benchmark pipeline
using the real CEAS 2008 email corpus (backend/CEAS_08.csv.bak, 39,154 emails).

Outputs:
  - backend/rf_model.pkl, backend/if_model.pkl, backend/phishing_model.pkl
  - backend/bert_model_dir/ (weights + training_metadata.json)
  - backend/ieee_exact_metrics.csv
  - backend/ieee_bert_if_metrics.csv
  - backend/ieee_final_tiered_benchmark.csv
  - backend/ieee_ablation_study.csv
  - backend/ieee_real_experiment_log.json
  - backend/IEEE_ROC_Curves_Exact.{png,pdf}
  - backend/IEEE_PR_Curves_Exact.{png,pdf}
  - backend/IEEE_Best_Confusion_Matrix.{png,pdf}
"""

import os
import sys
import json
import time
import platform
import tempfile
import warnings

os.environ.setdefault("MPLCONFIGDIR", os.path.join(tempfile.gettempdir(), "mplconfig"))

import joblib
import psutil
import numpy as np
import pandas as pd
import torch
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline
from sklearn.naive_bayes import MultinomialNB
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split, StratifiedKFold
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, roc_curve, precision_recall_curve, average_precision_score,
    confusion_matrix, matthews_corrcoef, brier_score_loss,
)
from scipy import stats
from transformers import AutoTokenizer, AutoModelForSequenceClassification

warnings.filterwarnings("ignore")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from core.feature_extraction import extract_features_from_parts
from core.ensemble import EnsembleAggregator
from train_pipeline import train_bert

RANDOM_STATE = 42
STRUCTURAL_COLS = [
    "subject_len",
    "has_sender",
    "num_attachments",
    "PctExtHyperlinks",
    "PctExtNullSelfRedirectHyperlinksRT",
    "FrequentDomainNameMismatch",
    "total_links",
]
IF_COLS = ["subject_len", "num_attachments", "total_links"]


def get_hardware_specs() -> dict:
    cpu_name = platform.processor()
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        )
        cpu_name = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
    except Exception:
        pass

    gpu_name = None
    if torch.cuda.is_available():
        gpu_name = torch.cuda.get_device_name(0)

    import sklearn
    import transformers
    return {
        "os": platform.platform(),
        "cpu_model": cpu_name,
        "logical_cores": os.cpu_count(),
        "ram_gb": round(psutil.virtual_memory().total / (1024 ** 3), 2),
        "cuda_available": torch.cuda.is_available(),
        "gpu_name": gpu_name,
        "execution_device": "cuda" if torch.cuda.is_available() else "cpu",
        "python_version": platform.python_version(),
        "torch_version": torch.__version__,
        "transformers_version": transformers.__version__,
        "sklearn_version": sklearn.__version__,
    }


def load_real_ceas_dataset(csv_path: str) -> pd.DataFrame:
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Real CEAS dataset not found at {csv_path}")

    df = pd.read_csv(csv_path, encoding="utf-8", encoding_errors="replace")
    required = {"sender", "subject", "body", "label"}
    if not required.issubset(df.columns):
        raise ValueError(f"Dataset missing required columns: {required - set(df.columns)}")

    df["sender"] = df["sender"].fillna("").astype(str)
    df["subject"] = df["subject"].fillna("").astype(str)
    df["body"] = df["body"].fillna("").astype(str)
    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    df = df.dropna(subset=["label"]).reset_index(drop=True)
    df["label"] = df["label"].astype(int)
    df["text"] = (df["subject"] + " " + df["body"]).str.strip()
    df = df[df["text"] != ""].reset_index(drop=True)

    placeholder_hits = df["body"].str.contains("Sample email text content for email subject", regex=False).sum()
    if placeholder_hits > 0:
        raise RuntimeError(
            f"Refusing to run on synthetic placeholder data: found {placeholder_hits} placeholder rows in {csv_path}"
        )
    return df


def compute_metrics(name: str, y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray, latency_ms: float) -> dict:
    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    return {
        "Model Architecture": name,
        "Accuracy (%)": f"{accuracy_score(y_true, y_pred) * 100:.2f}",
        "Precision (%)": f"{precision_score(y_true, y_pred, zero_division=0) * 100:.2f}",
        "Recall (%)": f"{recall_score(y_true, y_pred, zero_division=0) * 100:.2f}",
        "F1-Score (%)": f"{f1_score(y_true, y_pred, zero_division=0) * 100:.2f}",
        "ROC-AUC": f"{roc_auc_score(y_true, y_prob):.4f}",
        "MCC": f"{matthews_corrcoef(y_true, y_pred):.4f}",
        "PR-AUC": f"{average_precision_score(y_true, y_prob):.4f}",
        "FPR (%)": f"{fpr * 100:.2f}%",
        "FNR (%)": f"{fnr * 100:.2f}%",
        "Latency (ms)": f"{latency_ms:.3f}",
        "_raw": {
            "accuracy": float(accuracy_score(y_true, y_pred)),
            "precision": float(precision_score(y_true, y_pred, zero_division=0)),
            "recall": float(recall_score(y_true, y_pred, zero_division=0)),
            "f1": float(f1_score(y_true, y_pred, zero_division=0)),
            "roc_auc": float(roc_auc_score(y_true, y_prob)),
            "mcc": float(matthews_corrcoef(y_true, y_pred)),
            "pr_auc": float(average_precision_score(y_true, y_prob)),
            "fpr": float(fpr),
            "fnr": float(fnr),
            "latency_ms": float(latency_ms),
            "confusion_matrix": cm.tolist(),
        },
    }


def predict_bert_batched(model_dir: str, texts: list[str], batch_size: int = 32, max_length: int = 128) -> np.ndarray:
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(model_dir, local_files_only=True)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir, local_files_only=True)
    model.to(device)
    model.eval()

    probs = []
    with torch.no_grad():
        for i in range(0, len(texts), batch_size):
            batch = texts[i : i + batch_size]
            enc = tokenizer(batch, padding=True, truncation=True, max_length=max_length, return_tensors="pt")
            enc = {k: v.to(device) for k, v in enc.items()}
            logits = model(**enc).logits
            p = torch.softmax(logits, dim=-1)[:, 1].cpu().numpy()
            probs.extend(p.tolist())
    return np.array(probs, dtype=float)


def main():
    t_start = time.perf_counter()
    hw = get_hardware_specs()
    print("=" * 78)
    print("  REAL-DATA BENCHMARK & MODEL TRAINING PIPELINE (CEAS 2008)")
    print("=" * 78)
    print("Hardware:", json.dumps(hw, indent=2))

    ceas_path = os.path.join(BASE_DIR, "CEAS_08.csv.bak")
    df = load_real_ceas_dataset(ceas_path)
    n_total = len(df)
    n_ham = int((df["label"] == 0).sum())
    n_phish = int((df["label"] == 1).sum())
    print(f"\n[+] Loaded real CEAS_08.csv.bak: {n_total:,} rows (Ham={n_ham:,}, Phishing={n_phish:,})")

    # Extract structural features from all real emails
    t_feat = time.perf_counter()
    feats_list = [
        extract_features_from_parts(r.sender, r.subject, r.body)
        for r in df.itertuples(index=False)
    ]
    feats_df = pd.DataFrame(feats_list)
    X_struct = feats_df[STRUCTURAL_COLS].fillna(0.0)
    y_all = df["label"].values
    texts_all = df["text"].tolist()
    print(f"[+] Structural features extracted for {len(X_struct):,} rows in {time.perf_counter() - t_feat:.2f}s")

    # Single stratified 80/20 split across ALL models
    idx_all = np.arange(n_total)
    idx_tr, idx_te = train_test_split(idx_all, test_size=0.20, random_state=RANDOM_STATE, stratify=y_all)

    X_tr_txt = [texts_all[i] for i in idx_tr]
    X_te_txt = [texts_all[i] for i in idx_te]
    X_tr_str = X_struct.iloc[idx_tr].reset_index(drop=True)
    X_te_str = X_struct.iloc[idx_te].reset_index(drop=True)
    y_tr = y_all[idx_tr]
    y_te = y_all[idx_te]
    print(f"[+] Stratified Split -> Train: {len(idx_tr):,} | Held-out Test: {len(idx_te):,}")

    results = []
    roc_data = {}
    pr_data = {}

    # ------------------------------------------------------------------
    # 1. Classical NLP Baselines on real CEAS 2008 text
    # ------------------------------------------------------------------
    nlp_models = {
        "Multinomial Naive Bayes (NLP)": Pipeline([
            ("tfidf", TfidfVectorizer(stop_words="english", max_features=50_000)),
            ("clf", MultinomialNB()),
        ]),
        "Decision Tree Classifier (NLP)": Pipeline([
            ("tfidf", TfidfVectorizer(stop_words="english", max_features=20_000)),
            ("clf", DecisionTreeClassifier(max_depth=30, random_state=RANDOM_STATE)),
        ]),
        "Logistic Regression (TF-IDF)": Pipeline([
            ("tfidf", TfidfVectorizer(stop_words="english", max_features=80_000, ngram_range=(1, 2), sublinear_tf=True, min_df=3, max_df=0.90)),
            ("clf", LogisticRegression(C=1.0, class_weight="balanced", solver="saga", max_iter=1000, n_jobs=-1, random_state=RANDOM_STATE)),
        ]),
        "Random Forest (TF-IDF)": Pipeline([
            ("tfidf", TfidfVectorizer(stop_words="english", max_features=20_000, ngram_range=(1, 2), sublinear_tf=True, min_df=3)),
            ("clf", RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=RANDOM_STATE)),
        ]),
    }

    lr_probs_te = None
    for name, pipe in nlp_models.items():
        print(f"\n[+] Training & evaluating {name}...")
        pipe.fit(X_tr_txt, y_tr)
        t0 = time.perf_counter()
        preds = pipe.predict(X_te_txt)
        lat_ms = ((time.perf_counter() - t0) / len(X_te_txt)) * 1000.0
        probs = pipe.predict_proba(X_te_txt)[:, 1]
        if "Logistic Regression" in name:
            lr_probs_te = probs
            joblib.dump({"pipeline": pipe, "threshold": 0.50}, os.path.join(BASE_DIR, "phishing_model.pkl"))
        m = compute_metrics(name, y_te, preds, probs, lat_ms)
        results.append(m)
        roc_data[name] = (y_te, probs)
        pr_data[name] = (y_te, probs)
        print(f"    Acc={m['Accuracy (%)']}% | F1={m['F1-Score (%)']}% | AUC={m['ROC-AUC']} | Lat={lat_ms:.3f} ms/email")

    # ------------------------------------------------------------------
    # 2. Structural Random Forest (Tier-1 Fast Path)
    # ------------------------------------------------------------------
    print("\n[+] Training & evaluating Random Forest (Structural Features)...")
    rf = RandomForestClassifier(
        n_estimators=200,
        min_samples_leaf=5,
        class_weight="balanced",
        n_jobs=-1,
        random_state=RANDOM_STATE,
    )
    rf.fit(X_tr_str, y_tr)
    rf.n_jobs = 1  # Avoid multi-thread pool overhead on single-email inference
    t0 = time.perf_counter()
    rf_preds = rf.predict(X_te_str)
    rf_batch_lat_ms = ((time.perf_counter() - t0) / len(X_te_str)) * 1000.0
    rf_probs = rf.predict_proba(X_te_str)[:, 1]

    joblib.dump(
        {
            "model": rf,
            "X_train_bg": X_tr_str.sample(n=min(200, len(X_tr_str)), random_state=RANDOM_STATE).values,
        },
        os.path.join(BASE_DIR, "rf_model.pkl"),
    )

    m_rf = compute_metrics("Random Forest (Structural Features)", y_te, rf_preds, rf_probs, rf_batch_lat_ms)
    results.append(m_rf)
    roc_data["Random Forest (Structural Features)"] = (y_te, rf_probs)
    pr_data["Random Forest (Structural Features)"] = (y_te, rf_probs)
    print(f"    Acc={m_rf['Accuracy (%)']}% | F1={m_rf['F1-Score (%)']}% | AUC={m_rf['ROC-AUC']}")

    # ------------------------------------------------------------------
    # 3. Isolation Forest (Unsupervised Structural Anomaly on Ham baseline)
    # ------------------------------------------------------------------
    print("\n[+] Training & evaluating Isolation Forest (Unsupervised)...")
    iforest = IsolationForest(
        n_estimators=200,
        contamination=0.10,
        random_state=RANDOM_STATE,
        n_jobs=1,
    )
    iforest.fit(X_tr_str[y_tr == 0][IF_COLS])
    joblib.dump(iforest, os.path.join(BASE_DIR, "if_model.pkl"))

    t0 = time.perf_counter()
    raw_if = iforest.predict(X_te_str[IF_COLS])
    if_lat_ms = ((time.perf_counter() - t0) / len(X_te_str)) * 1000.0
    if_preds = np.where(raw_if == -1, 1, 0)
    if_scores = -iforest.score_samples(X_te_str[IF_COLS])
    m_if = compute_metrics("Isolation Forest (Unsupervised)", y_te, if_preds, if_scores, if_lat_ms)
    results.append(m_if)
    roc_data["Isolation Forest (Unsupervised)"] = (y_te, if_scores)
    pr_data["Isolation Forest (Unsupervised)"] = (y_te, if_scores)
    print(f"    Acc={m_if['Accuracy (%)']}% | F1={m_if['F1-Score (%)']}% | AUC={m_if['ROC-AUC']}")

    # ------------------------------------------------------------------
    # 4. Fine-Tune DistilBERT on real CEAS 2008 training emails
    # ------------------------------------------------------------------
    BERT_TRAIN_SAMPLES = 1600
    BERT_VAL_SAMPLES = 400
    BERT_EPOCHS = 2
    BERT_BS = 16
    BERT_LR = 3e-5
    BERT_MAX_LEN = 128

    bert_dir = os.path.join(BASE_DIR, "bert_model_dir")
    meta_path = os.path.join(bert_dir, "training_metadata.json")
    reuse_bert = ("--reuse-bert" in sys.argv) and os.path.exists(meta_path)
    if reuse_bert:
        print("\n[+] Reusing existing fine-tuned DistilBERT from bert_model_dir/...")
    else:
        print("\n[+] Fine-tuning DistilBERT on real CEAS 2008 training split...")
        X_b_pool, X_b_val, y_b_pool, y_b_val = train_test_split(
            X_tr_txt, y_tr, test_size=BERT_VAL_SAMPLES, random_state=RANDOM_STATE, stratify=y_tr
        )
        X_b_tr, _, y_b_tr, _ = train_test_split(
            X_b_pool, y_b_pool, train_size=BERT_TRAIN_SAMPLES, random_state=RANDOM_STATE, stratify=y_b_pool
        )
        train_bert(
            X_b_tr,
            y_b_tr,
            savedir=BASE_DIR,
            is_mock=False,
            epochs=BERT_EPOCHS,
            batch_size=BERT_BS,
            learning_rate=BERT_LR,
            max_length=BERT_MAX_LEN,
            val_texts=X_b_val,
            val_labels=y_b_val,
        )
    print(f"[+] Evaluating fine-tuned DistilBERT on all {len(X_te_txt):,} held-out test emails (batched)...")
    t0 = time.perf_counter()
    bert_probs_te = predict_bert_batched(bert_dir, X_te_txt, batch_size=32, max_length=BERT_MAX_LEN)
    bert_batched_ms = ((time.perf_counter() - t0) / len(X_te_txt)) * 1000.0
    bert_preds_te = (bert_probs_te >= 0.50).astype(int)

    # Measure true single-email (batch=1) inference latency for DistilBERT on 200 stratified test emails
    _, probe_idx = train_test_split(np.arange(len(X_te_txt)), test_size=200, random_state=RANDOM_STATE, stratify=y_te)
    tok_probe = AutoTokenizer.from_pretrained(bert_dir, local_files_only=True)
    mod_probe = AutoModelForSequenceClassification.from_pretrained(bert_dir, local_files_only=True)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    mod_probe.to(device)
    mod_probe.eval()
    bert_single_times = []
    with torch.no_grad():
        for j in probe_idx:
            t_s0 = time.perf_counter()
            enc = tok_probe(X_te_txt[j], return_tensors="pt", truncation=True, max_length=BERT_MAX_LEN, padding=False)
            enc = {k: v.to(device) for k, v in enc.items()}
            _ = mod_probe(**enc)
            bert_single_times.append((time.perf_counter() - t_s0) * 1000.0)
    bert_single_ms = float(np.mean(bert_single_times))

    m_bert = compute_metrics("DistilBERT (Fine-Tuned)", y_te, bert_preds_te, bert_probs_te, bert_single_ms)
    results.append(m_bert)
    roc_data["DistilBERT (Fine-Tuned)"] = (y_te, bert_probs_te)
    pr_data["DistilBERT (Fine-Tuned)"] = (y_te, bert_probs_te)
    print(
        f"    Acc={m_bert['Accuracy (%)']}% | F1={m_bert['F1-Score (%)']}% | AUC={m_bert['ROC-AUC']} | "
        f"Single-email Lat={bert_single_ms:.2f} ms (batched={bert_batched_ms:.2f} ms)"
    )

    # ------------------------------------------------------------------
    # 5. Smart Tiered Cascade ([0.15, 0.85] Window) on ALL 7,831 test emails
    # ------------------------------------------------------------------
    print("\n[+] Evaluating Smart Tiered Cascade ([0.15, 0.85]) on all held-out test emails...")
    tier2_mask = (rf_probs >= 0.15) & (rf_probs <= 0.85)
    tier1_mask = ~tier2_mask
    tier1_count = int(tier1_mask.sum())
    tier2_count = int(tier2_mask.sum())
    tier1_pct = (tier1_count / len(y_te)) * 100.0
    tier2_pct = (tier2_count / len(y_te)) * 100.0

    # Cascade scoring matching EnsembleAggregator.analyze_features()
    if_anomalies = (raw_if == -1)
    cascade_probs = np.where(tier2_mask, (rf_probs * 0.50) + (bert_probs_te * 0.50), rf_probs)
    gate_mask = if_anomalies & (cascade_probs > 0.40)
    cascade_probs = np.where(gate_mask, np.minimum(1.0, cascade_probs + 0.15), cascade_probs)
    cascade_preds = (cascade_probs > 0.50).astype(int)

    # Measure true single-email end-to-end latency through EnsembleAggregator on 500 stratified test emails
    ensemble = EnsembleAggregator(model_dir=BASE_DIR)
    ensemble.initialize()
    _, lat_idx = train_test_split(np.arange(len(X_te_txt)), test_size=500, random_state=RANDOM_STATE, stratify=y_te)

    rf_single_times = []
    cascade_fast_times = []
    probe_tier1 = 0
    probe_tier2 = 0
    for j in lat_idx:
        row_dict = X_te_str.iloc[j].to_dict()
        row_dict["body_text"] = X_te_txt[j]

        t_r0 = time.perf_counter()
        _ = ensemble.rf.predict(row_dict, explain=False)
        rf_single_times.append((time.perf_counter() - t_r0) * 1000.0)

        t_c0 = time.perf_counter()
        res_c = ensemble.analyze_features(row_dict, explain=False)
        cascade_fast_times.append((time.perf_counter() - t_c0) * 1000.0)
        if "Tier-1" in res_c["inference_tier"]:
            probe_tier1 += 1
        else:
            probe_tier2 += 1

    # Also measure explain=True (SHAP + LIME) latency on 25 samples for full transparency
    cascade_xai_times = []
    for j in lat_idx[:25]:
        row_dict = X_te_str.iloc[j].to_dict()
        row_dict["body_text"] = X_te_txt[j]
        t_x0 = time.perf_counter()
        _ = ensemble.analyze_features(row_dict, explain=True)
        cascade_xai_times.append((time.perf_counter() - t_x0) * 1000.0)

    rf_single_ms = float(np.mean(rf_single_times))
    cascade_fast_ms = float(np.mean(cascade_fast_times))
    cascade_xai_ms = float(np.mean(cascade_xai_times))
    latency_reduction_pct = (1.0 - (cascade_fast_ms / bert_single_ms)) * 100.0

    # Update RF single-email latency in m_rf too for fair single-email comparison
    m_rf["Latency (ms)"] = f"{rf_single_ms:.3f}"
    m_rf["_raw"]["latency_ms"] = rf_single_ms

    m_casc = compute_metrics("Proposed Smart Tiered Cascade", y_te, cascade_preds, cascade_probs, cascade_fast_ms)
    results.append(m_casc)
    roc_data["Proposed Smart Tiered Cascade"] = (y_te, cascade_probs)
    pr_data["Proposed Smart Tiered Cascade"] = (y_te, cascade_probs)

    print(f"    Tier-1 handled: {tier1_count:,}/{len(y_te):,} ({tier1_pct:.2f}%) | Tier-1-only Acc={accuracy_score(y_te[tier1_mask], (rf_probs[tier1_mask] > 0.5).astype(int))*100:.2f}%")
    print(f"    Tier-2 invoked: {tier2_count:,}/{len(y_te):,} ({tier2_pct:.2f}%)")
    print(f"    Cascade Acc={m_casc['Accuracy (%)']}% | F1={m_casc['F1-Score (%)']}% | AUC={m_casc['ROC-AUC']}")
    print(f"    Single-email Latency: RF={rf_single_ms:.3f} ms | DistilBERT={bert_single_ms:.3f} ms | Cascade(fast)={cascade_fast_ms:.3f} ms | Cascade(SHAP+LIME)={cascade_xai_ms:.3f} ms")
    print(f"    Measured Latency Reduction vs Standalone DistilBERT: {latency_reduction_pct:.2f}%")

    # ------------------------------------------------------------------
    # 6. Feature Ablation & Statistical Significance on Real CEAS_08
    # ------------------------------------------------------------------
    print("\n[+] Running real-data Structural Feature Ablation Study...")
    base_f1 = m_rf["_raw"]["f1"]
    ablation_rows = [{
        "Ablation Experiment": "Full Proposed Structural Model (All 7 Features)",
        "F1-Score (%)": f"{base_f1 * 100:.2f}%",
        "Drop in F1 (%)": "0.00%",
    }]
    for feat in STRUCTURAL_COLS:
        cols_sub = [c for c in STRUCTURAL_COLS if c != feat]
        rf_abl = RandomForestClassifier(
            n_estimators=200, min_samples_leaf=5, class_weight="balanced", n_jobs=-1, random_state=RANDOM_STATE
        )
        rf_abl.fit(X_tr_str[cols_sub], y_tr)
        abl_f1 = f1_score(y_te, rf_abl.predict(X_te_str[cols_sub]))
        drop = (base_f1 - abl_f1) * 100.0
        ablation_rows.append({
            "Ablation Experiment": f"Remove '{feat}'",
            "F1-Score (%)": f"{abl_f1 * 100:.2f}%",
            "Drop in F1 (%)": f"{-drop:.2f}%",
        })
    pd.DataFrame(ablation_rows).to_csv(os.path.join(BASE_DIR, "ieee_ablation_study.csv"), index=False)

    # Statistical significance (10-fold F1 paired t-test & Wilcoxon: Cascade/LR vs RF-Struct)
    skf10 = StratifiedKFold(n_splits=10, shuffle=True, random_state=RANDOM_STATE)
    rf_cv_f1s, nb_cv_f1s = [], []
    nb_pipe = Pipeline([("tfidf", TfidfVectorizer(stop_words="english", max_features=30_000)), ("clf", MultinomialNB())])
    for tr_i, te_i in skf10.split(X_struct, y_all):
        rf_cv = RandomForestClassifier(n_estimators=100, min_samples_leaf=5, class_weight="balanced", n_jobs=-1, random_state=RANDOM_STATE)
        rf_cv.fit(X_struct.iloc[tr_i], y_all[tr_i])
        rf_cv_f1s.append(f1_score(y_all[te_i], rf_cv.predict(X_struct.iloc[te_i])))
        nb_pipe.fit([texts_all[k] for k in tr_i], y_all[tr_i])
        nb_cv_f1s.append(f1_score(y_all[te_i], nb_pipe.predict([texts_all[k] for k in te_i])))
    t_stat, p_val_t = stats.ttest_rel(nb_cv_f1s, rf_cv_f1s)
    w_stat, p_val_w = stats.wilcoxon(nb_cv_f1s, rf_cv_f1s)
    brier_casc = float(brier_score_loss(y_te, cascade_probs))

    # ------------------------------------------------------------------
    # 7. Export Real CSVs, Plots, and Full JSON Audit Log
    # ------------------------------------------------------------------
    cols_order = [
        "Model Architecture", "Accuracy (%)", "Precision (%)", "Recall (%)",
        "F1-Score (%)", "ROC-AUC", "MCC", "PR-AUC", "FPR (%)", "FNR (%)", "Latency (ms)"
    ]
    clean_rows = [{k: r[k] for k in cols_order} for r in results]
    res_df = pd.DataFrame(clean_rows)
    print("\n" + "=" * 78)
    print("  FINAL REAL-DATA RESULTS TABLE (CEAS 2008, N_test = 7,831)")
    print("=" * 78)
    print(res_df.to_string(index=False))

    res_df.to_csv(os.path.join(BASE_DIR, "ieee_final_tiered_benchmark.csv"), index=False)

    exact_subset = [r for r in clean_rows if r["Model Architecture"] not in ("Isolation Forest (Unsupervised)", "DistilBERT (Fine-Tuned)", "Proposed Smart Tiered Cascade")]
    pd.DataFrame(exact_subset).to_csv(os.path.join(BASE_DIR, "ieee_exact_metrics.csv"), index=False)

    bert_if_subset = [r for r in clean_rows if r["Model Architecture"] in ("Random Forest (Structural Features)", "DistilBERT (Fine-Tuned)", "Isolation Forest (Unsupervised)")]
    pd.DataFrame(bert_if_subset).to_csv(os.path.join(BASE_DIR, "ieee_bert_if_metrics.csv"), index=False)

    # Plots
    plt.rcParams.update({"font.family": "serif", "font.size": 9})
    plt.figure(figsize=(6.5, 4.8), dpi=300)
    for name, (yt, yp) in roc_data.items():
        if "Isolation Forest" in name:
            continue
        fpr_c, tpr_c, _ = roc_curve(yt, yp)
        plt.plot(fpr_c, tpr_c, lw=1.8, label=f"{name} (AUC={roc_auc_score(yt, yp):.4f})")
    plt.plot([0, 1], [0, 1], "k--", lw=1.2, label="Random Baseline")
    plt.xlabel("False Positive Rate (FPR)")
    plt.ylabel("True Positive Rate (TPR)")
    plt.title("Real CEAS 2008 Evaluation: ROC Curves (N_test = 7,831)", fontweight="bold")
    plt.legend(loc="lower right", fontsize=7.5)
    plt.grid(True, linestyle=":", alpha=0.6)
    plt.tight_layout()
    plt.savefig(os.path.join(BASE_DIR, "IEEE_ROC_Curves_Exact.png"), dpi=300)
    plt.savefig(os.path.join(BASE_DIR, "IEEE_ROC_Curves_Exact.pdf"), dpi=300)
    plt.close()

    plt.figure(figsize=(6.5, 4.8), dpi=300)
    for name, (yt, yp) in pr_data.items():
        if "Isolation Forest" in name:
            continue
        pr_p, pr_r, _ = precision_recall_curve(yt, yp)
        plt.plot(pr_r, pr_p, lw=1.8, label=f"{name} (AP={average_precision_score(yt, yp):.4f})")
    plt.xlabel("Recall")
    plt.ylabel("Precision")
    plt.title("Real CEAS 2008 Evaluation: Precision-Recall Curves (N_test = 7,831)", fontweight="bold")
    plt.legend(loc="lower left", fontsize=7.5)
    plt.grid(True, linestyle=":", alpha=0.6)
    plt.tight_layout()
    plt.savefig(os.path.join(BASE_DIR, "IEEE_PR_Curves_Exact.png"), dpi=300)
    plt.savefig(os.path.join(BASE_DIR, "IEEE_PR_Curves_Exact.pdf"), dpi=300)
    plt.close()

    best_entry = max(results, key=lambda x: x["_raw"]["f1"])
    best_cm = np.array(best_entry["_raw"]["confusion_matrix"])
    fig, ax = plt.subplots(figsize=(4.6, 4.0), dpi=300)
    cm_norm = best_cm.astype(float) / best_cm.sum(axis=1)[:, np.newaxis]
    im = ax.imshow(best_cm, interpolation="nearest", cmap=plt.cm.Blues)
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    ax.set(
        xticks=[0, 1], yticks=[0, 1],
        xticklabels=["Ham", "Phishing"], yticklabels=["Ham", "Phishing"],
        title=f"Confusion Matrix: {best_entry['Model Architecture']}",
        ylabel="True Label", xlabel="Predicted Label",
    )
    for i in range(2):
        for j in range(2):
            ax.text(
                j, i, f"{best_cm[i, j]}\n({cm_norm[i, j]*100:.1f}%)",
                ha="center", va="center",
                color="white" if cm_norm[i, j] > 0.5 else "black",
                fontweight="bold", fontsize=9,
            )
    plt.tight_layout()
    plt.savefig(os.path.join(BASE_DIR, "IEEE_Best_Confusion_Matrix.png"), dpi=300)
    plt.savefig(os.path.join(BASE_DIR, "IEEE_Best_Confusion_Matrix.pdf"), dpi=300)
    plt.close()

    # Save complete audit JSON log
    audit_log = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "dataset": {
            "source_file": "backend/CEAS_08.csv.bak",
            "total_rows": n_total,
            "ham_rows": n_ham,
            "phishing_rows": n_phish,
            "train_rows": int(len(idx_tr)),
            "test_rows": int(len(idx_te)),
            "split_strategy": "Stratified 80/20 (random_state=42)",
        },
        "distilbert_training": {
            "train_samples": BERT_TRAIN_SAMPLES,
            "val_samples": BERT_VAL_SAMPLES,
            "epochs": BERT_EPOCHS,
            "batch_size": BERT_BS,
            "learning_rate": BERT_LR,
            "max_length": BERT_MAX_LEN,
            "device": hw["execution_device"],
        },
        "cascade_routing": {
            "window": [0.15, 0.85],
            "tier1_count": tier1_count,
            "tier1_pct": round(tier1_pct, 2),
            "tier2_count": tier2_count,
            "tier2_pct": round(tier2_pct, 2),
            "tier1_subset_accuracy_pct": round(float(accuracy_score(y_te[tier1_mask], (rf_probs[tier1_mask] > 0.5).astype(int)) * 100.0), 2),
            "tier2_rf_only_accuracy_pct": round(float(accuracy_score(y_te[tier2_mask], (rf_probs[tier2_mask] > 0.5).astype(int)) * 100.0), 2),
            "probe_sample_size": len(lat_idx),
            "probe_tier1_count": probe_tier1,
            "probe_tier2_count": probe_tier2,
        },
        "latency_measurements_ms": {
            "rf_single_email_mean_ms": round(rf_single_ms, 3),
            "distilbert_single_email_mean_ms": round(bert_single_ms, 3),
            "distilbert_single_email_p95_ms": round(float(np.percentile(bert_single_times, 95)), 3),
            "distilbert_batched32_per_email_ms": round(bert_batched_ms, 3),
            "cascade_fast_single_email_mean_ms": round(cascade_fast_ms, 3),
            "cascade_fast_single_email_p95_ms": round(float(np.percentile(cascade_fast_times, 95)), 3),
            "cascade_with_shap_lime_mean_ms": round(cascade_xai_ms, 3),
            "cascade_latency_reduction_vs_bert_pct": round(latency_reduction_pct, 2),
        },
        "statistical_tests": {
            "10fold_nb_vs_rf_struct_paired_t": float(t_stat),
            "10fold_nb_vs_rf_struct_p_t": float(p_val_t),
            "10fold_nb_vs_rf_struct_wilcoxon_w": float(w_stat),
            "10fold_nb_vs_rf_struct_p_w": float(p_val_w),
            "cascade_brier_score": brier_casc,
        },
        "hardware": hw,
        "models": {r["Model Architecture"]: r["_raw"] for r in results},
        "total_wall_clock_sec": round(time.perf_counter() - t_start, 2),
    }
    log_path = os.path.join(BASE_DIR, "ieee_real_experiment_log.json")
    with open(log_path, "w", encoding="utf-8") as f:
        json.dump(audit_log, f, indent=2)

    print(f"\n[+] Full JSON audit log written to {log_path}")
    print(f"[+] Total runtime: {time.perf_counter() - t_start:.1f}s")


if __name__ == "__main__":
    main()
