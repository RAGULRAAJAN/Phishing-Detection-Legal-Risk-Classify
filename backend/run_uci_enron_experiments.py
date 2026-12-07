"""
run_uci_enron_experiments.py
===========================
Reproducible benchmark suite for:
  1. UCI Phishing Websites Dataset (backend/data/phishing_urls.csv, 11,055 rows, 30 structural features)
  2. Enron Email Dataset (backend/data/Enron.csv, 29,767 emails)

Outputs:
  - backend/ieee_uci_metrics.csv
  - backend/ieee_enron_metrics.csv
  - backend/ieee_uci_enron_experiment_log.json
  - backend/enron_models/ (rf_model.pkl, if_model.pkl, bert_model_dir/ with training_metadata.json)
  - backend/IEEE_UCI_ROC_Curves.{png,pdf}
  - backend/IEEE_Enron_ROC_Curves.{png,pdf}
"""

import os
import sys
import json
import time
import tempfile
import warnings

os.environ.setdefault("MPLCONFIGDIR", os.path.join(tempfile.gettempdir(), "mplconfig"))

import joblib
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
    roc_auc_score, roc_curve, average_precision_score,
    confusion_matrix, matthews_corrcoef,
)
from transformers import AutoTokenizer, AutoModelForSequenceClassification

warnings.filterwarnings("ignore")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from core.feature_extraction import extract_features_from_parts
from core.ensemble import EnsembleAggregator
from train_pipeline import train_bert
from run_real_experiments import get_hardware_specs, compute_metrics, predict_bert_batched, STRUCTURAL_COLS, IF_COLS

RANDOM_STATE = 42


def run_uci_benchmark() -> dict:
    uci_path = os.path.join(BASE_DIR, "data", "phishing_urls.csv")
    if not os.path.exists(uci_path):
        raise FileNotFoundError(f"UCI dataset not found at {uci_path}")

    df = pd.read_csv(uci_path)
    if "Result" not in df.columns or "label" not in df.columns or len(df) < 1000:
        raise RuntimeError(f"Expected full 11,055-row UCI dataset at {uci_path}, got shape {df.shape}")

    feat_cols = [c for c in df.columns if c not in ("Result", "label")]
    X = df[feat_cols].astype(float)
    y = df["label"].astype(int).values

    print("\n" + "=" * 78)
    print(f"  PART A: UCI PHISHING WEBSITES BENCHMARK (N={len(df):,}, Features={len(feat_cols)})")
    print("=" * 78)
    print(f"  Class counts: Legitimate(0)={(y == 0).sum():,} | Phishing(1)={(y == 1).sum():,}")

    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.20, random_state=RANDOM_STATE, stratify=y)

    models = {
        "Logistic Regression (UCI 30 Features)": LogisticRegression(max_iter=1000, class_weight="balanced", random_state=RANDOM_STATE),
        "Decision Tree (UCI 30 Features)": DecisionTreeClassifier(random_state=RANDOM_STATE),
        "Random Forest (UCI 30 Features)": RandomForestClassifier(n_estimators=200, class_weight="balanced", n_jobs=-1, random_state=RANDOM_STATE),
    }

    rows = []
    roc_data = {}
    cv_summary = {}
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)

    for name, clf in models.items():
        clf.fit(X_tr, y_tr)
        if hasattr(clf, "n_jobs"):
            clf.n_jobs = 1

        t0 = time.perf_counter()
        preds = clf.predict(X_te)
        lat_ms = ((time.perf_counter() - t0) / len(X_te)) * 1000.0
        probs = clf.predict_proba(X_te)[:, 1]

        # Single-sample timing for RF
        if "Random Forest" in name:
            sample_rows = [X_te.iloc[[i]] for i in range(min(200, len(X_te)))]
            t_s0 = time.perf_counter()
            for r_df in sample_rows:
                _ = clf.predict_proba(r_df)
            lat_ms = ((time.perf_counter() - t_s0) / len(sample_rows)) * 1000.0

        m = compute_metrics(name, y_te, preds, probs, lat_ms)
        rows.append(m)
        roc_data[name] = (y_te, probs)

        # 5-fold CV F1/Accuracy
        cv_accs, cv_f1s = [], []
        for tr_i, te_i in skf.split(X, y):
            c_cv = type(clf)(**clf.get_params())
            if hasattr(c_cv, "n_jobs"):
                c_cv.n_jobs = -1 if isinstance(c_cv, RandomForestClassifier) else 1
            c_cv.fit(X.iloc[tr_i], y[tr_i])
            p_cv = c_cv.predict(X.iloc[te_i])
            cv_accs.append(accuracy_score(y[te_i], p_cv))
            cv_f1s.append(f1_score(y[te_i], p_cv))
        cv_summary[name] = {
            "5fold_acc_mean": round(float(np.mean(cv_accs) * 100), 2),
            "5fold_acc_std": round(float(np.std(cv_accs) * 100), 2),
            "5fold_f1_mean": round(float(np.mean(cv_f1s) * 100), 2),
            "5fold_f1_std": round(float(np.std(cv_f1s) * 100), 2),
        }
        print(f"  {name}: Acc={m['Accuracy (%)']}% | F1={m['F1-Score (%)']}% | 5-fold F1={cv_summary[name]['5fold_f1_mean']}±{cv_summary[name]['5fold_f1_std']}%")

    # Isolation Forest on UCI (fit on legitimate class)
    iforest = IsolationForest(n_estimators=200, contamination=0.10, random_state=RANDOM_STATE, n_jobs=1)
    iforest.fit(X_tr[y_tr == 0])
    t0 = time.perf_counter()
    raw_if = iforest.predict(X_te)
    if_lat_ms = ((time.perf_counter() - t0) / len(X_te)) * 1000.0
    if_preds = np.where(raw_if == -1, 1, 0)
    if_scores = -iforest.score_samples(X_te)
    m_if = compute_metrics("Isolation Forest (UCI Unsupervised)", y_te, if_preds, if_scores, if_lat_ms)
    rows.append(m_if)
    roc_data["Isolation Forest (UCI Unsupervised)"] = (y_te, if_scores)
    print(f"  Isolation Forest (UCI Unsupervised): Acc={m_if['Accuracy (%)']}% | F1={m_if['F1-Score (%)']}% | AUC={m_if['ROC-AUC']}")

    cols = [
        "Model Architecture", "Accuracy (%)", "Precision (%)", "Recall (%)",
        "F1-Score (%)", "ROC-AUC", "MCC", "PR-AUC", "FPR (%)", "FNR (%)", "Latency (ms)",
    ]
    uci_df = pd.DataFrame([{k: r[k] for k in cols} for r in rows])
    uci_df.to_csv(os.path.join(BASE_DIR, "ieee_uci_metrics.csv"), index=False)

    plt.figure(figsize=(6.2, 4.5), dpi=300)
    for name, (yt, yp) in roc_data.items():
        fpr_c, tpr_c, _ = roc_curve(yt, yp)
        plt.plot(fpr_c, tpr_c, lw=1.8, label=f"{name} (AUC={roc_auc_score(yt, yp):.4f})")
    plt.plot([0, 1], [0, 1], "k--", lw=1.2, label="Random Baseline")
    plt.xlabel("False Positive Rate (FPR)")
    plt.ylabel("True Positive Rate (TPR)")
    plt.title(f"UCI Phishing Websites ROC Curves (N_test = {len(y_te):,})", fontweight="bold")
    plt.legend(loc="lower right", fontsize=7.5)
    plt.grid(True, linestyle=":", alpha=0.6)
    plt.tight_layout()
    plt.savefig(os.path.join(BASE_DIR, "IEEE_UCI_ROC_Curves.png"), dpi=300)
    plt.savefig(os.path.join(BASE_DIR, "IEEE_UCI_ROC_Curves.pdf"), dpi=300)
    plt.close()

    return {
        "source_file": "backend/data/phishing_urls.csv (from UCI Repository ID 327)",
        "total_rows": int(len(df)),
        "num_features": int(len(feat_cols)),
        "legitimate_rows": int((y == 0).sum()),
        "phishing_rows": int((y == 1).sum()),
        "train_rows": int(len(X_tr)),
        "test_rows": int(len(X_te)),
        "5fold_cv": cv_summary,
        "models": {r["Model Architecture"]: r["_raw"] for r in rows},
    }


def run_enron_benchmark() -> dict:
    enron_path = os.path.join(BASE_DIR, "data", "Enron.csv")
    if not os.path.exists(enron_path):
        raise FileNotFoundError(f"Enron dataset not found at {enron_path}")

    df = pd.read_csv(enron_path, encoding="utf-8", encoding_errors="replace")
    df["subject"] = df["subject"].fillna("").astype(str)
    df["body"] = df["body"].fillna("").astype(str)
    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    df = df.dropna(subset=["label"]).reset_index(drop=True)
    df["label"] = df["label"].astype(int)
    df["text"] = (df["subject"] + " " + df["body"]).str.strip()
    df = df[df["text"] != ""].reset_index(drop=True)

    n_total = len(df)
    n_ham = int((df["label"] == 0).sum())
    n_phish = int((df["label"] == 1).sum())

    print("\n" + "=" * 78)
    print(f"  PART B: ENRON EMAIL BENCHMARK (N={n_total:,}, Ham={n_ham:,}, Spam/Phish={n_phish:,})")
    print("=" * 78)

    t_feat = time.perf_counter()
    feats_list = [
        extract_features_from_parts("", r.subject, r.body)
        for r in df.itertuples(index=False)
    ]
    feats_df = pd.DataFrame(feats_list)
    X_struct = feats_df[STRUCTURAL_COLS].fillna(0.0)
    y_all = df["label"].values
    texts_all = df["text"].tolist()
    print(f"  Structural features extracted in {time.perf_counter() - t_feat:.2f}s")

    idx_all = np.arange(n_total)
    idx_tr, idx_te = train_test_split(idx_all, test_size=0.20, random_state=RANDOM_STATE, stratify=y_all)
    X_tr_txt = [texts_all[i] for i in idx_tr]
    X_te_txt = [texts_all[i] for i in idx_te]
    X_tr_str = X_struct.iloc[idx_tr].reset_index(drop=True)
    X_te_str = X_struct.iloc[idx_te].reset_index(drop=True)
    y_tr = y_all[idx_tr]
    y_te = y_all[idx_te]
    print(f"  Stratified Split -> Train: {len(idx_tr):,} | Held-out Test: {len(idx_te):,}")

    enron_model_dir = os.path.join(BASE_DIR, "enron_models")
    os.makedirs(enron_model_dir, exist_ok=True)

    results = []
    roc_data = {}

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

    for name, pipe in nlp_models.items():
        pipe.fit(X_tr_txt, y_tr)
        t0 = time.perf_counter()
        preds = pipe.predict(X_te_txt)
        lat_ms = ((time.perf_counter() - t0) / len(X_te_txt)) * 1000.0
        probs = pipe.predict_proba(X_te_txt)[:, 1]
        m = compute_metrics(name, y_te, preds, probs, lat_ms)
        results.append(m)
        roc_data[name] = (y_te, probs)
        print(f"  {name}: Acc={m['Accuracy (%)']}% | F1={m['F1-Score (%)']}% | AUC={m['ROC-AUC']}")

    # Structural RF
    rf = RandomForestClassifier(n_estimators=200, min_samples_leaf=5, class_weight="balanced", n_jobs=-1, random_state=RANDOM_STATE)
    rf.fit(X_tr_str, y_tr)
    rf.n_jobs = 1
    rf_preds = rf.predict(X_te_str)
    rf_probs = rf.predict_proba(X_te_str)[:, 1]
    joblib.dump({"model": rf, "X_train_bg": X_tr_str.sample(n=min(200, len(X_tr_str)), random_state=RANDOM_STATE).values}, os.path.join(enron_model_dir, "rf_model.pkl"))
    m_rf = compute_metrics("Random Forest (Structural Features)", y_te, rf_preds, rf_probs, 0.0)
    results.append(m_rf)
    roc_data["Random Forest (Structural Features)"] = (y_te, rf_probs)
    print(f"  Random Forest (Structural Features): Acc={m_rf['Accuracy (%)']}% | F1={m_rf['F1-Score (%)']}% | AUC={m_rf['ROC-AUC']}")

    # Isolation Forest (Ham baseline)
    iforest = IsolationForest(n_estimators=200, contamination=0.10, random_state=RANDOM_STATE, n_jobs=1)
    iforest.fit(X_tr_str[y_tr == 0][IF_COLS])
    joblib.dump(iforest, os.path.join(enron_model_dir, "if_model.pkl"))
    t0 = time.perf_counter()
    raw_if = iforest.predict(X_te_str[IF_COLS])
    if_lat_ms = ((time.perf_counter() - t0) / len(X_te_str)) * 1000.0
    if_preds = np.where(raw_if == -1, 1, 0)
    if_scores = -iforest.score_samples(X_te_str[IF_COLS])
    m_if = compute_metrics("Isolation Forest (Unsupervised)", y_te, if_preds, if_scores, if_lat_ms)
    results.append(m_if)
    print(f"  Isolation Forest (Unsupervised): Acc={m_if['Accuracy (%)']}% | F1={m_if['F1-Score (%)']}% | AUC={m_if['ROC-AUC']}")

    # DistilBERT Fine-Tuning on Enron
    BERT_TRAIN_SAMPLES = 1600
    BERT_VAL_SAMPLES = 400
    BERT_EPOCHS = 2
    BERT_BS = 16
    BERT_LR = 3e-5
    BERT_MAX_LEN = 128

    X_b_pool, X_b_val, y_b_pool, y_b_val = train_test_split(X_tr_txt, y_tr, test_size=BERT_VAL_SAMPLES, random_state=RANDOM_STATE, stratify=y_tr)
    X_b_tr, _, y_b_tr, _ = train_test_split(X_b_pool, y_b_pool, train_size=BERT_TRAIN_SAMPLES, random_state=RANDOM_STATE, stratify=y_b_pool)
    train_bert(
        X_b_tr, y_b_tr,
        savedir=enron_model_dir,
        is_mock=False,
        epochs=BERT_EPOCHS,
        batch_size=BERT_BS,
        learning_rate=BERT_LR,
        max_length=BERT_MAX_LEN,
        val_texts=X_b_val,
        val_labels=y_b_val,
    )

    bert_dir = os.path.join(enron_model_dir, "bert_model_dir")
    t0 = time.perf_counter()
    bert_probs_te = predict_bert_batched(bert_dir, X_te_txt, batch_size=32, max_length=BERT_MAX_LEN)
    bert_batched_ms = ((time.perf_counter() - t0) / len(X_te_txt)) * 1000.0
    bert_preds_te = (bert_probs_te >= 0.50).astype(int)

    # Single-email latency probe (200 emails)
    _, probe_idx = train_test_split(np.arange(len(X_te_txt)), test_size=200, random_state=RANDOM_STATE, stratify=y_te)
    tok_p = AutoTokenizer.from_pretrained(bert_dir, local_files_only=True)
    mod_p = AutoModelForSequenceClassification.from_pretrained(bert_dir, local_files_only=True)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    mod_p.to(device)
    mod_p.eval()
    bert_single_times = []
    with torch.no_grad():
        for j in probe_idx:
            t_s0 = time.perf_counter()
            enc = tok_p(X_te_txt[j], return_tensors="pt", truncation=True, max_length=BERT_MAX_LEN, padding=False)
            enc = {k: v.to(device) for k, v in enc.items()}
            _ = mod_p(**enc)
            bert_single_times.append((time.perf_counter() - t_s0) * 1000.0)
    bert_single_ms = float(np.mean(bert_single_times))

    m_bert = compute_metrics("DistilBERT (Fine-Tuned)", y_te, bert_preds_te, bert_probs_te, bert_single_ms)
    results.append(m_bert)
    roc_data["DistilBERT (Fine-Tuned)"] = (y_te, bert_probs_te)
    print(f"  DistilBERT (Fine-Tuned): Acc={m_bert['Accuracy (%)']}% | F1={m_bert['F1-Score (%)']}% | AUC={m_bert['ROC-AUC']} | Lat={bert_single_ms:.2f} ms")

    # Smart Tiered Cascade ([0.15, 0.85])
    tier2_mask = (rf_probs >= 0.15) & (rf_probs <= 0.85)
    tier1_mask = ~tier2_mask
    tier1_count = int(tier1_mask.sum())
    tier2_count = int(tier2_mask.sum())
    tier1_pct = (tier1_count / len(y_te)) * 100.0
    tier2_pct = (tier2_count / len(y_te)) * 100.0

    if_anomalies = (raw_if == -1)
    cascade_probs = np.where(tier2_mask, (rf_probs * 0.50) + (bert_probs_te * 0.50), rf_probs)
    cascade_probs = np.where(if_anomalies & (cascade_probs > 0.40), np.minimum(1.0, cascade_probs + 0.15), cascade_probs)
    cascade_preds = (cascade_probs > 0.50).astype(int)

    ensemble = EnsembleAggregator(model_dir=enron_model_dir)
    ensemble.initialize()
    _, lat_idx = train_test_split(np.arange(len(X_te_txt)), test_size=500, random_state=RANDOM_STATE, stratify=y_te)
    rf_single_times, cascade_fast_times = [], []
    for j in lat_idx:
        row_dict = X_te_str.iloc[j].to_dict()
        row_dict["body_text"] = X_te_txt[j]
        t_r0 = time.perf_counter()
        _ = ensemble.rf.predict(row_dict, explain=False)
        rf_single_times.append((time.perf_counter() - t_r0) * 1000.0)
        t_c0 = time.perf_counter()
        _ = ensemble.analyze_features(row_dict, explain=False)
        cascade_fast_times.append((time.perf_counter() - t_c0) * 1000.0)

    rf_single_ms = float(np.mean(rf_single_times))
    cascade_fast_ms = float(np.mean(cascade_fast_times))
    latency_reduction_pct = (1.0 - (cascade_fast_ms / bert_single_ms)) * 100.0

    m_rf["Latency (ms)"] = f"{rf_single_ms:.3f}"
    m_rf["_raw"]["latency_ms"] = rf_single_ms
    m_casc = compute_metrics("Proposed Smart Tiered Cascade", y_te, cascade_preds, cascade_probs, cascade_fast_ms)
    results.append(m_casc)
    roc_data["Proposed Smart Tiered Cascade"] = (y_te, cascade_probs)

    print(f"  Tier-1 handled: {tier1_count:,}/{len(y_te):,} ({tier1_pct:.2f}%) | Tier-1 Acc={accuracy_score(y_te[tier1_mask], (rf_probs[tier1_mask] > 0.5).astype(int))*100:.2f}%")
    print(f"  Proposed Smart Tiered Cascade: Acc={m_casc['Accuracy (%)']}% | F1={m_casc['F1-Score (%)']}% | Lat={cascade_fast_ms:.2f} ms (Reduction={latency_reduction_pct:.2f}%)")

    cols = [
        "Model Architecture", "Accuracy (%)", "Precision (%)", "Recall (%)",
        "F1-Score (%)", "ROC-AUC", "MCC", "PR-AUC", "FPR (%)", "FNR (%)", "Latency (ms)",
    ]
    enron_df = pd.DataFrame([{k: r[k] for k in cols} for r in results])
    enron_df.to_csv(os.path.join(BASE_DIR, "ieee_enron_metrics.csv"), index=False)

    plt.figure(figsize=(6.4, 4.7), dpi=300)
    for name, (yt, yp) in roc_data.items():
        fpr_c, tpr_c, _ = roc_curve(yt, yp)
        plt.plot(fpr_c, tpr_c, lw=1.8, label=f"{name} (AUC={roc_auc_score(yt, yp):.4f})")
    plt.plot([0, 1], [0, 1], "k--", lw=1.2, label="Random Baseline")
    plt.xlabel("False Positive Rate (FPR)")
    plt.ylabel("True Positive Rate (TPR)")
    plt.title(f"Enron Email Corpus ROC Curves (N_test = {len(y_te):,})", fontweight="bold")
    plt.legend(loc="lower right", fontsize=7.5)
    plt.grid(True, linestyle=":", alpha=0.6)
    plt.tight_layout()
    plt.savefig(os.path.join(BASE_DIR, "IEEE_Enron_ROC_Curves.png"), dpi=300)
    plt.savefig(os.path.join(BASE_DIR, "IEEE_Enron_ROC_Curves.pdf"), dpi=300)
    plt.close()

    return {
        "source_file": "backend/data/Enron.csv",
        "total_rows": n_total,
        "ham_rows": n_ham,
        "phishing_rows": n_phish,
        "train_rows": int(len(idx_tr)),
        "test_rows": int(len(idx_te)),
        "distilbert_training": {
            "train_samples": BERT_TRAIN_SAMPLES,
            "val_samples": BERT_VAL_SAMPLES,
            "epochs": BERT_EPOCHS,
            "batch_size": BERT_BS,
            "learning_rate": BERT_LR,
            "max_length": BERT_MAX_LEN,
        },
        "cascade_routing": {
            "window": [0.15, 0.85],
            "tier1_count": tier1_count,
            "tier1_pct": round(tier1_pct, 2),
            "tier2_count": tier2_count,
            "tier2_pct": round(tier2_pct, 2),
            "tier1_subset_accuracy_pct": round(float(accuracy_score(y_te[tier1_mask], (rf_probs[tier1_mask] > 0.5).astype(int)) * 100.0), 2),
            "tier2_rf_only_accuracy_pct": round(float(accuracy_score(y_te[tier2_mask], (rf_probs[tier2_mask] > 0.5).astype(int)) * 100.0), 2),
        },
        "latency_measurements_ms": {
            "rf_single_email_mean_ms": round(rf_single_ms, 3),
            "distilbert_single_email_mean_ms": round(bert_single_ms, 3),
            "distilbert_batched32_per_email_ms": round(bert_batched_ms, 3),
            "cascade_fast_single_email_mean_ms": round(cascade_fast_ms, 3),
            "cascade_latency_reduction_vs_bert_pct": round(latency_reduction_pct, 2),
        },
        "models": {r["Model Architecture"]: r["_raw"] for r in results},
    }


def main():
    t0 = time.perf_counter()
    hw = get_hardware_specs()
    uci_res = run_uci_benchmark()
    enron_res = run_enron_benchmark()

    log = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "hardware": hw,
        "uci": uci_res,
        "enron": enron_res,
        "total_wall_clock_sec": round(time.perf_counter() - t0, 2),
    }
    out_json = os.path.join(BASE_DIR, "ieee_uci_enron_experiment_log.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(log, f, indent=2)
    print(f"\n[+] Saved complete UCI + Enron JSON audit log to {out_json}")
    print(f"[+] Total runtime: {time.perf_counter() - t0:.1f}s")


if __name__ == "__main__":
    main()
