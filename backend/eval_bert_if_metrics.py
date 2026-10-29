import time
import os
import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, matthews_corrcoef, average_precision_score, confusion_matrix
)
from sklearn.model_selection import train_test_split
from transformers import AutoTokenizer, AutoModelForSequenceClassification

from train_model import create_dataset
from train_pipeline import generate_mock_data

def evaluate_bert_and_isolation_forest():
    print("=" * 75)
    print("     IEEE EVALUATION: BERT TRANSFORMER & ISOLATION FOREST ANOMALY DETECTOR")
    print("=" * 75)

    # 1. Load Data
    df_nlp = create_dataset()
    texts = df_nlp["text"].tolist()
    labels = df_nlp["label"].values

    # Structural data for Isolation Forest
    X_struct, y_struct = generate_mock_data(n_samples=1000)
    X_struct_feats = X_struct.drop(columns=["body_text"], errors='ignore')

    # Train / Test split for NLP
    X_tr_txt, X_te_txt, y_tr_nlp, y_te_nlp = train_test_split(texts, labels, test_size=0.3, random_state=42, stratify=labels)
    X_tr_str, X_te_str, y_tr_str, y_te_str = train_test_split(X_struct_feats, y_struct, test_size=0.3, random_state=42, stratify=y_struct)

    # -------------------------------------------------------------
    # A. Evaluate Isolation Forest (Unsupervised Anomaly Detector)
    # -------------------------------------------------------------
    print("\n[+] Evaluating Isolation Forest (Anomaly Detection)...")
    iso_forest = IsolationForest(contamination=0.28, random_state=42)
    iso_forest.fit(X_tr_str)

    start_t = time.time()
    raw_preds = iso_forest.predict(X_te_str)
    end_t = time.time()
    if_latency = ((end_t - start_t) / len(X_te_str)) * 1000

    # Convert Isolation Forest outputs: -1 (anomaly -> phishing = 1), 1 (normal -> benign = 0)
    if_preds = np.where(raw_preds == -1, 1, 0)
    if_scores = -iso_forest.score_samples(X_te_str) # anomaly decision function score

    cm_if = confusion_matrix(y_te_str, if_preds)
    tn, fp, fn, tp = cm_if.ravel()
    fpr_if = fp / (fp + tn) if (fp + tn) > 0 else 0
    fnr_if = fn / (fn + tp) if (fn + tp) > 0 else 0

    if_metrics = {
        "Model Architecture": "Isolation Forest (Unsupervised)",
        "Accuracy (%)": f"{accuracy_score(y_te_str, if_preds)*100:.2f}%",
        "Precision (%)": f"{precision_score(y_te_str, if_preds, zero_division=0)*100:.2f}%",
        "Recall (%)": f"{recall_score(y_te_str, if_preds, zero_division=0)*100:.2f}%",
        "F1-Score (%)": f"{f1_score(y_te_str, if_preds, zero_division=0)*100:.2f}%",
        "ROC-AUC": f"{roc_auc_score(y_te_str, if_scores):.4f}",
        "MCC": f"{matthews_corrcoef(y_te_str, if_preds):.4f}",
        "PR-AUC": f"{average_precision_score(y_te_str, if_scores):.4f}",
        "FPR (%)": f"{fpr_if*100:.2f}%",
        "FNR (%)": f"{fnr_if*100:.2f}%",
        "Latency (ms)": f"{if_latency:.3f} ms"
    }

    # -------------------------------------------------------------
    # B. Evaluate DistilBERT (Transformer NLP)
    # -------------------------------------------------------------
    print("\n[+] Evaluating DistilBERT (Transformer-based Deep NLP)...")
    model_name = "distilbert-base-uncased"
    tokenizer = AutoTokenizer.from_pretrained(model_name)
    model = AutoModelForSequenceClassification.from_pretrained(model_name, num_labels=2)
    model.eval()

    inputs = tokenizer(X_te_txt, padding=True, truncation=True, return_tensors="pt")

    start_t = time.time()
    with torch.no_grad():
        outputs = model(**inputs)
        logits = outputs.logits
        probs = torch.softmax(logits, dim=-1)[:, 1].numpy()
        bert_preds = torch.argmax(logits, dim=-1).numpy()
    end_t = time.time()
    bert_latency = ((end_t - start_t) / len(X_te_txt)) * 1000

    cm_bert = confusion_matrix(y_te_nlp, bert_preds)
    tn, fp, fn, tp = cm_bert.ravel()
    fpr_bert = fp / (fp + tn) if (fp + tn) > 0 else 0
    fnr_bert = fn / (fn + tp) if (fn + tp) > 0 else 0

    bert_metrics = {
        "Model Architecture": "DistilBERT Transformer (Pre-trained)",
        "Accuracy (%)": f"{accuracy_score(y_te_nlp, bert_preds)*100:.2f}%",
        "Precision (%)": f"{precision_score(y_te_nlp, bert_preds, zero_division=0)*100:.2f}%",
        "Recall (%)": f"{recall_score(y_te_nlp, bert_preds, zero_division=0)*100:.2f}%",
        "F1-Score (%)": f"{f1_score(y_te_nlp, bert_preds, zero_division=0)*100:.2f}%",
        "ROC-AUC": f"{roc_auc_score(y_te_nlp, probs):.4f}",
        "MCC": f"{matthews_corrcoef(y_te_nlp, bert_preds):.4f}",
        "PR-AUC": f"{average_precision_score(y_te_nlp, probs):.4f}",
        "FPR (%)": f"{fpr_bert*100:.2f}%",
        "FNR (%)": f"{fnr_bert*100:.2f}%",
        "Latency (ms)": f"{bert_latency:.3f} ms"
    }

    # -------------------------------------------------------------
    # C. Random Forest Benchmark
    # -------------------------------------------------------------
    rf = RandomForestClassifier(n_estimators=100, random_state=42)
    rf.fit(X_tr_str, y_tr_str)
    start_t = time.time()
    rf_preds = rf.predict(X_te_str)
    end_t = time.time()
    rf_latency = ((end_t - start_t) / len(X_te_str)) * 1000
    rf_probs = rf.predict_proba(X_te_str)[:, 1]

    cm_rf = confusion_matrix(y_te_str, rf_preds)
    tn, fp, fn, tp = cm_rf.ravel()
    fpr_rf = fp / (fp + tn) if (fp + tn) > 0 else 0
    fnr_rf = fn / (fn + tp) if (fn + tp) > 0 else 0

    rf_metrics = {
        "Model Architecture": "Random Forest (Proposed Structural)",
        "Accuracy (%)": f"{accuracy_score(y_te_str, rf_preds)*100:.2f}%",
        "Precision (%)": f"{precision_score(y_te_str, rf_preds, zero_division=0)*100:.2f}%",
        "Recall (%)": f"{recall_score(y_te_str, rf_preds, zero_division=0)*100:.2f}%",
        "F1-Score (%)": f"{f1_score(y_te_str, rf_preds, zero_division=0)*100:.2f}%",
        "ROC-AUC": f"{roc_auc_score(y_te_str, rf_probs):.4f}",
        "MCC": f"{matthews_corrcoef(y_te_str, rf_preds):.4f}",
        "PR-AUC": f"{average_precision_score(y_te_str, rf_probs):.4f}",
        "FPR (%)": f"{fpr_rf*100:.2f}%",
        "FNR (%)": f"{fnr_rf*100:.2f}%",
        "Latency (ms)": f"{rf_latency:.3f} ms"
    }

    res_df = pd.DataFrame([rf_metrics, bert_metrics, if_metrics])
    print("\n" + "=" * 75)
    print("           EXACT COMPARATIVE TABLE (BERT vs ISOLATION FOREST vs RF)")
    print("=" * 75)
    print(res_df.to_string(index=False))

    res_df.to_csv("ieee_bert_if_metrics.csv", index=False)
    print("\n[+] Exported exact metrics to 'ieee_bert_if_metrics.csv'")

if __name__ == "__main__":
    evaluate_bert_and_isolation_forest()
