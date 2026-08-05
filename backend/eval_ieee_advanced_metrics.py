import os
import time
import numpy as np
import pandas as pd
from scipy import stats
from sklearn.metrics import brier_score_loss, f1_score, accuracy_score
from sklearn.model_selection import StratifiedKFold
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline

from train_pipeline import generate_mock_data

def run_advanced_ieee_metrics():
    print("=" * 75)
    print("   IEEE ADVANCED & OPERATIONAL METRICS (STATISTICAL TESTS & ABLATION)")
    print("=" * 75)

    # 1. Model Storage & Memory Footprint (Disk Size)
    backend_dir = "."
    files_to_check = {
        "Random Forest Model (.pkl)": "rf_model.pkl",
        "Isolation Forest Anomaly Model (.pkl)": "if_model.pkl",
        "TF-IDF Phishing Model (.pkl)": "phishing_model.pkl",
        "Exact Metrics Data (.csv)": "ieee_exact_metrics.csv"
    }

    print("\n--- 1. MODEL RESOURCE & DISK FOOTPRINT ---")
    file_stats = []
    for name, fpath in files_to_check.items():
        if os.path.exists(fpath):
            size_mb = os.path.getsize(fpath) / (1024 * 1024)
            file_stats.append({"Artifact / Model": name, "File Size (MB)": f"{size_mb:.3f} MB"})
            print(f"[+] {name}: {size_mb:.3f} MB")
        else:
            file_stats.append({"Artifact / Model": name, "File Size (MB)": "N/A"})

    # 2. Statistical Significance Testing (Paired t-test & Wilcoxon Test)
    print("\n--- 2. STATISTICAL SIGNIFICANCE (HYPOTHESIS TESTING) ---")
    X_struct, y_struct = generate_mock_data(n_samples=1000)
    X_feats = X_struct.drop(columns=["body_text"], errors='ignore')

    skf = StratifiedKFold(n_splits=10, shuffle=True, random_state=42)
    rf_scores = []
    lr_scores = []
    rf_probs_all = []
    y_all = []

    rf = RandomForestClassifier(n_estimators=100, random_state=42)
    lr = LogisticRegression(random_state=42)

    for train_idx, test_idx in skf.split(X_feats, y_struct):
        X_tr, X_te = X_feats.iloc[train_idx], X_feats.iloc[test_idx]
        y_tr, y_te = y_struct[train_idx], y_struct[test_idx]

        rf.fit(X_tr, y_tr)
        lr.fit(X_tr, y_tr)

        rf_pred = rf.predict(X_te)
        lr_pred = lr.predict(X_te)

        rf_scores.append(f1_score(y_te, rf_pred))
        lr_scores.append(f1_score(y_te, lr_pred))

        rf_probs_all.extend(rf.predict_proba(X_te)[:, 1])
        y_all.extend(y_te)

    # Paired t-test
    t_stat, p_val_t = stats.ttest_rel(rf_scores, lr_scores)
    # Wilcoxon signed-rank test
    w_stat, p_val_w = stats.wilcoxon(rf_scores, lr_scores)

    print(f"[+] Paired t-test t-statistic: {t_stat:.4f}, p-value: {p_val_t:.4e}")
    print(f"[+] Wilcoxon signed-rank statistic: {w_stat:.4f}, p-value: {p_val_w:.4e}")
    print(f"[+] Statistical Significance at alpha=0.05? {'YES (p < 0.05)' if p_val_t < 0.05 else 'NO'}")

    # 3. Model Calibration (Brier Score)
    print("\n--- 3. MODEL CONFIDENCE CALIBRATION ---")
    brier = brier_score_loss(y_all, rf_probs_all)
    print(f"[+] Brier Score Loss (Lower is better, 0.0 = perfect): {brier:.4f}")

    # 4. Feature Ablation Study
    print("\n--- 4. FEATURE ABLATION STUDY (Impact of Individual Features) ---")
    ablation_results = []
    
    # Baseline with all features
    base_f1 = np.mean(rf_scores)
    ablation_results.append({"Ablation Experiment": "Full Proposed Model (All Features)", "F1-Score (%)": f"{base_f1*100:.2f}%", "Drop in F1 (%)": "0.00%"})

    features = list(X_feats.columns)
    for feat in features:
        X_ablated = X_feats.drop(columns=[feat])
        abl_scores = []
        for train_idx, test_idx in skf.split(X_ablated, y_struct):
            X_tr, X_te = X_ablated.iloc[train_idx], X_ablated.iloc[test_idx]
            y_tr, y_te = y_struct[train_idx], y_struct[test_idx]
            rf.fit(X_tr, y_tr)
            preds = rf.predict(X_te)
            abl_scores.append(f1_score(y_te, preds))
        
        abl_f1 = np.mean(abl_scores)
        drop = (base_f1 - abl_f1) * 100
        ablation_results.append({
            "Ablation Experiment": f"Remove '{feat}'",
            "F1-Score (%)": f"{abl_f1*100:.2f}%",
            "Drop in F1 (%)": f"-{drop:.2f}%"
        })

    abl_df = pd.DataFrame(ablation_results)
    print(abl_df.to_string(index=False))
    abl_df.to_csv("ieee_ablation_study.csv", index=False)
    print("\n[+] Ablation results saved to 'ieee_ablation_study.csv'")

if __name__ == "__main__":
    run_advanced_ieee_metrics()
