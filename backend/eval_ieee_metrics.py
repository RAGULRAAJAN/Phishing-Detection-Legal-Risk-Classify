import time
import os
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import StratifiedKFold
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, roc_curve, precision_recall_curve, average_precision_score,
    confusion_matrix, matthews_corrcoef, cohen_kappa_score
)

from train_model import create_dataset, extract_features
from train_pipeline import generate_mock_data

def run_evaluation():
    print("=" * 75)
    print("     IEEE PUBLICATION METRICS EXTRACTION FOR PHISHING DETECTION SYSTEM")
    print("=" * 75)

    # 1. Load Primary NLP Text Dataset
    df_nlp = create_dataset()
    X_text = df_nlp["text"]
    y_nlp = df_nlp["label"].values

    # 2. Load Structural Feature Dataset (from train_pipeline simulation)
    X_struct, y_struct = generate_mock_data(n_samples=1000)
    X_struct_feats = X_struct.drop(columns=["body_text"], errors='ignore')

    print(f"\n[+] NLP Text Dataset Size: {len(df_nlp)} samples ({np.bincount(y_nlp)[0]} Benign, {np.bincount(y_nlp)[1]} Phishing)")
    print(f"[+] Structural Feature Dataset Size: {len(X_struct)} samples ({np.bincount(y_struct)[0]} Benign, {np.bincount(y_struct)[1]} Phishing)")

    # Models list to evaluate
    nlp_models = {
        "Multinomial Naive Bayes (NLP)": Pipeline([
            ('tfidf', TfidfVectorizer(stop_words="english")),
            ('clf', MultinomialNB())
        ]),
        "Decision Tree Classifier (NLP)": Pipeline([
            ('tfidf', TfidfVectorizer(stop_words="english")),
            ('clf', DecisionTreeClassifier(random_state=42))
        ]),
        "Logistic Regression (TF-IDF + Rules)": Pipeline([
            ('tfidf', TfidfVectorizer(stop_words="english", max_features=5000, ngram_range=(1, 2))),
            ('clf', LogisticRegression(random_state=42, class_weight='balanced'))
        ]),
        "Random Forest (TF-IDF + Rules)": Pipeline([
            ('tfidf', TfidfVectorizer(stop_words="english", max_features=5000, ngram_range=(1, 2))),
            ('clf', RandomForestClassifier(n_estimators=100, random_state=42))
        ])
    }

    n_splits = 5
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)

    results = []
    roc_data = {}
    pr_data = {}
    best_cm = None
    best_model_name = ""
    highest_f1 = -1

    # Evaluate NLP Models
    for name, model in nlp_models.items():
        accs, precs, recs, f1s, aucs, mccs, pr_aucs, fprs, fnrs, latencies = [], [], [], [], [], [], [], [], [], []
        all_y_true, all_y_probs, all_y_preds = [], [], []

        for train_idx, test_idx in skf.split(X_text, y_nlp):
            X_tr, X_te = X_text.iloc[train_idx], X_text.iloc[test_idx]
            y_tr, y_te = y_nlp[train_idx], y_nlp[test_idx]

            model.fit(X_tr, y_tr)

            start_t = time.time()
            preds = model.predict(X_te)
            end_t = time.time()
            latency_ms = ((end_t - start_t) / len(X_te)) * 1000

            probs = model.predict_proba(X_te)[:, 1] if hasattr(model, "predict_proba") else preds

            accs.append(accuracy_score(y_te, preds))
            precs.append(precision_score(y_te, preds, zero_division=0))
            recs.append(recall_score(y_te, preds, zero_division=0))
            f1s.append(f1_score(y_te, preds, zero_division=0))
            aucs.append(roc_auc_score(y_te, probs))
            mccs.append(matthews_corrcoef(y_te, preds))
            pr_aucs.append(average_precision_score(y_te, probs))
            latencies.append(latency_ms)

            cm = confusion_matrix(y_te, preds)
            tn, fp, fn, tp = cm.ravel()
            fprs.append(fp / (fp + tn) if (fp + tn) > 0 else 0)
            fnrs.append(fn / (fn + tp) if (fn + tp) > 0 else 0)

            all_y_true.extend(y_te)
            all_y_probs.extend(probs)
            all_y_preds.extend(preds)

        mean_f1 = np.mean(f1s)
        if mean_f1 > highest_f1:
            highest_f1 = mean_f1
            best_model_name = name
            best_cm = confusion_matrix(all_y_true, all_y_preds)

        roc_data[name] = (all_y_true, all_y_probs)
        pr_data[name] = (all_y_true, all_y_probs)

        results.append({
            "Model Architecture": name,
            "Accuracy (%)": f"{np.mean(accs)*100:.2f} ± {np.std(accs)*100:.2f}",
            "Precision (%)": f"{np.mean(precs)*100:.2f} ± {np.std(precs)*100:.2f}",
            "Recall (%)": f"{np.mean(recs)*100:.2f} ± {np.std(recs)*100:.2f}",
            "F1-Score (%)": f"{np.mean(f1s)*100:.2f} ± {np.std(f1s)*100:.2f}",
            "ROC-AUC": f"{np.mean(aucs):.4f}",
            "MCC": f"{np.mean(mccs):.4f}",
            "PR-AUC": f"{np.mean(pr_aucs):.4f}",
            "FPR (%)": f"{np.mean(fprs)*100:.2f}%",
            "FNR (%)": f"{np.mean(fnrs)*100:.2f}%",
            "Latency (ms)": f"{np.mean(latencies):.3f}"
        })

    # Evaluate Structural Random Forest
    rf_struct = RandomForestClassifier(n_estimators=100, random_state=42)
    accs, precs, recs, f1s, aucs, mccs, pr_aucs, fprs, fnrs, latencies = [], [], [], [], [], [], [], [], [], []
    all_y_true, all_y_probs, all_y_preds = [], [], []

    for train_idx, test_idx in skf.split(X_struct_feats, y_struct):
        X_tr, X_te = X_struct_feats.iloc[train_idx], X_struct_feats.iloc[test_idx]
        y_tr, y_te = y_struct[train_idx], y_struct[test_idx]

        rf_struct.fit(X_tr, y_tr)

        start_t = time.time()
        preds = rf_struct.predict(X_te)
        end_t = time.time()
        latency_ms = ((end_t - start_t) / len(X_te)) * 1000

        probs = rf_struct.predict_proba(X_te)[:, 1]

        accs.append(accuracy_score(y_te, preds))
        precs.append(precision_score(y_te, preds, zero_division=0))
        recs.append(recall_score(y_te, preds, zero_division=0))
        f1s.append(f1_score(y_te, preds, zero_division=0))
        aucs.append(roc_auc_score(y_te, probs))
        mccs.append(matthews_corrcoef(y_te, preds))
        pr_aucs.append(average_precision_score(y_te, probs))
        latencies.append(latency_ms)

        cm = confusion_matrix(y_te, preds)
        tn, fp, fn, tp = cm.ravel()
        fprs.append(fp / (fp + tn) if (fp + tn) > 0 else 0)
        fnrs.append(fn / (fn + tp) if (fn + tp) > 0 else 0)

        all_y_true.extend(y_te)
        all_y_probs.extend(probs)
        all_y_preds.extend(preds)

    name_struct = "Random Forest (Structural Features)"
    mean_f1 = np.mean(f1s)
    if mean_f1 > highest_f1:
        highest_f1 = mean_f1
        best_model_name = name_struct
        best_cm = confusion_matrix(all_y_true, all_y_preds)

    roc_data[name_struct] = (all_y_true, all_y_probs)
    pr_data[name_struct] = (all_y_true, all_y_probs)

    results.append({
        "Model Architecture": name_struct,
        "Accuracy (%)": f"{np.mean(accs)*100:.2f} ± {np.std(accs)*100:.2f}",
        "Precision (%)": f"{np.mean(precs)*100:.2f} ± {np.std(precs)*100:.2f}",
        "Recall (%)": f"{np.mean(recs)*100:.2f} ± {np.std(recs)*100:.2f}",
        "F1-Score (%)": f"{np.mean(f1s)*100:.2f} ± {np.std(f1s)*100:.2f}",
        "ROC-AUC": f"{np.mean(aucs):.4f}",
        "MCC": f"{np.mean(mccs):.4f}",
        "PR-AUC": f"{np.mean(pr_aucs):.4f}",
        "FPR (%)": f"{np.mean(fprs)*100:.2f}%",
        "FNR (%)": f"{np.mean(fnrs)*100:.2f}%",
        "Latency (ms)": f"{np.mean(latencies):.3f}"
    })

    # Print Results Table
    res_df = pd.DataFrame(results)
    print("\n" + "=" * 75)
    print("                    EXACT EVALUATION RESULTS TABLE")
    print("=" * 75)
    print(res_df.to_string(index=False))

    res_df.to_csv("ieee_exact_metrics.csv", index=False)
    print("\n[+] Exact metric table saved to 'ieee_exact_metrics.csv'")

    # Generate Figures
    plt.rcParams.update({
        'font.family': 'serif',
        'font.size': 10,
        'axes.labelsize': 11,
        'legend.fontsize': 8,
        'xtick.labelsize': 9,
        'ytick.labelsize': 9
    })

    # 1. ROC Curves Figure
    plt.figure(figsize=(6.0, 4.5), dpi=300)
    for name, (y_true, y_probs) in roc_data.items():
        fpr, tpr, _ = roc_curve(y_true, y_probs)
        auc_val = roc_auc_score(y_true, y_probs)
        plt.plot(fpr, tpr, lw=2, label=f'{name} (AUC={auc_val:.4f})')
    plt.plot([0, 1], [0, 1], 'k--', lw=1.5, label='Random Baseline')
    plt.xlim([0.0, 1.0])
    plt.ylim([0.0, 1.05])
    plt.xlabel('False Positive Rate (FPR)')
    plt.ylabel('True Positive Rate (TPR / Recall)')
    plt.title('IEEE Comparison: Receiver Operating Characteristic (ROC)', fontweight='bold', fontsize=10)
    plt.legend(loc="lower right")
    plt.grid(True, linestyle=':', alpha=0.6)
    plt.tight_layout()
    plt.savefig("IEEE_ROC_Curves_Exact.png", dpi=300)
    plt.savefig("IEEE_ROC_Curves_Exact.pdf", dpi=300)
    plt.close()

    # 2. PR Curves Figure
    plt.figure(figsize=(6.0, 4.5), dpi=300)
    for name, (y_true, y_probs) in pr_data.items():
        prec, rec, _ = precision_recall_curve(y_true, y_probs)
        ap_val = average_precision_score(y_true, y_probs)
        plt.plot(rec, prec, lw=2, label=f'{name} (PR-AUC={ap_val:.4f})')
    plt.xlabel('Recall (Sensitivity)')
    plt.ylabel('Precision')
    plt.title('IEEE Comparison: Precision-Recall Curves', fontweight='bold', fontsize=10)
    plt.legend(loc="lower left")
    plt.grid(True, linestyle=':', alpha=0.6)
    plt.tight_layout()
    plt.savefig("IEEE_PR_Curves_Exact.png", dpi=300)
    plt.savefig("IEEE_PR_Curves_Exact.pdf", dpi=300)
    plt.close()

    # 3. Confusion Matrix for Top Performer
    if best_cm is not None:
        fig, ax = plt.subplots(figsize=(4.5, 3.8), dpi=300)
        cm_norm = best_cm.astype('float') / best_cm.sum(axis=1)[:, np.newaxis]
        im = ax.imshow(best_cm, interpolation='nearest', cmap=plt.cm.Blues)
        fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
        
        ax.set(xticks=np.arange(best_cm.shape[1]),
               yticks=np.arange(best_cm.shape[0]),
               xticklabels=['Benign', 'Phishing'],
               yticklabels=['Benign', 'Phishing'],
               title=f"Confusion Matrix: {best_model_name}",
               ylabel='True Label',
               xlabel='Predicted Label')
        
        for i in range(best_cm.shape[0]):
            for j in range(best_cm.shape[1]):
                ax.text(j, i, f"{best_cm[i, j]}\n({cm_norm[i, j]*100:.1f}%)",
                        ha="center", va="center",
                        color="white" if cm_norm[i, j] > 0.5 else "black",
                        fontweight="bold", fontsize=9)
                
        plt.tight_layout()
        plt.savefig("IEEE_Best_Confusion_Matrix.png", dpi=300)
        plt.savefig("IEEE_Best_Confusion_Matrix.pdf", dpi=300)
        plt.close()

    print("[+] All 300 DPI IEEE graphics generated in backend folder.")

if __name__ == "__main__":
    run_evaluation()
