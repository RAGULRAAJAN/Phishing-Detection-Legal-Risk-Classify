# Phishing Detection & Legal Risk Datasets

This document provides a comprehensive overview of all **datasets used and integrated into this project**, including Kaggle URLs, schema structure, baseline benchmarks, and BibTeX citations for your IEEE publication.

---

## 📁 1. Integrated Datasets in Workspace

| Dataset Name | File Path in Workspace | Sample Size | Primary Role in Project | Download / Kaggle URL |
| :--- | :--- | :---: | :--- | :--- |
| **CEAS 2008 Phishing Dataset** | [`backend/CEAS_08.csv`](file:///c:/Proj-Phase1/Phishing-Detection-Legal-Risk-Classify/backend/CEAS_08.csv) | 3,000 | Primary Email Text Classification & Legal Mapping | [Kaggle CEAS 08 Link](https://www.kaggle.com/datasets/nathandandrews/ceas-08-phishing-dataset) |
| **Phishing Website & Feature Corpus** | [`backend/data/phishing_urls.csv`](file:///c:/Proj-Phase1/Phishing-Detection-Legal-Risk-Classify/backend/data/phishing_urls.csv) | 11,055 | Structural Feature Engineering (Links, Redirects) | [Kaggle UCI Phishing Link](https://www.kaggle.com/datasets/taruntiwarihp/phishing-website-dataset) |
| **Active Learning Analyst Feedback** | [`backend/logs/feedback_retraining.jsonl`](file:///c:/Proj-Phase1/Phishing-Detection-Legal-Risk-Classify/backend/logs/feedback_retraining.jsonl) | Dynamic | Real-Time Retraining & Zero-Day Threat Override | Internal Active Learning Log |
| **Synthetic Rules & Security Corpus** | Generated in [`backend/train_model.py`](file:///c:/Proj-Phase1/Phishing-Detection-Legal-Risk-Classify/backend/train_model.py) | 1,000 | False Positive Reduction on Brand Security Alerts | Project Code Base |

---

## 🔗 2. Top Recommended Public Kaggle Datasets (for IEEE Benchmark Section)

Reviewers in **IEEE Transactions on Information Forensics and Security (T-IFS)** require benchmarking on publicly available datasets. You can reference and link the following:

### 1. CEAS 2008 Email Corpus
* **Description**: Benchmark dataset containing over 39,000 emails collected during the 2008 Anti-Abuse and Spam Conference.
* **Direct Download**: [CEAS 2008 Dataset on Kaggle](https://www.kaggle.com/datasets/nathandandrews/ceas-08-phishing-dataset)
* **Features**: Raw Email Headers, Sender Address, Subject Line, Body Text, Class (`1=Phishing`, `0=Legitimate`).

### 2. Nazario Phishing Email Corpus
* **Description**: Standard repository curated by Jose Nazario containing targeted phishing attacks.
* **Direct Download**: [Nazario Phishing Corpus Link](https://monkey.org/~jose/phishing/)
* **Kaggle Alternative**: [Kaggle Phishing Email Corpus](https://www.kaggle.com/datasets/subhajitmandal/phishing-email-dataset)

### 3. Enron Spam & Email Corpus
* **Description**: Massive corporate email dataset used to benchmark legitimate email characteristics against phishing.
* **Direct Download**: [Enron Email Dataset on Kaggle](https://www.kaggle.com/datasets/venky73/spam-mails-dataset)

### 4. UCI Phishing Websites Feature Dataset
* **Description**: Contains 30 extracted website & URL structural features (e.g., `having_IP_Address`, `URL_Length`, `Shortening_Service`, `double_slash_redirecting`, `Prefix_Suffix`).
* **Direct Download**: [UCI Phishing Website Dataset on Kaggle](https://www.kaggle.com/datasets/taruntiwarihp/phishing-website-dataset)

---

## 🛠️ 3. Automatic Dataset Setup Script

You can re-run or refresh local dataset files at any time using the automated utility script:

```bash
cd backend
python download_datasets.py
```

---

## 📚 4. IEEE LaTeX Citations (BibTeX Format)

Include these references in your IEEE LaTeX `.bib` file:

```bibtex
@misc{ceas2008dataset,
  author       = {Collaboration, Electronic Messaging, Anti-Abuse and Spam Conference},
  title        = {{CEAS 2008 Phishing Email Dataset}},
  year         = {2008},
  publisher    = {Kaggle / CEAS},
  howpublished = {\url{https://www.kaggle.com/datasets/nathandandrews/ceas-08-phishing-dataset}}
}

@misc{uciphishing2020,
  author       = {Mohammad, Rami and Thabtah, Fadi and McCluskey, Lee},
  title        = {{Phishing Websites Data Set}},
  year         = {2020},
  publisher    = {UCI Machine Learning Repository},
  howpublished = {\url{https://www.kaggle.com/datasets/taruntiwarihp/phishing-website-dataset}}
}

@misc{enronspam2006,
  author       = {Klimt, Bryan and Yang, Yiming},
  title        = {{The Enron Corpus: A New Dataset for Email Classification Research}},
  year         = {2004},
  booktitle    = {CEAS 2004 - First Conference on Email and Anti-Spam}
}
```
