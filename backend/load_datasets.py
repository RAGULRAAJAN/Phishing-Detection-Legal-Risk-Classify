"""
load_datasets.py
================
Loads and merges all 7 email datasets from the CEAS archive into a single
normalised pandas DataFrame with columns:
    sender   – from address (may be empty string)
    subject  – email subject (may be empty string)
    body     – email body text (normalised, non-null)
    label    – int  0 = ham/legitimate   1 = spam/phishing
    source   – which dataset this row came from

Usage
-----
    from load_datasets import load_all_datasets
    df = load_all_datasets()   # uses default archive path
    df = load_all_datasets(archive_dir=r"C:/path/to/archive")
"""

import os
import pandas as pd

# ── Default archive path ──────────────────────────────────────────────────────
DEFAULT_ARCHIVE = r"C:\Users\admin\Downloads\archive"

# ── Per-file loading specs ────────────────────────────────────────────────────
# Each entry:  (filename, label_col, body_col, subject_col, sender_col)
DATASET_SPECS = [
    # filename              label       body              subject     sender
    ("CEAS_08.csv",        "label",    "body",           "subject",  "sender"),
    ("Enron.csv",          "label",    "body",           "subject",  None),
    ("Ling.csv",           "label",    "body",           "subject",  None),
    ("Nazario.csv",        "label",    "body",           "subject",  "sender"),
    ("Nigerian_Fraud.csv", "label",    "body",           "subject",  "sender"),
    ("SpamAssasin.csv",    "label",    "body",           "subject",  "sender"),
    # phishing_email has only text_combined (no separate subject/sender)
    ("phishing_email.csv", "label",    "text_combined",  None,       None),
]


def _load_one(path: str, label_col: str, body_col: str,
              subject_col, sender_col, source_name: str) -> pd.DataFrame:
    """Read one CSV file and return a normalised DataFrame."""
    print(f"  Loading {source_name} …", end=" ", flush=True)

    df = pd.read_csv(
        path,
        usecols=lambda c: c in {label_col, body_col,
                                 subject_col or "__none__",
                                 sender_col or "__none__"},
        encoding="utf-8",
        encoding_errors="replace",
        low_memory=False,
    )

    # ── Normalise label ───────────────────────────────────────────────────────
    df = df.rename(columns={label_col: "label"})
    df["label"] = pd.to_numeric(df["label"], errors="coerce").fillna(0).astype(int)
    df["label"] = df["label"].clip(0, 1)   # guard against anything > 1

    # ── Normalise body ────────────────────────────────────────────────────────
    df = df.rename(columns={body_col: "body"})
    df["body"] = df["body"].fillna("").astype(str).str.strip()

    # ── Normalise subject ─────────────────────────────────────────────────────
    if subject_col and subject_col in df.columns:
        df = df.rename(columns={subject_col: "subject"})
        df["subject"] = df["subject"].fillna("").astype(str).str.strip()
    else:
        df["subject"] = ""

    # ── Normalise sender ──────────────────────────────────────────────────────
    if sender_col and sender_col in df.columns:
        df = df.rename(columns={sender_col: "sender"})
        df["sender"] = df["sender"].fillna("").astype(str).str.strip()
    else:
        df["sender"] = ""

    # ── Drop rows with empty body ─────────────────────────────────────────────
    df = df[df["body"] != ""].copy()

    # ── Keep only canonical columns ───────────────────────────────────────────
    df = df[["sender", "subject", "body", "label"]].copy()
    df["source"] = source_name

    print(f"{len(df):,} rows  (label=1: {df['label'].sum():,})")
    return df


def load_all_datasets(
    archive_dir: str = DEFAULT_ARCHIVE,
    verbose: bool = True,
) -> pd.DataFrame:
    """
    Load and merge all 7 email datasets.

    Parameters
    ----------
    archive_dir : str
        Directory containing the CSV files.
    verbose : bool
        Print per-file statistics.

    Returns
    -------
    pd.DataFrame
        Merged and shuffled DataFrame with columns:
        sender, subject, body, label, source
    """
    if verbose:
        print(f"=== Loading all datasets from: {archive_dir} ===")

    frames = []
    for fname, lc, bc, sc, sndc in DATASET_SPECS:
        fpath = os.path.join(archive_dir, fname)
        if not os.path.exists(fpath):
            print(f"  [SKIP] {fname} not found at {fpath}")
            continue
        try:
            frame = _load_one(fpath, lc, bc, sc, sndc, fname.replace(".csv", ""))
            frames.append(frame)
        except Exception as exc:
            print(f"  [ERROR] {fname}: {exc}")

    if not frames:
        raise RuntimeError(
            f"No dataset files found in '{archive_dir}'. "
            "Please check the archive path."
        )

    combined = pd.concat(frames, ignore_index=True)
    combined = combined.sample(frac=1, random_state=42).reset_index(drop=True)

    if verbose:
        print(f"\n{'='*50}")
        print(f"TOTAL merged rows : {len(combined):,}")
        print(f"  label=0 (ham)   : {(combined['label']==0).sum():,}")
        print(f"  label=1 (phish) : {(combined['label']==1).sum():,}")
        print(f"  Sources         : {combined['source'].unique().tolist()}")
        print(f"{'='*50}\n")

    return combined


# ── Quick self-test ───────────────────────────────────────────────────────────
if __name__ == "__main__":
    df = load_all_datasets()
    print(df.head(3))
    print(df.dtypes)
