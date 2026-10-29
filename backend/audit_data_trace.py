"""
READ-ONLY audit: traces every script that loads CEAS_08.csv.
Also traces which data path each evaluation script actually uses.
"""
import os, ast, re, textwrap

PROJECT_ROOT = os.path.abspath("..")
BACKEND_DIR  = os.path.abspath(".")

# ── Gather all .py files in project ───────────────────────────────────────────
py_files = []
for root, dirs, files in os.walk(PROJECT_ROOT):
    # Skip venv
    dirs[:] = [d for d in dirs if d not in ("venv", ".git", "__pycache__", "node_modules")]
    for f in files:
        if f.endswith(".py"):
            py_files.append(os.path.join(root, f))

print("Total .py files found: %d" % len(py_files))
print()

# ── Patterns to look for ──────────────────────────────────────────────────────
CEAS_PATTERN       = re.compile(r"CEAS", re.I)
CSV_READ_PATTERN   = re.compile(r"read_csv|open.*\.csv|DictReader|csv\.reader", re.I)
MOCK_PATTERN       = re.compile(r"generate_mock_data|create_dataset|mock", re.I)
REAL_DATA_PATTERN  = re.compile(r"load_real_data", re.I)

print("=" * 70)
print("FILES THAT REFERENCE 'CEAS'")
print("=" * 70)
for fpath in sorted(py_files):
    rel = os.path.relpath(fpath, PROJECT_ROOT)
    try:
        content = open(fpath, encoding="utf-8", errors="replace").read()
    except Exception as e:
        print("  COULD NOT READ: %s (%s)" % (rel, e))
        continue
    if CEAS_PATTERN.search(content):
        lines = content.splitlines()
        for i, line in enumerate(lines, 1):
            if CEAS_PATTERN.search(line):
                print("  %s:%d  |  %s" % (rel, i, line.strip()))

print()
print("=" * 70)
print("DATA-LOADING TRACE: EACH EVALUATION SCRIPT")
print("=" * 70)

target_scripts = [
    "eval_ieee_metrics.py",
    "eval_ieee_advanced_metrics.py",
    "eval_bert_if_metrics.py",
    "eval_tiered_cascade_benchmark.py",
    "train_pipeline.py",
    "train_model.py",
    "download_datasets.py",
]

for script in target_scripts:
    fpath = os.path.join(BACKEND_DIR, script)
    if not os.path.exists(fpath):
        print("\n[%s] -- FILE NOT FOUND" % script)
        continue

    content = open(fpath, encoding="utf-8", errors="replace").read()
    lines = content.splitlines()
    print("\n" + "─" * 70)
    print("[%s]" % script)
    print("─" * 70)

    # Find data-loading lines
    load_lines = []
    for i, line in enumerate(lines, 1):
        if any(p.search(line) for p in [
            re.compile(r"read_csv|open.*csv|DictReader", re.I),
            re.compile(r"generate_mock_data|create_dataset|load_real_data", re.I),
            re.compile(r"CEAS|phishing_urls|feedback_retraining", re.I),
            re.compile(r"csv_file|csv_path|data_path", re.I),
        ]):
            load_lines.append((i, line.rstrip()))

    for lineno, line in load_lines:
        print("  line %3d : %s" % (lineno, line[:120]))

    # Summarize: mock or real?
    uses_mock = MOCK_PATTERN.search(content) is not None
    uses_real_load = REAL_DATA_PATTERN.search(content) is not None
    uses_ceas_direct = "CEAS_08.csv" in content
    uses_ceas_var = bool(re.search(r"csv_file\s*=.*CEAS", content))
    print()
    print("  SUMMARY:")
    print("    Uses generate_mock_data()  : %s" % uses_mock)
    print("    Uses create_dataset()      : %s" % ("create_dataset" in content))
    print("    Uses load_real_data()      : %s" % uses_real_load)
    print("    References 'CEAS_08.csv'   : %s" % uses_ceas_direct)
    print("    Has conditional real-data  : %s" % uses_ceas_var)

print()
print("=" * 70)
print("DATA-LOADING FUNCTION DEFINITIONS (train_pipeline.py)")
print("=" * 70)
content = open(os.path.join(BACKEND_DIR, "train_pipeline.py"), encoding="utf-8").read()
lines = content.splitlines()

# Extract the __main__ block logic verbatim
in_main = False
main_lines = []
for i, line in enumerate(lines, 1):
    if 'if __name__' in line:
        in_main = True
    if in_main:
        main_lines.append((i, line))

print("  __main__ block of train_pipeline.py:")
for lineno, line in main_lines:
    print("  line %3d : %s" % (lineno, line))
