"""
READ-ONLY audit of backend/CEAS_08.csv.
This script does NOT write, modify, or delete any project file.
"""
import os, csv, re, collections

CSV_PATH = "CEAS_08.csv"
BAK_PATH = "CEAS_08.csv.bak"

# ── 1. File sizes ──────────────────────────────────────────────────────────────
csv_size = os.path.getsize(CSV_PATH)
bak_size = os.path.getsize(BAK_PATH)
print("=" * 60)
print("1. FILE SIZES")
print("=" * 60)
print("CEAS_08.csv  : %d bytes (%.2f KB)" % (csv_size, csv_size / 1024))
print("CEAS_08.csv.bak: %d bytes (%.2f KB)" % (bak_size, bak_size / 1024))

# ── 2. BAK file content ────────────────────────────────────────────────────────
print()
print("=" * 60)
print("2. BAK FILE CONTENT (first 400 bytes, read-only)")
print("=" * 60)
bak_content = open(BAK_PATH, encoding="utf-8", errors="replace").read(400)
print(repr(bak_content))
# Detect Git LFS pointer
is_lfs = "git-lfs.github.com" in bak_content
print("Is Git LFS pointer:", is_lfs)
if is_lfs:
    for line in bak_content.splitlines():
        print("  LFS line:", line)

# ── 3. CSV structure ───────────────────────────────────────────────────────────
print()
print("=" * 60)
print("3. CSV STRUCTURE")
print("=" * 60)
rows = []
with open(CSV_PATH, encoding="utf-8", errors="replace", newline="") as f:
    reader = csv.DictReader(f)
    headers = reader.fieldnames
    for row in reader:
        rows.append(row)

print("Column names:", headers)
print("Row count (excl. header):", len(rows))

# Missing value counts
if headers:
    for col in headers:
        missing = sum(1 for r in rows if not str(r.get(col, "")).strip())
        print("  Missing in '%s': %d" % (col, missing))

# ── 4. Label distribution ──────────────────────────────────────────────────────
print()
print("=" * 60)
print("4. LABEL DISTRIBUTION")
print("=" * 60)
label_counts = collections.Counter(r.get("label", "?") for r in rows)
for lbl, cnt in sorted(label_counts.items()):
    print("  label=%s : %d rows (%.1f%%)" % (lbl, cnt, 100 * cnt / len(rows)))

# ── 5. Body length statistics ──────────────────────────────────────────────────
print()
print("=" * 60)
print("5. BODY LENGTH STATISTICS")
print("=" * 60)
bodies = [str(r.get("body", "")) for r in rows]
lengths = [len(b) for b in bodies]
lengths.sort()
n = len(lengths)
print("  min  :", lengths[0])
print("  max  :", lengths[-1])
print("  mean :", sum(lengths) / n)
print("  p25  :", lengths[n // 4])
print("  p50  :", lengths[n // 2])
print("  p75  :", lengths[3 * n // 4])

# ── 6. Placeholder detection ───────────────────────────────────────────────────
print()
print("=" * 60)
print("6. PLACEHOLDER PATTERN DETECTION")
print("=" * 60)
PLACEHOLDER = "Sample email text content for email subject"
placeholder_hits = sum(1 for b in bodies if PLACEHOLDER in b)
print("Rows containing placeholder text: %d / %d" % (placeholder_hits, len(rows)))

# Unique body count
unique_bodies = len(set(b.strip() for b in bodies))
print("Unique distinct body texts: %d" % unique_bodies)

# Check body formula pattern
formula_pattern = re.compile(r"^Sample email text content for email subject:")
formula_hits = sum(1 for b in bodies if formula_pattern.match(b.strip()))
print("Bodies matching exact formula 'Sample email text content for email subject:...': %d" % formula_hits)

# ── 7. Five representative bodies (PII redacted) ──────────────────────────────
print()
print("=" * 60)
print("7. FIVE REPRESENTATIVE EMAIL BODIES (PII REDACTED)")
print("=" * 60)
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
PHONE_RE = re.compile(r"\b\d{10,}\b")
NAMES_RE = re.compile(r"\b(ragul|gmail|admin)\b", re.I)

import random
random.seed(99)
sample_indices = random.sample(range(len(rows)), min(5, len(rows)))

for i, idx in enumerate(sorted(sample_indices)):
    row = rows[idx]
    body = str(row.get("body", ""))
    subj = str(row.get("subject", ""))
    lbl  = str(row.get("label", ""))
    sender = str(row.get("sender", ""))
    # Redact
    body = EMAIL_RE.sub("[EMAIL_REDACTED]", body)
    body = PHONE_RE.sub("[PHONE_REDACTED]", body)
    sender = EMAIL_RE.sub("[EMAIL_REDACTED]", sender)
    print("  [Sample %d | row %d | label=%s]" % (i + 1, idx + 1, lbl))
    print("    sender : %s" % sender[:80])
    print("    subject: %s" % subj[:120])
    print("    body   : %s" % body[:200])
    print()

# ── 8. Sender domain diversity ────────────────────────────────────────────────
print()
print("=" * 60)
print("8. SENDER DOMAIN DIVERSITY")
print("=" * 60)
domains = []
for r in rows:
    sender = str(r.get("sender", ""))
    match = re.search(r"@([\w.\-]+)", sender)
    if match:
        domains.append(match.group(1).lower())
domain_counts = collections.Counter(domains)
print("Total rows with parseable sender domain: %d" % len(domains))
print("Unique sender domains: %d" % len(domain_counts))
print("Top 10 most frequent sender domains:")
for dom, cnt in domain_counts.most_common(10):
    print("  %-40s : %d" % (dom, cnt))

# ── 9. Subject diversity ──────────────────────────────────────────────────────
print()
print("=" * 60)
print("9. SUBJECT DIVERSITY")
print("=" * 60)
subjects = [str(r.get("subject", "")).strip() for r in rows]
unique_subjects = len(set(subjects))
print("Total rows: %d" % len(subjects))
print("Unique subjects: %d" % unique_subjects)

# ── 10. Cross-check: does body == 'Sample email text content for email subject: <subject>'? ───
print()
print("=" * 60)
print("10. FORMULA INTEGRITY CHECK")
print("=" * 60)
formula_match_count = 0
formula_mismatch_count = 0
for r in rows:
    body = str(r.get("body", "")).strip()
    subj = str(r.get("subject", "")).strip()
    expected = "Sample email text content for email subject: " + subj
    if body == expected:
        formula_match_count += 1
    elif PLACEHOLDER in body:
        formula_mismatch_count += 1

print("Bodies that EXACTLY match formula 'Sample email text content for email subject: <subject>': %d" % formula_match_count)
print("Bodies containing placeholder but NOT matching formula exactly: %d" % formula_mismatch_count)
print("Bodies NOT containing placeholder at all: %d" % (len(rows) - placeholder_hits))
