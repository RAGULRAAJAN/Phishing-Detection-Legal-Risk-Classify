import json

lines = open('logs/feedback_retraining.jsonl', encoding='utf-8').readlines()
valid = [l for l in lines if l.strip()]
print("Total feedback lines:", len(valid))
for i, l in enumerate(valid):
    try:
        r = json.loads(l)
        ts = r["timestamp"]
        phish = r["is_phishing_actually"]
        tlen = len(r["original_text"])
        print("[%d] ts=%s phishing=%s text_len=%d" % (i+1, ts, phish, tlen))
    except Exception as e:
        print("[%d] PARSE ERROR: %s" % (i+1, str(e)))
