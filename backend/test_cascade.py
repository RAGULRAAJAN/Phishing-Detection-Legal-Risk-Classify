import time
from core.ensemble import EnsembleAggregator

def test_cascading_engine():
    print("=" * 70)
    print("      TESTING TIERED CASCADE INFERENCE ENGINE (BERT + IF RESOLUTION)")
    print("=" * 70)

    ensemble = EnsembleAggregator(model_dir=".")
    ensemble.initialize()

    # 1. High Confidence Legitimate Email (Fast Path -> Bypasses BERT)
    email_legit = b"From: boss@company.com\nSubject: Q3 Project Sync\n\nHi team, please review the attached status report for our meeting tomorrow."
    
    # 2. High Confidence Phishing Email (Fast Path -> Bypasses BERT)
    email_phish = b"From: support@secure-verify.com\nSubject: URGENT: Account Suspended\n\nVerify your credentials immediately at http://evil-phishing-domain.com to avoid lockout."

    # Test Sample 1
    t0 = time.time()
    res1 = ensemble.analyze(email_legit)
    t1 = time.time()
    lat1 = (t1 - t0) * 1000

    print(f"\n[+] Sample 1 (Legitimate Email):")
    print(f"    Action         : {res1['action'].upper()}")
    print(f"    Confidence     : {res1['confidence']}")
    print(f"    Inference Tier : {res1['inference_tier']}")
    print(f"    BERT Status    : {res1['ensemble_scores']['bert_nlp']}")
    print(f"    Latency        : {lat1:.3f} ms (Ultra Fast!)")

    # Test Sample 2
    t0 = time.time()
    res2 = ensemble.analyze(email_phish)
    t1 = time.time()
    lat2 = (t1 - t0) * 1000

    print(f"\n[+] Sample 2 (Phishing Email):")
    print(f"    Action         : {res2['action'].upper()}")
    print(f"    Confidence     : {res2['confidence']}")
    print(f"    Inference Tier : {res2['inference_tier']}")
    print(f"    BERT Status    : {res2['ensemble_scores']['bert_nlp']}")
    print(f"    Latency        : {lat2:.3f} ms (Ultra Fast!)")

    print("\n" + "=" * 70)
    print("[OK] Tiered Cascade Resolution Test Complete!")
    print("=" * 70)

if __name__ == "__main__":
    test_cascading_engine()
