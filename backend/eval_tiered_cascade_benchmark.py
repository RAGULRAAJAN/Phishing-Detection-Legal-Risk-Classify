"""
eval_tiered_cascade_benchmark.py
================================
Runs the real-data CEAS 2008 Smart Tiered Cascade ([0.15, 0.85]) benchmark
with measured Tier-1/Tier-2 routing and latencies (delegating to run_real_experiments.py).
"""

from run_real_experiments import main


if __name__ == "__main__":
    main()
