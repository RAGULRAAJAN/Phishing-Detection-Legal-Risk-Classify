"""
eval_ieee_metrics.py
====================
Runs the real-data CEAS 2008 training, evaluation, and IEEE figure/table generation
pipeline (delegating to run_real_experiments.py, with zero mock or synthetic data).
"""

from run_real_experiments import main


if __name__ == "__main__":
    main()
