"""
Qualitative check (Phase 5, step 17): print the pipeline's rationale
next to the true label for each test case.
"""

import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), ".."))

from orchestration.pipeline import run_pipeline
from test_dataset import TEST_DATASET

for i, entry in enumerate(TEST_DATASET, start=1):
    result = run_pipeline(entry["url"], scenario=entry["scenario"])
    decision = result["final_decision"]

    predicted = "phishing" if decision["final_decision"] == "phishing" else "safe"
    verdict = "CORRECT" if predicted == entry["true_label"] else "WRONG"

    print(f"\n--- Case {i}: {entry['scenario']} ---")
    print(f"True label : {entry['true_label']}")
    print(f"Pipeline   : {decision['final_decision']} "
          f"(score {decision['final_score']}, confidence {decision['final_confidence']})")
    print(f"Result     : {verdict}")
    print(f"Rationale  : {decision['rationale']}")