import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), ".."))

from orchestration.pipeline import run_pipeline

URL = "http://example-suspicious-site.com"

# scenario -> what we expect the final decision to be
EXPECTED = {
    "all_agree_safe": "safe",
    "all_agree_phishing": "phishing",
    "genuine_disagreement": "uncertain",
    "adversarial_pattern": "phishing",
    "low_confidence_everywhere": "uncertain",
}

REQUIRED_KEYS = {"final_decision", "final_score", "final_confidence", "rationale"}

all_passed = True

for scenario, expected in EXPECTED.items():
    result = run_pipeline(URL, scenario)
    decision = result["final_decision"]

    problems = []
    if decision["final_decision"] != expected:
        problems.append(f"expected '{expected}', got '{decision['final_decision']}'")
    missing = REQUIRED_KEYS - set(decision)
    if missing:
        problems.append(f"missing keys {missing}")
    if result["degraded"]:
        problems.append(f"pipeline degraded: {result['warnings']}")
    if scenario == "adversarial_pattern" and "adversarial" not in decision["rationale"]:
        problems.append("rationale doesn't mention the adversarial manipulation")

    if problems:
        all_passed = False
        print(f"FAIL  {scenario}: " + "; ".join(problems))
    else:
        print(f"PASS  {scenario}: {decision['final_decision']} "
              f"(score {decision['final_score']}, confidence {decision['final_confidence']})")

print("\nALL SCENARIOS PASSED" if all_passed else "\nSOME SCENARIOS FAILED")