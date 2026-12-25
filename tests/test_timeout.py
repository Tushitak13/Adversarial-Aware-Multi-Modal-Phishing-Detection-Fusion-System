import sys
import os
import time

sys.path.append(os.path.join(os.path.dirname(__file__), ".."))

from orchestration import pipeline, stages


def slow_detector(url):
    time.sleep(5)  # pretends to be a very slow detector
    return {"detector_name": "behavior", "score": 0.9, "confidence": 0.9,
            "raw_features": {}, "latency_ms": 5000}


# Test 1: the timeout wrapper on its own
wrapped = stages.with_timeout(slow_detector, 1)
try:
    wrapped("http://example.com")
    print("FAIL  wrapper: did not time out")
except TimeoutError as e:
    print(f"PASS  wrapper: raised TimeoutError ({e})")

# Test 2: inside the full pipeline, behavior is slow, the rest should carry on
original = pipeline.build_pipeline_parts


def patched(scenario):
    detectors, st = original(scenario)
    detectors["behavior"] = stages.with_timeout(slow_detector, 1)
    return detectors, st


pipeline.build_pipeline_parts = patched

start = time.time()
result = pipeline.run_pipeline("http://example.com", "all_agree_safe")
elapsed = time.time() - start

problems = []
if "behavior" in result["breakdown"]["detector_outputs"]:
    problems.append("slow detector was not skipped")
if not any("behavior" in w and "took longer" in w for w in result["warnings"]):
    problems.append("no timeout warning recorded")
if not result["degraded"]:
    problems.append("degraded flag not set")
if elapsed > 4:
    problems.append(f"pipeline was blocked for {elapsed:.1f}s")

if problems:
    print("FAIL  pipeline:", "; ".join(problems))
else:
    print(f"PASS  pipeline: slow detector skipped after ~{elapsed:.1f}s, "
          f"decision still returned: {result['final_decision']['final_decision']}")