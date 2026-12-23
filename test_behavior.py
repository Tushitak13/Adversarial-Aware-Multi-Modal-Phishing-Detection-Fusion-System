import time
from orchestration.detectors.behavior import analyze_behavior

TESTS = {
    "normal site":        "https://example.com",
    "redirect":           "http://httpbin.org/redirect/3",
    "slow page (timeout)": "http://httpbin.org/delay/30",
    "doesn't exist":      "https://this-domain-does-not-exist-12345.com",
    "bad input":          "not a url",
}

REQUIRED = {"detector_name", "score", "confidence", "raw_features", "latency_ms"}

for label, url in TESTS.items():
    print(f"\n=== {label}: {url}")
    start = time.time()
    try:
        out = analyze_behavior(url)
    except Exception as e:
        print("CRASHED (should never happen):", repr(e))
        continue
    print(f"took {time.time() - start:.1f}s")
    print(out)
    missing = REQUIRED - set(out)
    print("contract OK" if not missing else f"MISSING KEYS: {missing}")
    print("score in range" if 0 <= out["score"] <= 1 else "SCORE OUT OF RANGE")
    print("confidence in range" if 0 <= out["confidence"] <= 1 else "CONFIDENCE OUT OF RANGE")