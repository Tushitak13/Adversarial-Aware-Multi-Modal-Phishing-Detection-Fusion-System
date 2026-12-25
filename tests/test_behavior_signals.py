import sys
import os
from pathlib import Path

sys.path.append(os.path.join(os.path.dirname(__file__), ".."))

from orchestration.detectors.behavior import analyze_behavior

pages_dir = Path(__file__).parent / "pages"
pages_dir.mkdir(exist_ok=True)

# Page 1: opens a popup by itself as soon as it loads
(pages_dir / "popup.html").write_text(
    "<html><body><h1>Popup test</h1>"
    "<script>window.open('about:blank');</script></body></html>"
)

# Page 2: navigates again by itself after 1 second
(pages_dir / "autonav.html").write_text(
    "<html><body><h1>Auto-navigation test</h1>"
    "<script>setTimeout(function(){ location.href = location.href + '?again'; }, 1000);"
    "</script></body></html>"
)

# Page 3: does both
(pages_dir / "both.html").write_text(
    "<html><body><h1>Both</h1><script>"
    "window.open('about:blank');"
    "setTimeout(function(){ location.href = location.href + '?again'; }, 1000);"
    "</script></body></html>"
)

CHECKS = [
    ("popup.html",   ["unsolicited_popup"]),
    ("autonav.html", ["auto_navigation_without_interaction"]),
    ("both.html",    ["unsolicited_popup", "auto_navigation_without_interaction"]),
]

all_passed = True
for filename, expected_signals in CHECKS:
    url = (pages_dir / filename).resolve().as_uri()
    out = analyze_behavior(url)
    found = out["raw_features"]["suspicious_signals"]
    missing = [s for s in expected_signals if s not in found]

    if missing:
        all_passed = False
        print(f"FAIL  {filename}: missing {missing}. Got: {out}")
    else:
        print(f"PASS  {filename}: signals {found}, score {out['score']}, "
              f"confidence {out['confidence']}")

print("\nALL SIGNAL TESTS PASSED" if all_passed else "\nSOME SIGNAL TESTS FAILED")