"""
A small FAKE labeled test set, used to test the evaluation harness itself.
Each entry has a URL (fake, doesn't need to be real), the TRUE label
(what the correct answer actually is), and which mock scenario to use
to generate realistic detector behavior for it.

Once Person 3's real dataset is ready, this file gets replaced with
real URLs + real labels - but the evaluation harness code that reads
this doesn't need to change.
"""

TEST_DATASET = [
    {"url": "http://safe-site-1.com", "true_label": "safe", "scenario": "all_agree_safe"},
    {"url": "http://safe-site-2.com", "true_label": "safe", "scenario": "all_agree_safe"},
    {"url": "http://safe-site-3.com", "true_label": "safe", "scenario": "low_confidence_everywhere"},
    {"url": "http://phishing-site-1.com", "true_label": "phishing", "scenario": "all_agree_phishing"},
    {"url": "http://phishing-site-2.com", "true_label": "phishing", "scenario": "all_agree_phishing"},
    {"url": "http://phishing-site-3.com", "true_label": "phishing", "scenario": "adversarial_pattern"},
    {"url": "http://tricky-site-1.com", "true_label": "phishing", "scenario": "genuine_disagreement"},
    {"url": "http://tricky-site-2.com", "true_label": "safe", "scenario": "genuine_disagreement"},
]