"""
The ONE place that decides which function runs at each step.

Right now everything is a mock. When a teammate hands over real code,
change the matching line below. pipeline.py never needs to change.
"""

from orchestration import mocks
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from orchestration.detectors.behavior import analyze_behavior

# Set to True to use the real behavior detector. Keep False while the
# benchmark runs on mock data, otherwise the benchmark numbers change.
USE_REAL_BEHAVIOR = False

_executor = ThreadPoolExecutor(max_workers=4)


def with_timeout(func, seconds):
    """Wraps a detector so it gives up after 'seconds' instead of blocking."""
    def wrapper(url):
        future = _executor.submit(func, url)
        try:
            return future.result(timeout=seconds)
        except FutureTimeout:
            raise TimeoutError(f"took longer than {seconds}s")
    return wrapper
# Later, for example:
# from orchestration.detectors.behavior import analyze_behavior
# from person1_module import compute_disagreement


def build_pipeline_parts(scenario):
    """
    Returns (detectors, stages).

    Detectors are called like:  detector(url)
    Stages are called like:     stage1(detector_outputs)
                                stage2(detector_outputs)
                                stage3(detector_outputs, stage2_out)
                                stage4(detector_outputs, stage2_out, stage3_out)
                                stage5(detector_outputs, stage4_out)
                                stage6(stage5_out, stage3_out)

    'scenario' only matters for mocks (it fakes different situations).
    Real functions ignore it.
    """

    def mock_detector(name):
        return lambda url: mocks.generate_all_detector_outputs(scenario)[name]

    detectors = {
        "visual": mock_detector("visual"),      # later: analyze_visual
        "semantic": mock_detector("semantic"),  # later: analyze_semantic
        "url": mock_detector("url"),            # later: analyze_url
        "behavior": (with_timeout(analyze_behavior, 20) if USE_REAL_BEHAVIOR
                     else mock_detector("behavior")),  # later: analyze_behavior
    }

    stages = {
        "stage1": lambda d: mocks.generate_mock_stage1_disagreement(d),
        "stage2": lambda d: mocks.generate_mock_stage2_reliability(d, scenario),
        "stage3": lambda d, s2: mocks.generate_mock_stage3_adversarial(d, s2, scenario),
        "stage4": lambda d, s2, s3: mocks.generate_mock_stage4_trust(d, s2, s3),
        "stage5": lambda d, s4: mocks.generate_mock_stage5_conflict(d, s4),
        "stage6": lambda s5, s3: mocks.generate_mock_stage6_explanation(s5, s3, scenario),
    }

    return detectors, stages