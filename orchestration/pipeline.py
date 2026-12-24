from orchestration.stages import build_pipeline_parts


def _safe_call(stage_name, func, fallback, warnings, *args):
    """Runs one stage. If it crashes, note it and use a backup answer."""
    try:
        result = func(*args)
        if result is None:
            raise ValueError("stage returned nothing")
        return result
    except Exception as e:
        warnings.append(f"{stage_name} failed ({type(e).__name__}: {e}), used a fallback")
        return fallback


def _unknown_result(url, warnings):
    return {
        "url": url,
        "final_decision": {
            "final_decision": "unknown",
            "final_score": 0.0,
            "final_confidence": 0.0,
            "rationale": "No detector produced a result. NOTE: " + " | ".join(warnings),
        },
        "warnings": warnings,
        "degraded": True,
        "breakdown": {},
    }


def run_pipeline(url: str, scenario: str = "all_agree_safe") -> dict:
    """
    Runs the 6-stage pipeline. Which function runs at each step is decided
    in stages.py. If a detector or stage fails, it is skipped or replaced
    by a fallback, and the failure is noted in 'warnings' and the rationale.
    """
    warnings = []
    detectors, stages = build_pipeline_parts(scenario)

    # Step 1: run each detector on its own, so one failure doesn't stop the rest
    detector_outputs = {}
    for name, detect in detectors.items():
        try:
            output = detect(url)
            if not output:
                raise ValueError("detector returned nothing")
            detector_outputs[name] = output
        except Exception as e:
            warnings.append(f"detector '{name}' failed ({type(e).__name__}: {e}), skipped")

    if not detector_outputs:
        return _unknown_result(url, warnings)

    # Backup answers, built from whichever detectors worked
    names = list(detector_outputs.keys())
    equal_weight = round(1 / len(names), 3)
    avg_score = sum(o.get("score", 0.0) for o in detector_outputs.values()) / len(names)
    avg_conf = sum(o.get("confidence", 0.0) for o in detector_outputs.values()) / len(names)

    fallback1 = {"pairwise_disagreement": {}, "score_variance": 0.0, "max_disagreement_pair": []}
    fallback2 = {n: {"reliability_score": 0.5} for n in names}
    fallback3 = {n: {"attack_likelihood": 0.0, "reasoning_flags": ["stage_unavailable"]} for n in names}
    fallback4 = {n: equal_weight for n in names}
    fallback5 = {
        "final_score": avg_score,
        "final_confidence": avg_conf,
        "weights_used": {n: equal_weight for n in names},
    }

    stage1_output = _safe_call("stage1_disagreement", stages["stage1"],
                               fallback1, warnings, detector_outputs)
    stage2_output = _safe_call("stage2_reliability", stages["stage2"],
                               fallback2, warnings, detector_outputs)
    stage3_output = _safe_call("stage3_adversarial", stages["stage3"],
                               fallback3, warnings, detector_outputs, stage2_output)
    stage4_output = _safe_call("stage4_trust", stages["stage4"],
                               fallback4, warnings, detector_outputs, stage2_output, stage3_output)
    stage5_output = _safe_call("stage5_conflict", stages["stage5"],
                               fallback5, warnings, detector_outputs, stage4_output)

    final_score = stage5_output.get("final_score", avg_score)
    fallback6 = {
        "final_decision": "phishing" if final_score >= 0.5 else "safe",
        "final_score": final_score,
        "final_confidence": stage5_output.get("final_confidence", avg_conf),
        "rationale": "Explanation stage unavailable; decision based on the final score only.",
    }
    stage6_output = _safe_call("stage6_explanation", stages["stage6"],
                               fallback6, warnings, stage5_output, stage3_output)

    if warnings and isinstance(stage6_output, dict):
        stage6_output = dict(stage6_output)
        stage6_output["rationale"] = (
            str(stage6_output.get("rationale", "")) + " NOTE: " + " | ".join(warnings)
        )

    return {
        "url": url,
        "final_decision": stage6_output,
        "warnings": warnings,
        "degraded": len(warnings) > 0,
        "breakdown": {
            "detector_outputs": detector_outputs,
            "stage1_disagreement": stage1_output,
            "stage2_reliability": stage2_output,
            "stage3_adversarial": stage3_output,
            "stage4_trust": stage4_output,
            "stage5_conflict": stage5_output,
        },
    }


if __name__ == "__main__":
    from orchestration import mocks

    test_url = "http://example-suspicious-site.com"

    print("--- Normal run ---")
    print(run_pipeline(test_url, "all_agree_safe")["final_decision"])

    print("\n--- One DETECTOR broken (url) ---")
    original_detectors = mocks.generate_all_detector_outputs

    def missing_url(scenario):
        out = original_detectors(scenario)
        del out["url"]
        return out

    mocks.generate_all_detector_outputs = missing_url
    result = run_pipeline(test_url, "all_agree_safe")
    print(result["final_decision"])
    print("degraded:", result["degraded"])
    mocks.generate_all_detector_outputs = original_detectors

    print("\n--- One STAGE broken (stage 3) ---")

    def broken_stage(*args, **kwargs):
        raise RuntimeError("boom")

    mocks.generate_mock_stage3_adversarial = broken_stage
    result = run_pipeline(test_url, "all_agree_safe")
    print(result["final_decision"])
    print("degraded:", result["degraded"])