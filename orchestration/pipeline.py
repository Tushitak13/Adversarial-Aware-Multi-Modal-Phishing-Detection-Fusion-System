from orchestration.mocks import (
    generate_all_detector_outputs,
    generate_mock_stage1_disagreement,
    generate_mock_stage2_reliability,
    generate_mock_stage3_adversarial,
    generate_mock_stage4_trust,
    generate_mock_stage5_conflict,
    generate_mock_stage6_explanation,
)


def _safe_call(stage_name, func, fallback, warnings, *args):
    """
    Runs one stage. If it crashes (or returns nothing), we do NOT crash
    the pipeline: we note what went wrong and use a simple backup answer.
    """
    try:
        result = func(*args)
        if result is None:
            raise ValueError("stage returned nothing")
        return result
    except Exception as e:
        warnings.append(f"{stage_name} failed ({type(e).__name__}: {e}), used a fallback")
        return fallback


def _unknown_result(url, warnings):
    """Used only when we have no detector results at all."""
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
    Runs the full 6-stage pipeline. If any single stage fails, it is
    replaced by a simple fallback, the failure is noted in 'warnings'
    and in the rationale, and the rest of the pipeline keeps running.
    """
    warnings = []

    # Step 1: detectors
    detector_outputs = _safe_call(
        "detectors", generate_all_detector_outputs, {}, warnings, scenario
    )
    if not detector_outputs:
        return _unknown_result(url, warnings)

    # Backup answers for each stage, built from whichever detectors we have
    names = list(detector_outputs.keys())
    equal_weight = round(1 / len(names), 3)
    scores = [o.get("score", 0.0) for o in detector_outputs.values()]
    confs = [o.get("confidence", 0.0) for o in detector_outputs.values()]
    avg_score = sum(scores) / len(scores)
    avg_conf = sum(confs) / len(confs)

    fallback1 = {"pairwise_disagreement": {}, "score_variance": 0.0, "max_disagreement_pair": []}
    fallback2 = {n: {"reliability_score": 0.5} for n in names}
    fallback3 = {n: {"attack_likelihood": 0.0, "reasoning_flags": ["stage_unavailable"]} for n in names}
    fallback4 = {n: equal_weight for n in names}
    fallback5 = {
        "final_score": avg_score,
        "final_confidence": avg_conf,
        "weights_used": {n: equal_weight for n in names},
    }

    # Stages 1-5 (each one protected)
    stage1_output = _safe_call(
        "stage1_disagreement", generate_mock_stage1_disagreement,
        fallback1, warnings, detector_outputs)

    stage2_output = _safe_call(
        "stage2_reliability", generate_mock_stage2_reliability,
        fallback2, warnings, detector_outputs, scenario)

    stage3_output = _safe_call(
        "stage3_adversarial", generate_mock_stage3_adversarial,
        fallback3, warnings, detector_outputs, stage2_output, scenario)

    stage4_output = _safe_call(
        "stage4_trust", generate_mock_stage4_trust,
        fallback4, warnings, detector_outputs, stage2_output, stage3_output)

    stage5_output = _safe_call(
        "stage5_conflict", generate_mock_stage5_conflict,
        fallback5, warnings, detector_outputs, stage4_output)

    # Stage 6 backup: a plain threshold on the final score
    final_score = stage5_output.get("final_score", avg_score)
    fallback6 = {
        "final_decision": "phishing" if final_score >= 0.5 else "safe",
        "final_score": final_score,
        "final_confidence": stage5_output.get("final_confidence", avg_conf),
        "rationale": "Explanation stage unavailable; decision based on the final score only.",
    }
    stage6_output = _safe_call(
        "stage6_explanation", generate_mock_stage6_explanation,
        fallback6, warnings, stage5_output, stage3_output, scenario)

    # If anything failed, say so in the rationale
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
    test_url = "http://example-suspicious-site.com"

    print("--- Normal run (all_agree_safe) ---")
    print(run_pipeline(test_url, "all_agree_safe")["final_decision"])

    print("\n--- Normal run (adversarial_pattern) ---")
    print(run_pipeline(test_url, "adversarial_pattern")["final_decision"])

    # Failure test: make stage 3 crash on purpose
    def broken_stage(*args, **kwargs):
        raise RuntimeError("boom")

    generate_mock_stage3_adversarial = broken_stage

    print("\n--- Stage 3 deliberately broken ---")
    result = run_pipeline(test_url, "all_agree_safe")
    print(result["final_decision"])
    print("degraded:", result["degraded"])