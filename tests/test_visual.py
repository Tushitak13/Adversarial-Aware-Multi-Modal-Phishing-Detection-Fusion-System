
from PIL import Image, ImageDraw
from detectors.visual_detector import analyze_screenshot, analyze_brand_evidence


def test_visual_detector_returns_valid_output(tmp_path):
    image_path = tmp_path / "test.png"

    image = Image.new("RGB", (1280, 720), "white")
    draw = ImageDraw.Draw(image)
    draw.rectangle((100, 100, 500, 400), outline="black", width=3)
    image.save(image_path)

    result = analyze_screenshot(image_path)

    assert result["detector_name"] == "visual"
    assert 0 <= result["score"] <= 1
    assert 0 <= result["confidence"] <= 1
    assert result["latency_ms"] >= 0
    assert "edge_density" in result["raw_features"]
    assert "reasoning_flags" in result["raw_features"]


def test_visual_detector_rejects_missing_image(tmp_path):
    missing_image = tmp_path / "missing.png"

    try:
        analyze_screenshot(missing_image)
        assert False, "Expected FileNotFoundError"
    except FileNotFoundError:
        pass

from detectors.visual_detector import analyze_brand_evidence


def test_brand_evidence_identifies_reference_brands():
    from pathlib import Path

    root = Path("data/brand_references")

    for brand_dir in root.iterdir():
        if not brand_dir.is_dir():
            continue

        for image_path in brand_dir.glob("*.png"):
            result = analyze_brand_evidence(image_path)

            assert result["header_similarity"]
            assert result["header_similarity"][0]["brand"] == brand_dir.name
