
from PIL import Image, ImageDraw
from detectors.visual_detector import analyze_screenshot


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
