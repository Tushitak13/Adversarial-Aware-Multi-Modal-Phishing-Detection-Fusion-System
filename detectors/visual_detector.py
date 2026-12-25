
import cv2
import numpy as np
from PIL import Image
from pathlib import Path
import time
from rapidocr_onnxruntime import RapidOCR


_ocr_engine = None


def get_ocr_engine():
    global _ocr_engine

    if _ocr_engine is None:
        _ocr_engine = RapidOCR()

    return _ocr_engine


def extract_text(image):
    engine = get_ocr_engine()
    results, _ = engine(image)

    extracted_text = []
    ocr_confidences = []

    if results:
        for item in results:
            if len(item) >= 3:
                text = str(item[1]).strip()
                confidence = float(item[2])

                if text:
                    extracted_text.append(text)
                    ocr_confidences.append(confidence)

    return extracted_text, ocr_confidences


def analyze_screenshot(image_path):
    start_time = time.time()

    image_path = Path(image_path)

    if not image_path.exists():
        raise FileNotFoundError(f"Screenshot not found: {image_path}")

    image = cv2.imread(str(image_path))

    if image is None:
        raise ValueError("Unable to read screenshot")

    height, width = image.shape[:2]

    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)

    edges = cv2.Canny(gray, 100, 200)
    edge_density = float(np.mean(edges > 0))

    brightness = float(np.mean(gray) / 255)
    contrast = float(np.std(gray) / 128)

    hsv = cv2.cvtColor(image, cv2.COLOR_BGR2HSV)
    saturation = float(np.mean(hsv[:, :, 1]) / 255)

    pil_image = Image.open(image_path)
    image_area = pil_image.width * pil_image.height

    extracted_text, ocr_confidences = extract_text(image)

    combined_text = " ".join(extracted_text).lower()

    credential_keywords = [
        "password",
        "sign in",
        "log in",
        "login",
        "username",
        "verify your account"
    ]

    urgency_keywords = [
        "account suspended",
        "immediate action",
        "account locked",
        "verify immediately",
        "unusual activity"
    ]

    credential_matches = [
        word for word in credential_keywords
        if word in combined_text
    ]

    urgency_matches = [
        word for word in urgency_keywords
        if word in combined_text
    ]

    reasoning_flags = []

    if brightness < 0.15:
        reasoning_flags.append("Unusually dark visual appearance")

    if contrast < 0.15:
        reasoning_flags.append("Very low visual contrast")

    if edge_density < 0.01:
        reasoning_flags.append("Very low visual detail")

    if credential_matches:
        reasoning_flags.append("Credential-related text detected")

    if urgency_matches:
        reasoning_flags.append("Urgency-related text detected")

    if width < 400 or height < 300:
        reasoning_flags.append("Small screenshot dimensions")

    score = 0.0

    if brightness < 0.15:
        score += 0.10

    if contrast < 0.15:
        score += 0.10

    if edge_density < 0.01:
        score += 0.10

    score = min(score, 1.0)

    latency = (time.time() - start_time) * 1000

    return {
        "detector_name": "visual",
        "score": round(score, 4),
        "confidence": 0.0,
        "raw_features": {
            "width": width,
            "height": height,
            "brightness": round(brightness, 4),
            "contrast": round(contrast, 4),
            "saturation": round(saturation, 4),
            "edge_density": round(edge_density, 4),
            "image_area": image_area,
            "extracted_text": extracted_text,
            "ocr_text_count": len(extracted_text),
            "ocr_average_confidence": round(
                float(np.mean(ocr_confidences)), 4
            ) if ocr_confidences else 0.0,
            "credential_matches": credential_matches,
            "urgency_matches": urgency_matches,
            "reasoning_flags": reasoning_flags
        },
        "latency_ms": round(latency, 2)
    }
