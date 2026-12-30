
import cv2
import numpy as np
import re
from functools import lru_cache
from PIL import Image
from pathlib import Path
import time
from rapidocr_onnxruntime import RapidOCR
from detectors.brand_similarity import extract_region_embedding, compare_embeddings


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

def extract_text_with_boxes(image):
    engine = get_ocr_engine()
    results, _ = engine(image)

    detected_items = []

    if results:
        for item in results:
            if len(item) >= 3:
                detected_items.append({
                    "text": str(item[1]).strip(),
                    "confidence": float(item[2]),
                    "bounding_box": item[0].tolist() if hasattr(item[0], "tolist") else item[0]
                })

    return detected_items

def extract_header_text(image, header_height=250):
    detected_items = extract_text_with_boxes(image)

    header_items = []

    for item in detected_items:
        box = item["bounding_box"]
        center_y = sum(point[1] for point in box) / len(box)

        if center_y <= header_height:
            header_items.append(item)

    return header_items

def identify_brand_from_text(detected_items):
    brand_aliases = {
        "google": ["google", "google.com"],
        "amazon": ["amazon", "amazon.in"],
        "apple": ["apple", "apple.com"],
        "microsoft": ["microsoft", "microsoft.com"],
        "paypal": ["paypal", "paypal.com"]
    }

    matches = {}

    for item in detected_items:
        text = item["text"].strip()
        confidence = item["confidence"]

        if confidence < 0.75 or len(text) > 40:
            continue

        for brand, aliases in brand_aliases.items():
            for alias in aliases:
                pattern = rf"(?<![a-z0-9]){re.escape(alias)}(?![a-z0-9])"

                if re.search(pattern, text, re.IGNORECASE):
                    if brand not in matches:
                        matches[brand] = {
                            "brand": brand,
                            "detected_texts": [],
                            "max_confidence": 0.0
                        }

                    matches[brand]["detected_texts"].append(text)
                    matches[brand]["max_confidence"] = max(
                        matches[brand]["max_confidence"],
                        confidence
                    )
                    break

    return list(matches.values())

@lru_cache(maxsize=256)
def get_cached_region_embedding(image_path, modified_time):
    region = extract_header_region(image_path)
    return extract_region_embedding(region)

def analyze_brand_evidence(image_path, references_root="data/brand_references"):
    image = cv2.imread(str(image_path))

    if image is None:
        raise ValueError("Unable to read screenshot")

    image_path = Path(image_path).resolve()
    header_embedding = get_cached_region_embedding(
        str(image_path),
        image_path.stat().st_mtime_ns
    )

    ocr_results = extract_header_text(image)
    ocr_matches = identify_brand_from_text(ocr_results)

    references_root = Path(references_root)

    if not references_root.exists():
        raise FileNotFoundError("Brand references directory not found")

    brand_scores = []

    for brand_dir in sorted(references_root.iterdir()):
        if not brand_dir.is_dir():
            continue

        similarities = []

        for reference_file in sorted(brand_dir.glob("*.png")):
            reference_file = reference_file.resolve()

            reference_embedding = get_cached_region_embedding(
                str(reference_file),
                reference_file.stat().st_mtime_ns
            )

            similarity = compare_embeddings(
                header_embedding,
                reference_embedding
            )

            similarities.append(similarity)

        if similarities:
            brand_scores.append({
                "brand": brand_dir.name,
                "similarity": max(similarities)
            })

    brand_scores.sort(
        key=lambda item: item["similarity"],
        reverse=True
    )

    return {
        "ocr_evidence": ocr_matches,
        "header_similarity": brand_scores
    }




def extract_header_region(image_path, max_height=250):
    image = cv2.imread(str(image_path))

    if image is None:
        raise ValueError("Unable to read screenshot")

    height, width = image.shape[:2]
    header_height = min(height, max_height)

    return image[:header_height, :]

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
