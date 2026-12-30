
from pathlib import Path
from functools import lru_cache

import torch
import torch.nn as nn
import torch.nn.functional as F
from PIL import Image, ImageOps
from torchvision import models, transforms

_model = None

_transform = transforms.Compose([
    transforms.Resize((224, 224)),
    transforms.ToTensor(),
    transforms.Normalize(
        mean=[0.485, 0.456, 0.406],
        std=[0.229, 0.224, 0.225]
    )
])


def get_model():
    global _model

    if _model is None:
        weights = models.ResNet18_Weights.DEFAULT
        model = models.resnet18(weights=weights)

        model.fc = nn.Identity()
        model.eval()

        _model = model

    return _model


def extract_embedding(image_path):
    image_path = Path(image_path)

    if not image_path.exists():
        raise FileNotFoundError(f"Image not found: {image_path}")

    with Image.open(image_path) as image:
        image = ImageOps.exif_transpose(image).convert("RGB")
        tensor = _transform(image).unsqueeze(0)

    model = get_model()

    with torch.inference_mode():
        embedding = model(tensor)
        embedding = F.normalize(embedding, p=2, dim=1)

    return embedding.squeeze(0)


def extract_region_embedding(region):
    if region is None or region.size == 0:
        raise ValueError("Invalid image region")

    image = Image.fromarray(region[:, :, ::-1].copy()).convert("RGB")
    tensor = _transform(image).unsqueeze(0)

    model = get_model()

    with torch.inference_mode():
        embedding = model(tensor)
        embedding = F.normalize(embedding, p=2, dim=1)

    return embedding.squeeze(0)
    
@lru_cache(maxsize=256)
def _cached_embedding(image_path, modified_time):
    return extract_embedding(image_path)


def get_cached_embedding(image_path):
    image_path = Path(image_path).resolve()
    modified_time = image_path.stat().st_mtime_ns

    return _cached_embedding(str(image_path), modified_time)



def compare_embeddings(first_embedding, second_embedding):
    first_embedding = first_embedding.reshape(1, -1)
    second_embedding = second_embedding.reshape(1, -1)

    if first_embedding.shape != second_embedding.shape:
        raise ValueError("Embedding dimensions must match")

    similarity = F.cosine_similarity(
        first_embedding,
        second_embedding
    ).item()

    return round(float(similarity), 4)

def match_brand(image_path, reference_dir):
    reference_dir = Path(reference_dir)

    if not reference_dir.exists():
        raise FileNotFoundError(
            f"Reference directory not found: {reference_dir}"
        )

    reference_files = sorted(reference_dir.glob("*.png"))

    if not reference_files:
        return {
            "brand": "unknown",
            "similarity": None,
            "matched_reference": None,
            "reason": "No trusted reference images available"
        }

    query_embedding = get_cached_embedding(image_path)

    best_match = None
    best_similarity = -1

    for reference_file in reference_files:
        reference_embedding = get_cached_embedding(reference_file)

        similarity = compare_embeddings(
            query_embedding,
            reference_embedding
        )

        if similarity > best_similarity:
            best_similarity = similarity
            best_match = reference_file.name

    return {
        "brand": reference_dir.name,
        "similarity": best_similarity,
        "matched_reference": best_match,
        "reason": "Closest reference found; identity not verified"
    }

def identify_brand(image_path, references_root="data/brand_references"):
    references_root = Path(references_root)

    if not references_root.exists():
        raise FileNotFoundError("Brand references directory not found")

    query_embedding = get_cached_embedding(image_path)

    brand_scores = []

    for brand_dir in sorted(references_root.iterdir()):
        if not brand_dir.is_dir():
            continue

        reference_files = sorted(brand_dir.glob("*.png"))
        similarities = []

        for reference_file in reference_files:

            reference_embedding = get_cached_embedding(reference_file)

            similarity = compare_embeddings(
                query_embedding,
                reference_embedding
            )

            similarities.append({
                "reference": reference_file.name,
                "similarity": similarity
            })

        if similarities:
            best_reference = max(
                similarities,
                key=lambda item: item["similarity"]
            )

            brand_scores.append({
                "brand": brand_dir.name,
                "similarity": best_reference["similarity"],
                "matched_reference": best_reference["reference"],
                "all_references": similarities
            })

    if not brand_scores:
        return {
            "brand": "unknown",
            "similarity": None,
            "matched_reference": None,
            "second_best_brand": None,
            "second_best_similarity": None,
            "score_difference": None,
            "all_brand_scores": []
        }

    brand_scores.sort(
        key=lambda item: item["similarity"],
        reverse=True
    )

    best_match = brand_scores[0]
    second_match = brand_scores[1] if len(brand_scores) > 1 else None

    return {
        "brand": best_match["brand"],
        "similarity": best_match["similarity"],
        "matched_reference": best_match["matched_reference"],
        "second_best_brand": second_match["brand"] if second_match else None,
        "second_best_similarity": second_match["similarity"] if second_match else None,
        "score_difference": round(
            best_match["similarity"] - second_match["similarity"], 4
        ) if second_match else None,
        "all_brand_scores": brand_scores
    }
