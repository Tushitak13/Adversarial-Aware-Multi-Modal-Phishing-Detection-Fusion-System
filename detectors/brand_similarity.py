
from pathlib import Path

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
