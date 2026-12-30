
from pathlib import Path
from PIL import Image
import imagehash


def calculate_image_hash(image_path):
    image_path = Path(image_path)

    if not image_path.exists():
        raise FileNotFoundError(f"Image not found: {image_path}")

    with Image.open(image_path) as image:
        return str(imagehash.phash(image.convert("RGB")))


def compare_image_hashes(first_path, second_path):
    first_path = Path(first_path)
    second_path = Path(second_path)

    if not first_path.exists() or not second_path.exists():
        raise FileNotFoundError("One or both images do not exist")

    with Image.open(first_path) as first_image:
        first_hash = imagehash.phash(first_image.convert("RGB"))

    with Image.open(second_path) as second_image:
        second_hash = imagehash.phash(second_image.convert("RGB"))

    distance = first_hash - second_hash

    similarity = 1 - (distance / 64)

    return {
        "hash_distance": distance,
        "similarity": round(similarity, 4)
    }
