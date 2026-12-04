
"""Generate harmless files for entropy evaluation."""

import random
import zipfile

from pathlib import Path

from PIL import Image
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


SAMPLE_DIRECTORY = Path("demo/samples")


def generate_text():
    """Generate a synthetic company document."""

    path = SAMPLE_DIRECTORY / "company_notes.txt"

    content = (
        "EntropyGuard security evaluation.\n"
        "This is a synthetic company document.\n"
        "Employees should maintain secure backups.\n"
        "Suspicious activity should be reported.\n"
    )

    path.write_text(
        content * 1000,
        encoding="utf-8",
    )

    return path


def generate_image():
    """Generate a synthetic RGB image."""

    path = SAMPLE_DIRECTORY / "sample_image.png"

    rng = random.Random(42)

    width = 256
    height = 256

    pixels = bytes(
        rng.randrange(256)
        for _ in range(width * height * 3)
    )

    image = Image.frombytes(
        "RGB",
        (width, height),
        pixels,
    )

    image.save(path)

    return path


def generate_zip(text_path, image_path):
    """Create a legitimate compressed archive."""

    path = SAMPLE_DIRECTORY / "company_archive.zip"

    with zipfile.ZipFile(
        path,
        "w",
        compression=zipfile.ZIP_DEFLATED,
    ) as archive:
        archive.write(
            text_path,
            arcname=text_path.name,
        )

        archive.write(
            image_path,
            arcname=image_path.name,
        )

    return path


def generate_encrypted_sample():
    """Encrypt fixed synthetic data using AES-256-GCM."""

    path = SAMPLE_DIRECTORY / "encrypted_sample.bin"

    # Only fixed, synthetic data is encrypted.
    plaintext = (
        b"EntropyGuard controlled AES evaluation sample.\n"
        * 3000
    )

    key = AESGCM.generate_key(bit_length=256)
    cipher = AESGCM(key)

    import os

    nonce = os.urandom(12)

    ciphertext = cipher.encrypt(
        nonce,
        plaintext,
        None,
    )

    # Verify successful decryption before saving.
    recovered = cipher.decrypt(
        nonce,
        ciphertext,
        None,
    )

    assert recovered == plaintext

    path.write_bytes(nonce + ciphertext)

    return path


def main():
    SAMPLE_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True,
    )

    text_path = generate_text()
    image_path = generate_image()

    files = [
        text_path,
        image_path,
        generate_zip(text_path, image_path),
        generate_encrypted_sample(),
    ]

    print("=" * 55)
    print("EntropyGuard - Evaluation Dataset")
    print("=" * 55)

    for path in files:
        print(
            f"{path.name:<25} "
            f"{path.stat().st_size:>10,} bytes"
        )

    print("\nAll samples generated successfully.")
    print("AES encryption/decryption verification passed.")
    print("No original user files were modified.")


if __name__ == "__main__":
    main()
