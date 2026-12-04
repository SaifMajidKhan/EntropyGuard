
"""Evaluate absolute and baseline-aware entropy detection."""

import csv

from pathlib import Path
from tempfile import TemporaryDirectory

from src.detector import EntropyDetector, DetectionConfig
from src.file_analyzer import analyze_file


SAMPLES = Path("demo/samples")
OUTPUT = Path("logs/detection_evaluation.csv")


def build_cases():
    """Prepare controlled before-and-after test cases."""

    text = (SAMPLES / "company_notes.txt").read_bytes()
    image = (SAMPLES / "sample_image.png").read_bytes()
    archive = (SAMPLES / "company_archive.zip").read_bytes()

    encrypted = (
        SAMPLES / "encrypted_sample.bin"
    ).read_bytes()

    plaintext = (
        b"EntropyGuard controlled AES evaluation sample.\n"
        * 3000
    )

    # The generated AES-GCM file contains a 12-byte nonce,
    # ciphertext, and a 16-byte authentication tag.
    ciphertext = encrypted[12:-16]

    assert len(ciphertext) == len(plaintext)

    return [
        ("Unchanged text", text, text, False),
        (
            "Normal text edit",
            text,
            text.replace(b"company", b"project"),
            False,
        ),
        ("Unchanged PNG", image, image, False),
        ("Unchanged ZIP", archive, archive, False),
        (
            "Legitimate high entropy",
            bytes(range(256)) * 16,
            bytes(reversed(range(256))) * 16,
            False,
        ),
        (
            "AES encrypted text",
            plaintext,
            ciphertext,
            True,
        ),
        (
            "Partial AES ciphertext",
            plaintext,
            ciphertext[:4096] + plaintext[4096:],
            True,
        ),
        (
            "AES ciphertext over high entropy",
            bytes(range(256)) * 16,
            ciphertext[:4096],
            True,
        ),
        (
            "Benign high entropy replacement",
            b"A" * 4096,
            bytes(range(256)) * 16,
            False,
        ),
    ]


def calculate_metrics(actual, predicted):
    """Calculate binary classification metrics."""

    tp = sum(a and p for a, p in zip(actual, predicted))
    tn = sum(not a and not p for a, p in zip(actual, predicted))
    fp = sum(not a and p for a, p in zip(actual, predicted))
    fn = sum(a and not p for a, p in zip(actual, predicted))

    def divide(numerator, denominator):
        return numerator / denominator if denominator else 0.0

    return {
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "Accuracy": divide(tp + tn, len(actual)),
        "Precision": divide(tp, tp + fp),
        "Recall": divide(tp, tp + fn),
        "False positive rate": divide(fp, fp + tn),
    }


def evaluate(block_size=4096, threshold=7.5, increase=1.5):
    """Evaluate both methods on identical cases."""

    detector = EntropyDetector(
        DetectionConfig(
            high_entropy_threshold=threshold,
            entropy_increase_threshold=increase,
            min_block_bytes=1024,
        )
    )

    rows = []

    with TemporaryDirectory() as directory:
        path = Path(directory) / "evaluation.bin"

        for name, before, after, actual in build_cases():
            path.write_bytes(before)
            baseline = analyze_file(path, block_size)

            path.write_bytes(after)
            current = analyze_file(path, block_size)

            result = detector.compare_profiles(
                baseline, current
            )

            rows.append({
                "scenario": name,
                "actual_encryption": actual,
                "previous_entropy": baseline["average_entropy"],
                "current_entropy": current["average_entropy"],
                "absolute_flag": current["max_entropy"] >= threshold,
                "baseline_flag": result["risk"] == "HIGH_RISK",
                "risk": result["risk"],
                "high_risk_blocks": result["high_risk_blocks"],
            })

    actual = [row["actual_encryption"] for row in rows]

    absolute = calculate_metrics(
        actual,
        [row["absolute_flag"] for row in rows],
    )

    baseline = calculate_metrics(
        actual,
        [row["baseline_flag"] for row in rows],
    )

    return rows, absolute, baseline


def main():
    rows, absolute, baseline = evaluate()

    print("=" * 85)
    print("EntropyGuard - Detection Accuracy Evaluation")
    print("=" * 85)

    print(
        f"{'Scenario':<38}"
        f"{'Actual':<12}"
        f"{'Absolute':<12}"
        f"{'EntropyGuard':<20}"
    )

    print("-" * 85)

    for row in rows:
        print(
            f"{row['scenario']:<38}"
            f"{str(row['actual_encryption']):<12}"
            f"{str(row['absolute_flag']):<12}"
            f"{row['risk']:<20}"
        )

    print("\nPerformance comparison")
    print("-" * 60)

    print(
        f"{'Metric':<24}"
        f"{'Absolute':>15}"
        f"{'EntropyGuard':>15}"
    )

    for metric in absolute:
        first = absolute[metric]
        second = baseline[metric]

        if metric in ["TP", "TN", "FP", "FN"]:
            print(f"{metric:<24}{first:>15}{second:>15}")
        else:
            print(f"{metric:<24}{first:>15.2%}{second:>15.2%}")

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file, fieldnames=list(rows[0].keys())
        )
        writer.writeheader()
        writer.writerows(rows)

    print(f"\nResults saved to: {OUTPUT}")


if __name__ == "__main__":
    main()
