
"""Compare entropy across different sample file types."""

import csv

from pathlib import Path
from time import perf_counter

from src.file_analyzer import analyze_file


SAMPLE_DIRECTORY = Path("demo/samples")
OUTPUT_PATH = Path("logs/sample_evaluation.csv")


def main():
    samples = [
        ("company_notes.txt", "Plain text"),
        ("sample_image.png", "PNG image"),
        ("company_archive.zip", "ZIP archive"),
        ("encrypted_sample.bin", "AES encrypted"),
    ]

    results = []

    print("=" * 85)
    print("EntropyGuard - File Entropy Evaluation")
    print("=" * 85)

    print(
        f"{'File type':<16}"
        f"{'Size':>12}"
        f"{'Average':>12}"
        f"{'Maximum':>12}"
        f"{'Blocks':>10}"
        f"{'Time(ms)':>12}"
    )

    print("-" * 85)

    for file_name, file_type in samples:
        path = SAMPLE_DIRECTORY / file_name

        start = perf_counter()

        profile = analyze_file(path)

        elapsed_ms = (perf_counter() - start) * 1000

        result = {
            "file_name": file_name,
            "file_type": file_type,
            "file_size": profile["file_size"],
            "average_entropy": profile["average_entropy"],
            "max_entropy": profile["max_entropy"],
            "min_entropy": profile["min_entropy"],
            "total_blocks": profile["total_blocks"],
            "analysis_time_ms": elapsed_ms,
            "absolute_entropy_flag": (
                profile["max_entropy"] >= 7.5
            ),
        }

        results.append(result)

        print(
            f"{file_type:<16}"
            f"{result['file_size']:>12,}"
            f"{result['average_entropy']:>12.4f}"
            f"{result['max_entropy']:>12.4f}"
            f"{result['total_blocks']:>10}"
            f"{elapsed_ms:>12.3f}"
        )

    OUTPUT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with OUTPUT_PATH.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=list(results[0].keys()),
        )

        writer.writeheader()
        writer.writerows(results)

    print("\nAbsolute entropy threshold: 7.5 bits/byte")

    for result in results:
        status = (
            "FLAGGED"
            if result["absolute_entropy_flag"]
            else "NOT FLAGGED"
        )

        print(f"{result['file_type']:<16}: {status}")

    print(f"\nResults saved to: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
