
"""Compare alternative entropy detection configurations."""

import csv

from pathlib import Path

from demo.evaluate_detection import evaluate


OUTPUT = Path("logs/threshold_evaluation.csv")


def main():
    configurations = [
        (1024, 7.5, 1.5),
        (2048, 7.5, 1.5),
        (4096, 7.5, 1.5),
        (8192, 7.5, 1.5),
        (4096, 7.0, 1.5),
        (4096, 7.8, 1.5),
        (4096, 7.5, 0.5),
        (4096, 7.5, 2.0),
    ]

    results = []

    print("=" * 80)
    print("EntropyGuard - Configuration Evaluation")
    print("=" * 80)

    print(
        f"{'Block':>8}"
        f"{'Threshold':>12}"
        f"{'Increase':>12}"
        f"{'Accuracy':>12}"
        f"{'Recall':>12}"
        f"{'FP Rate':>12}"
    )

    for block_size, threshold, increase in configurations:
        _, _, metrics = evaluate(
            block_size=block_size,
            threshold=threshold,
            increase=increase,
        )

        results.append({
            "block_size": block_size,
            "high_entropy_threshold": threshold,
            "entropy_increase_threshold": increase,
            "accuracy": metrics["Accuracy"],
            "precision": metrics["Precision"],
            "recall": metrics["Recall"],
            "false_positive_rate": metrics["False positive rate"],
        })

        print(
            f"{block_size:>8}"
            f"{threshold:>12.2f}"
            f"{increase:>12.2f}"
            f"{metrics['Accuracy']:>12.2%}"
            f"{metrics['Recall']:>12.2%}"
            f"{metrics['False positive rate']:>12.2%}"
        )

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file, fieldnames=list(results[0].keys())
        )
        writer.writeheader()
        writer.writerows(results)

    print(f"\nResults saved to: {OUTPUT}")


if __name__ == "__main__":
    main()
