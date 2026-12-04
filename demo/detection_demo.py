
"""Safe demonstration of block-wise entropy change detection."""

from pathlib import Path
from tempfile import TemporaryDirectory

from src.baseline import BaselineStore
from src.detector import EntropyDetector
from src.file_analyzer import analyze_file


def main():
    store = BaselineStore()
    detector = EntropyDetector()

    with TemporaryDirectory() as directory:
        sample = Path(directory) / "sample.bin"

        # Create three harmless low-entropy blocks.
        original_data = (
            b"A" * 4096
            + b"AB" * 2048
            + b"B" * 4096
        )

        sample.write_bytes(original_data)

        baseline = store.capture(sample)

        print("=" * 55)
        print("EntropyGuard - Detection Demonstration")
        print("=" * 55)

        print("\n[1] Original file baseline")

        for block in baseline["blocks"]:
            print(
                f"Block {block['block_index']}: "
                f"{block['entropy']:.4f} bits/byte"
            )

        # Replace only the middle synthetic block with
        # a deterministic high-entropy test pattern.
        modified_data = (
            b"A" * 4096
            + bytes(range(256)) * 16
            + b"B" * 4096
        )

        sample.write_bytes(modified_data)

        current = analyze_file(sample)

        print("\n[2] Modified file analysis")

        for block in current["blocks"]:
            print(
                f"Block {block['block_index']}: "
                f"{block['entropy']:.4f} bits/byte"
            )

        result = detector.compare_profiles(
            store.get(sample),
            current,
        )

        print("\n[3] Entropy change detection")

        for block in result["block_comparisons"]:
            print(
                f"Block {block['block_index']}: "
                f"{block['previous_entropy']:.4f} -> "
                f"{block['current_entropy']:.4f} | "
                f"Change: {block['entropy_change']:+.4f} | "
                f"{block['risk']}"
            )

        print("\n[4] Detection summary")

        print(f"File: {result['file_name']}")
        print(
            f"Previous average: "
            f"{result['previous_entropy']:.4f}"
        )
        print(
            f"Current average: "
            f"{result['current_entropy']:.4f}"
        )
        print(f"Compared blocks: {result['compared_blocks']}")
        print(f"High-risk blocks: {result['high_risk_blocks']}")
        print(f"Overall risk: {result['risk']}")

        if result["risk"] == "HIGH_RISK":
            print("\n[ALERT] Potential encryption-like activity!")

        print("\nSafe demonstration completed.")


if __name__ == "__main__":
    main()
