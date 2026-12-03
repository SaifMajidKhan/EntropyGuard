
"""Entropy-based suspicious file change detection."""

from dataclasses import dataclass


@dataclass(frozen=True)
class DetectionConfig:
    """Configurable detection thresholds."""

    high_entropy_threshold: float = 7.5
    entropy_increase_threshold: float = 1.5
    min_block_bytes: int = 1024

    def __post_init__(self):
        if not 0 < self.high_entropy_threshold <= 8:
            raise ValueError("Invalid high entropy threshold.")

        if not 0 < self.entropy_increase_threshold <= 8:
            raise ValueError("Invalid entropy increase threshold.")

        if self.min_block_bytes <= 0:
            raise ValueError("Minimum block size must be positive.")


class EntropyDetector:
    """Compare baseline and current file entropy profiles."""

    def __init__(self, config: DetectionConfig | None = None):
        self.config = config or DetectionConfig()

    def classify_block(
        self,
        previous_entropy: float,
        current_entropy: float,
    ) -> str:
        """Classify an entropy change."""

        increase = current_entropy - previous_entropy

        if increase >= self.config.entropy_increase_threshold:
            if current_entropy >= self.config.high_entropy_threshold:
                return "HIGH_RISK"

            return "SUSPICIOUS"

        return "NORMAL"

    def compare_profiles(
        self,
        baseline: dict,
        current: dict,
    ) -> dict:
        """Compare corresponding blocks in two file profiles."""

        if baseline["file_path"] != current["file_path"]:
            raise ValueError("Profiles must belong to the same file.")

        if baseline["block_size"] != current["block_size"]:
            raise ValueError("Profiles must use the same block size.")

        if self.config.min_block_bytes > current["block_size"]:
            raise ValueError(
                "Minimum block bytes cannot exceed block size."
            )

        previous_blocks = {
            block["block_index"]: block
            for block in baseline["blocks"]
        }

        comparisons = []
        suspicious_blocks = 0
        high_risk_blocks = 0
        skipped_blocks = 0
        new_blocks = 0

        for block in current["blocks"]:
            index = block["block_index"]
            previous = previous_blocks.get(index)

            if previous is None:
                new_blocks += 1
                continue

            # Compare blocks of equal size with enough data.
            if (
                previous["size"] != block["size"]
                or block["size"] < self.config.min_block_bytes
            ):
                skipped_blocks += 1
                continue

            before = previous["entropy"]
            after = block["entropy"]
            increase = after - before

            risk = self.classify_block(before, after)

            if risk == "HIGH_RISK":
                high_risk_blocks += 1

            elif risk == "SUSPICIOUS":
                suspicious_blocks += 1

            comparisons.append(
                {
                    "block_index": index,
                    "offset": block["offset"],
                    "size": block["size"],
                    "previous_entropy": before,
                    "current_entropy": after,
                    "entropy_change": increase,
                    "risk": risk,
                }
            )

        if high_risk_blocks:
            overall_risk = "HIGH_RISK"

        elif suspicious_blocks:
            overall_risk = "SUSPICIOUS"

        elif not comparisons:
            overall_risk = "INSUFFICIENT_DATA"

        else:
            overall_risk = "NORMAL"

        current_indices = {
            block["block_index"]
            for block in current["blocks"]
        }

        removed_blocks = len(
            previous_blocks.keys() - current_indices
        )

        return {
            "file_name": current["file_name"],
            "file_path": current["file_path"],
            "previous_entropy": baseline["average_entropy"],
            "current_entropy": current["average_entropy"],
            "entropy_change": (
                current["average_entropy"]
                - baseline["average_entropy"]
            ),
            "compared_blocks": len(comparisons),
            "suspicious_blocks": suspicious_blocks,
            "high_risk_blocks": high_risk_blocks,
            "skipped_blocks": skipped_blocks,
            "new_blocks": new_blocks,
            "removed_blocks": removed_blocks,
            "risk": overall_risk,
            "block_comparisons": comparisons,
        }
