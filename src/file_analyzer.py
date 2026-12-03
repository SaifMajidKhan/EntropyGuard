
"""Block-wise file entropy analysis."""

from pathlib import Path

from src.entropy import calculate_entropy


DEFAULT_BLOCK_SIZE = 4096


def analyze_file(
    file_path: str | Path,
    block_size: int = DEFAULT_BLOCK_SIZE,
) -> dict:
    """Analyze a file one block at a time."""

    if block_size <= 0:
        raise ValueError("Block size must be greater than zero.")

    path = Path(file_path)

    blocks = []
    total_bytes = 0
    weighted_entropy = 0.0

    with path.open("rb") as file:
        block_index = 0

        while True:
            data = file.read(block_size)

            if not data:
                break

            entropy = calculate_entropy(data)
            size = len(data)

            blocks.append(
                {
                    "block_index": block_index,
                    "offset": total_bytes,
                    "size": size,
                    "entropy": entropy,
                }
            )

            weighted_entropy += entropy * size
            total_bytes += size
            block_index += 1

    average_entropy = (
        weighted_entropy / total_bytes
        if total_bytes
        else 0.0
    )

    max_entropy = max(
        (block["entropy"] for block in blocks),
        default=0.0,
    )

    min_entropy = min(
        (block["entropy"] for block in blocks),
        default=0.0,
    )

    return {
        "file_name": path.name,
        "file_path": str(path.resolve()),
        "file_size": total_bytes,
        "block_size": block_size,
        "total_blocks": len(blocks),
        "average_entropy": average_entropy,
        "max_entropy": max_entropy,
        "min_entropy": min_entropy,
        "blocks": blocks,
    }
