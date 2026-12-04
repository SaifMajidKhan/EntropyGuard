
"""Benchmark entropy analysis on the local computer."""

import csv
import tracemalloc

from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from src.file_analyzer import analyze_file


BLOCK_SIZES = [1024, 2048, 4096, 8192, 16384]
FILE_SIZES_MB = [1, 5, 10]
REPEATS = 3

OUTPUT = Path("logs/benchmark.csv")


def main():
    results = []

    print("=" * 75)
    print("EntropyGuard - Performance Benchmark")
    print("=" * 75)

    print(
        f"{'File (MiB)':>12}"
        f"{'Block bytes':>14}"
        f"{'Blocks':>10}"
        f"{'Time(ms)':>14}"
        f"{'Peak(KiB)':>14}"
    )

    with TemporaryDirectory() as directory:
        path = Path(directory) / "benchmark.bin"

        pattern = bytes(range(256)) * 4096

        for size_mb in FILE_SIZES_MB:
            with path.open("wb") as file:
                for _ in range(size_mb):
                    file.write(pattern)

            for block_size in BLOCK_SIZES:
                timings = []

                for _ in range(REPEATS):
                    start = perf_counter()

                    profile = analyze_file(path, block_size)

                    elapsed = (perf_counter() - start) * 1000
                    timings.append(elapsed)

                    del profile

                # Measure memory separately so tracing does
                # not distort the timing measurements.
                tracemalloc.start()

                profile = analyze_file(path, block_size)

                _, peak = tracemalloc.get_traced_memory()
                tracemalloc.stop()

                result = {
                    "file_size_mib": size_mb,
                    "block_size": block_size,
                    "total_blocks": profile["total_blocks"],
                    "median_time_ms": median(timings),
                    "peak_memory_kib": peak / 1024,
                }

                results.append(result)

                print(
                    f"{size_mb:>12}"
                    f"{block_size:>14}"
                    f"{result['total_blocks']:>10}"
                    f"{result['median_time_ms']:>14.3f}"
                    f"{result['peak_memory_kib']:>14.3f}"
                )

                del profile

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
