
"""Automated tests for entropy change detection."""

import pytest

from src.detector import DetectionConfig, EntropyDetector
from src.file_analyzer import analyze_file


@pytest.mark.parametrize(
    "before, after, expected",
    [
        (4.2, 4.35, "NORMAL"),
        (3.2, 6.1, "SUSPICIOUS"),
        (4.2, 7.98, "HIGH_RISK"),
        (7.8, 7.9, "NORMAL"),
        (7.9, 3.0, "NORMAL"),
        (6.0, 7.5, "HIGH_RISK"),
        (4.0, 5.5, "SUSPICIOUS"),
        (0.0, 0.0, "NORMAL"),
        (8.0, 8.0, "NORMAL"),
    ],
)
def test_block_classification(before, after, expected):
    detector = EntropyDetector()

    assert detector.classify_block(before, after) == expected


def test_localized_entropy_increase(tmp_path):
    path = tmp_path / "sample.bin"

    path.write_bytes(
        b"A" * 4096
        + b"AB" * 2048
        + b"B" * 4096
    )

    baseline = analyze_file(path)

    path.write_bytes(
        b"A" * 4096
        + bytes(range(256)) * 16
        + b"B" * 4096
    )

    current = analyze_file(path)

    result = EntropyDetector().compare_profiles(
        baseline, current
    )

    assert result["risk"] == "HIGH_RISK"
    assert result["high_risk_blocks"] == 1
    assert result["compared_blocks"] == 3

    assert result["block_comparisons"][1][
        "entropy_change"
    ] == pytest.approx(7.0)


def test_unchanged_high_entropy_file(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(bytes(range(256)) * 16)

    baseline = analyze_file(path)
    current = analyze_file(path)

    result = EntropyDetector().compare_profiles(
        baseline, current
    )

    assert result["risk"] == "NORMAL"
    assert result["high_risk_blocks"] == 0


def test_suspicious_file(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"A" * 4096)

    baseline = analyze_file(path)

    path.write_bytes(b"ABCD" * 1024)
    current = analyze_file(path)

    result = EntropyDetector().compare_profiles(
        baseline, current
    )

    assert result["risk"] == "SUSPICIOUS"
    assert result["suspicious_blocks"] == 1


def test_small_file_insufficient_data(tmp_path):
    path = tmp_path / "small.bin"
    path.write_bytes(b"A" * 100)

    baseline = analyze_file(path)

    path.write_bytes(b"AB" * 50)
    current = analyze_file(path)

    result = EntropyDetector().compare_profiles(
        baseline, current
    )

    assert result["risk"] == "INSUFFICIENT_DATA"
    assert result["skipped_blocks"] == 1


def test_new_blocks(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"A" * 4096)

    baseline = analyze_file(path)

    path.write_bytes(b"A" * 8192)
    current = analyze_file(path)

    result = EntropyDetector().compare_profiles(
        baseline, current
    )

    assert result["new_blocks"] == 1
    assert result["compared_blocks"] == 1


def test_removed_blocks(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"A" * 8192)

    baseline = analyze_file(path)

    path.write_bytes(b"A" * 4096)
    current = analyze_file(path)

    result = EntropyDetector().compare_profiles(
        baseline, current
    )

    assert result["removed_blocks"] == 1


def test_different_file_paths(tmp_path):
    first = tmp_path / "first.bin"
    second = tmp_path / "second.bin"

    first.write_bytes(b"A" * 4096)
    second.write_bytes(b"A" * 4096)

    with pytest.raises(ValueError):
        EntropyDetector().compare_profiles(
            analyze_file(first),
            analyze_file(second),
        )


def test_different_block_sizes(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"A" * 8192)

    with pytest.raises(ValueError):
        EntropyDetector().compare_profiles(
            analyze_file(path, 4096),
            analyze_file(path, 2048),
        )


def test_custom_thresholds():
    config = DetectionConfig(
        high_entropy_threshold=7.0,
        entropy_increase_threshold=1.0,
    )

    detector = EntropyDetector(config)

    assert detector.classify_block(6.0, 7.0) == "HIGH_RISK"


@pytest.mark.parametrize(
    "settings",
    [
        {"high_entropy_threshold": 9.0},
        {"high_entropy_threshold": 0.0},
        {"entropy_increase_threshold": 0.0},
        {"entropy_increase_threshold": 9.0},
        {"min_block_bytes": 0},
    ],
)
def test_invalid_configuration(settings):
    with pytest.raises(ValueError):
        DetectionConfig(**settings)
