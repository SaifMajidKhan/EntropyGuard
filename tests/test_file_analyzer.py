
"""Tests for block-wise file entropy analysis."""

import pytest

from src.file_analyzer import analyze_file


def test_three_known_blocks(tmp_path):
    path = tmp_path / "sample.bin"

    path.write_bytes(
        b"A" * 4096
        + b"AB" * 2048
        + bytes(range(256)) * 16
    )

    result = analyze_file(path)

    assert result["file_size"] == 12288
    assert result["total_blocks"] == 3
    assert result["average_entropy"] == pytest.approx(3.0)
    assert result["max_entropy"] == pytest.approx(8.0)
    assert result["min_entropy"] == pytest.approx(0.0)

    assert [
        block["entropy"] for block in result["blocks"]
    ] == pytest.approx([0.0, 1.0, 8.0])


def test_empty_file(tmp_path):
    path = tmp_path / "empty.bin"
    path.write_bytes(b"")

    result = analyze_file(path)

    assert result["file_size"] == 0
    assert result["total_blocks"] == 0
    assert result["average_entropy"] == 0.0
    assert result["max_entropy"] == 0.0
    assert result["min_entropy"] == 0.0
    assert result["blocks"] == []


def test_small_file(tmp_path):
    path = tmp_path / "small.txt"
    path.write_bytes(b"AAAABBBB")

    result = analyze_file(path)

    assert result["total_blocks"] == 1
    assert result["file_size"] == 8
    assert result["average_entropy"] == pytest.approx(1.0)


def test_partial_final_block(tmp_path):
    path = tmp_path / "partial.bin"
    path.write_bytes(b"A" * 4096 + b"B" * 100)

    result = analyze_file(path)

    assert result["total_blocks"] == 2
    assert result["blocks"][0]["size"] == 4096
    assert result["blocks"][1]["size"] == 100
    assert result["blocks"][1]["offset"] == 4096


def test_custom_block_size(tmp_path):
    path = tmp_path / "custom.bin"
    path.write_bytes(b"AAAABBBB")

    result = analyze_file(path, block_size=4)

    assert result["total_blocks"] == 2
    assert result["average_entropy"] == 0.0


def test_weighted_average(tmp_path):
    path = tmp_path / "weighted.bin"
    path.write_bytes(b"ABAB" + b"CC")

    result = analyze_file(path, block_size=4)

    assert result["average_entropy"] == pytest.approx(4 / 6)


def test_block_offsets(tmp_path):
    path = tmp_path / "offsets.bin"
    path.write_bytes(b"A" * 12)

    result = analyze_file(path, block_size=4)

    assert [
        block["offset"] for block in result["blocks"]
    ] == [0, 4, 8]


@pytest.mark.parametrize("block_size", [0, -1])
def test_invalid_block_size(tmp_path, block_size):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"AAAA")

    with pytest.raises(ValueError):
        analyze_file(path, block_size)


def test_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        analyze_file(tmp_path / "missing.bin")
