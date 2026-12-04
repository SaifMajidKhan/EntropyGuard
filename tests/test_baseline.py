
"""Tests for baseline entropy profile management."""

import pytest

from src.baseline import BaselineStore


def test_capture_baseline(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"A" * 4096)

    store = BaselineStore()
    profile = store.capture(path)

    assert profile["average_entropy"] == 0.0
    assert store.exists(path)
    assert store.count() == 1


def test_get_baseline(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"AB" * 2048)

    store = BaselineStore()
    store.capture(path)

    assert store.get(path)["average_entropy"] == 1.0


def test_missing_baseline(tmp_path):
    store = BaselineStore()
    path = tmp_path / "missing.bin"

    assert store.get(path) is None
    assert not store.exists(path)


def test_baseline_preserved_after_file_change(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"A" * 4096)

    store = BaselineStore()
    store.capture(path)

    path.write_bytes(bytes(range(256)) * 16)

    assert store.get(path)["average_entropy"] == 0.0


def test_baseline_protected_from_external_changes(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"A" * 4096)

    store = BaselineStore()
    profile = store.capture(path)

    profile["average_entropy"] = 8.0

    retrieved = store.get(path)
    retrieved["blocks"][0]["entropy"] = 8.0

    assert store.get(path)["average_entropy"] == 0.0
    assert store.get(path)["blocks"][0]["entropy"] == 0.0


def test_remove_baseline(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"A" * 4096)

    store = BaselineStore()
    store.capture(path)

    assert store.remove(path)
    assert not store.exists(path)
    assert store.count() == 0
    assert not store.remove(path)


def test_clear_baselines(tmp_path):
    store = BaselineStore()

    for name in ["first.bin", "second.bin"]:
        path = tmp_path / name
        path.write_bytes(b"A" * 4096)
        store.capture(path)

    assert store.count() == 2

    store.clear()

    assert store.count() == 0


def test_recapture_baseline(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"A" * 4096)

    store = BaselineStore()
    store.capture(path)

    path.write_bytes(b"AB" * 2048)
    store.capture(path)

    assert store.count() == 1
    assert store.get(path)["average_entropy"] == 1.0


@pytest.mark.parametrize("block_size", [0, -1])
def test_invalid_block_size(block_size):
    with pytest.raises(ValueError):
        BaselineStore(block_size)
