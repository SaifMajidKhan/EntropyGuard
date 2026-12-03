
"""Unit tests for the Shannon entropy algorithm."""

import pytest

from src.entropy import (
    calculate_byte_frequencies,
    calculate_probabilities,
    calculate_entropy,
)


def test_byte_frequencies():
    assert calculate_byte_frequencies(b"AAAABBBB") == {
        65: 4,
        66: 4,
    }


def test_empty_frequencies():
    assert calculate_byte_frequencies(b"") == {}


def test_probabilities():
    assert calculate_probabilities(b"AAAABBBB") == {
        65: 0.5,
        66: 0.5,
    }


def test_empty_probabilities():
    assert calculate_probabilities(b"") == {}


def test_probability_sum():
    probabilities = calculate_probabilities(b"AAABBC")
    assert sum(probabilities.values()) == pytest.approx(1.0)


@pytest.mark.parametrize(
    "data, expected",
    [
        (b"", 0.0),
        (b"A", 0.0),
        (b"AAAAAAAA", 0.0),
        (b"AAAABBBB", 1.0),
        (b"AABBCCDD", 2.0),
        (b"ABCDEFGH", 3.0),
        (bytes(range(256)), 8.0),
        (b"AAAB", 0.8112781244591328),
    ],
)
def test_known_entropy_values(data, expected):
    assert calculate_entropy(data) == pytest.approx(expected)


def test_entropy_range():
    data = b"EntropyGuard ransomware detection system"
    entropy = calculate_entropy(data)

    assert 0.0 <= entropy <= 8.0


def test_entropy_independent_of_byte_order():
    first = b"AAAABBBB"
    second = b"ABABABAB"

    assert calculate_entropy(first) == pytest.approx(
        calculate_entropy(second)
    )
