
"""Core Shannon entropy calculation for EntropyGuard."""

import math


def calculate_byte_frequencies(data: bytes) -> dict[int, int]:
    """Count the occurrences of each byte value."""
    frequencies = {}

    for byte in data:
        frequencies[byte] = frequencies.get(byte, 0) + 1

    return frequencies


def calculate_probabilities(data: bytes) -> dict[int, float]:
    """Calculate the probability of each byte value."""
    if not data:
        return {}

    frequencies = calculate_byte_frequencies(data)
    total_bytes = len(data)

    probabilities = {}

    for byte, count in frequencies.items():
        probabilities[byte] = count / total_bytes

    return probabilities


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits per byte."""
    if not data:
        return 0.0

    probabilities = calculate_probabilities(data)
    entropy = 0.0

    for probability in probabilities.values():
        entropy -= probability * math.log2(probability)

    return entropy
