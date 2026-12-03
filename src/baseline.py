
"""Manage baseline entropy profiles for monitored files."""

from copy import deepcopy
from pathlib import Path

from src.file_analyzer import analyze_file, DEFAULT_BLOCK_SIZE


class BaselineStore:
    """Store reference entropy profiles in memory."""

    def __init__(self, block_size: int = DEFAULT_BLOCK_SIZE):
        if block_size <= 0:
            raise ValueError("Block size must be greater than zero.")

        self.block_size = block_size
        self._profiles = {}

    @staticmethod
    def _normalize_path(file_path: str | Path) -> str:
        """Return a consistent absolute file path."""
        return str(Path(file_path).resolve())

    def capture(self, file_path: str | Path) -> dict:
        """Analyze a file and save its baseline profile."""
        key = self._normalize_path(file_path)

        profile = analyze_file(
            file_path,
            block_size=self.block_size,
        )

        self._profiles[key] = profile

        return deepcopy(profile)

    def get(self, file_path: str | Path) -> dict | None:
        """Retrieve a previously stored baseline."""
        key = self._normalize_path(file_path)
        profile = self._profiles.get(key)

        return deepcopy(profile)

    def exists(self, file_path: str | Path) -> bool:
        """Check whether a baseline exists."""
        key = self._normalize_path(file_path)
        return key in self._profiles

    def remove(self, file_path: str | Path) -> bool:
        """Remove a baseline if it exists."""
        key = self._normalize_path(file_path)

        return self._profiles.pop(key, None) is not None

    def count(self) -> int:
        """Return the number of stored baselines."""
        return len(self._profiles)

    def clear(self) -> None:
        """Remove all stored baselines."""
        self._profiles.clear()
