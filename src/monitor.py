
"""Automatic folder monitoring for EntropyGuard."""

import time

from pathlib import Path

from src.baseline import BaselineStore
from src.detector import EntropyDetector
from src.event_logger import EventLogger
from src.file_analyzer import analyze_file


class FolderMonitor:
    """Monitor files and detect suspicious entropy changes."""

    def __init__(
        self,
        directory: str | Path,
        interval: float = 1.0,
        logger: EventLogger | None = None,
    ):
        self.directory = Path(directory).resolve()

        if not self.directory.is_dir():
            raise ValueError("Monitoring directory does not exist.")

        if interval <= 0:
            raise ValueError("Interval must be positive.")

        self.interval = interval
        self.baselines = BaselineStore()
        self.detector = EntropyDetector()
        self.logger = logger or EventLogger()
        self._known_files = {}

        if self.logger.log_path.resolve().is_relative_to(
            self.directory
        ):
            raise ValueError(
                "Event logs must be outside the monitored folder."
            )

    def _snapshot(self) -> dict:
        """Collect metadata for files in the directory."""

        snapshot = {}

        for path in self.directory.iterdir():
            try:
                if path.is_symlink() or not path.is_file():
                    continue

                stat = path.stat()

                snapshot[path.resolve()] = (
                    stat.st_mtime_ns,
                    stat.st_size,
                )

            except OSError:
                continue

        return snapshot

    def initialize(self) -> int:
        """Capture initial baselines."""

        self._known_files = {}

        for path, metadata in self._snapshot().items():
            try:
                self.baselines.capture(path)
                self._known_files[path] = metadata

            except OSError as error:
                self.logger.log_event(
                    path, "ERROR", "ERROR", str(error)
                )

        return len(self._known_files)

    def scan_once(self) -> list[dict]:
        """Check the folder once and process file changes."""

        current_files = self._snapshot()
        events = []

        # Process newly created and modified files.
        for path, metadata in current_files.items():
            previous_metadata = self._known_files.get(path)

            if previous_metadata == metadata:
                continue

            try:
                if previous_metadata is None:
                    self.baselines.capture(path)

                    event = self.logger.log_event(
                        path,
                        "CREATED",
                        "BASELINE",
                        "New file baseline captured.",
                    )

                else:
                    baseline = self.baselines.get(path)
                    current = analyze_file(path)

                    result = self.detector.compare_profiles(
                        baseline, current
                    )

                    risk = result["risk"]

                    messages = {
                        "HIGH_RISK":
                            "Potential encryption-like activity!",
                        "SUSPICIOUS":
                            "Significant entropy increase detected.",
                        "NORMAL":
                            "No suspicious entropy increase.",
                        "INSUFFICIENT_DATA":
                            "Not enough comparable block data.",
                    }

                    event = self.logger.log_event(
                        path,
                        "MODIFIED",
                        risk,
                        messages[risk],
                        result,
                    )

                    # Preserve the reference after suspicious
                    # or inconclusive changes.
                    if risk == "NORMAL":
                        self.baselines.capture(path)

                self._known_files[path] = metadata
                events.append(event)

            except OSError as error:
                events.append(
                    self.logger.log_event(
                        path, "ERROR", "ERROR", str(error)
                    )
                )

        # Process deleted files.
        deleted_files = (
            self._known_files.keys() - current_files.keys()
        )

        for path in deleted_files:
            self.baselines.remove(path)
            self._known_files.pop(path, None)

            events.append(
                self.logger.log_event(
                    path,
                    "DELETED",
                    "INFORMATIONAL",
                    "File removed from monitored folder.",
                )
            )

        return events

    def start(self) -> None:
        """Continuously monitor until interrupted."""

        count = self.initialize()

        print("=" * 55)
        print("EntropyGuard - Automatic Folder Monitor")
        print("=" * 55)
        print(f"Monitoring: {self.directory}")
        print(f"Scan interval: {self.interval} second(s)")
        print(f"Initial baselines: {count}")
        print("Press Ctrl+C to stop monitoring.\n")

        try:
            while True:
                for event in self.scan_once():
                    print(
                        f"[{event['risk']}] "
                        f"{event['event_type']} | "
                        f"{event['file_name']} | "
                        f"{event['message']}",
                        flush=True,
                    )

                time.sleep(self.interval)

        except KeyboardInterrupt:
            print("\nEntropyGuard monitoring stopped.")
