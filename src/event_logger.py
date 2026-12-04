
"""CSV-based security event logging."""

import csv

from datetime import datetime, timezone
from pathlib import Path


class EventLogger:
    """Record file monitoring and detection events."""

    FIELDS = [
        "timestamp",
        "file_name",
        "file_path",
        "event_type",
        "previous_entropy",
        "current_entropy",
        "entropy_change",
        "compared_blocks",
        "suspicious_blocks",
        "high_risk_blocks",
        "risk",
        "message",
    ]

    def __init__(
        self,
        log_path: str | Path = "logs/events.csv",
    ):
        self.log_path = Path(log_path)

        self.log_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        if (
            not self.log_path.exists()
            or self.log_path.stat().st_size == 0
        ):
            with self.log_path.open(
                "w", newline="", encoding="utf-8"
            ) as file:
                writer = csv.DictWriter(
                    file, fieldnames=self.FIELDS
                )
                writer.writeheader()

    def log_event(
        self,
        file_path: str | Path,
        event_type: str,
        risk: str,
        message: str = "",
        result: dict | None = None,
    ) -> dict:
        """Append a timestamped event to the CSV log."""

        path = Path(file_path)
        result = result or {}

        event = {
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "file_name": path.name,
            "file_path": str(path.resolve()),
            "event_type": event_type,
            "previous_entropy": result.get(
                "previous_entropy", ""
            ),
            "current_entropy": result.get(
                "current_entropy", ""
            ),
            "entropy_change": result.get(
                "entropy_change", ""
            ),
            "compared_blocks": result.get(
                "compared_blocks", 0
            ),
            "suspicious_blocks": result.get(
                "suspicious_blocks", 0
            ),
            "high_risk_blocks": result.get(
                "high_risk_blocks", 0
            ),
            "risk": risk,
            "message": message,
        }

        with self.log_path.open(
            "a", newline="", encoding="utf-8"
        ) as file:
            writer = csv.DictWriter(
                file, fieldnames=self.FIELDS
            )
            writer.writerow(event)

        return event

    def read_events(self) -> list[dict]:
        """Read previously recorded events."""

        with self.log_path.open(
            "r", newline="", encoding="utf-8"
        ) as file:
            return list(csv.DictReader(file))
