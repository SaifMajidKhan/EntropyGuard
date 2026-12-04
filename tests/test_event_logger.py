
"""Tests for security event logging."""

from datetime import datetime

from src.event_logger import EventLogger


def test_log_creation(tmp_path):
    path = tmp_path / "events.csv"
    logger = EventLogger(path)

    assert path.exists()
    assert logger.read_events() == []


def test_log_event(tmp_path):
    logger = EventLogger(tmp_path / "events.csv")

    logger.log_event(
        tmp_path / "sample.bin",
        "MODIFIED",
        "HIGH_RISK",
        "Potential encryption-like activity",
        {
            "previous_entropy": 3.0,
            "current_entropy": 7.9,
            "entropy_change": 4.9,
            "high_risk_blocks": 1,
        },
    )

    events = logger.read_events()

    assert len(events) == 1
    assert events[0]["file_name"] == "sample.bin"
    assert events[0]["risk"] == "HIGH_RISK"
    assert float(events[0]["entropy_change"]) == 4.9
    assert int(events[0]["high_risk_blocks"]) == 1


def test_multiple_events(tmp_path):
    logger = EventLogger(tmp_path / "events.csv")

    logger.log_event("first.bin", "CREATED", "BASELINE")
    logger.log_event("second.bin", "MODIFIED", "NORMAL")

    assert len(logger.read_events()) == 2


def test_existing_log_preserved(tmp_path):
    path = tmp_path / "events.csv"

    first_logger = EventLogger(path)
    first_logger.log_event(
        "sample.bin", "CREATED", "BASELINE"
    )

    second_logger = EventLogger(path)
    second_logger.log_event(
        "sample.bin", "MODIFIED", "HIGH_RISK"
    )

    assert len(second_logger.read_events()) == 2


def test_timestamp_is_timezone_aware(tmp_path):
    logger = EventLogger(tmp_path / "events.csv")

    event = logger.log_event(
        "sample.bin", "MODIFIED", "NORMAL"
    )

    timestamp = datetime.fromisoformat(event["timestamp"])

    assert timestamp.tzinfo is not None


def test_nested_log_directory(tmp_path):
    path = tmp_path / "nested" / "logs" / "events.csv"

    EventLogger(path)

    assert path.exists()
