
"""Automated tests for EntropyGuard folder monitoring."""

import pytest

from src.monitor import FolderMonitor
from src.event_logger import EventLogger


@pytest.fixture
def monitor_environment(tmp_path):
    directory = tmp_path / "monitored"
    directory.mkdir()

    logger = EventLogger(tmp_path / "events.csv")

    monitor = FolderMonitor(
        directory=directory,
        logger=logger,
    )

    return directory, monitor, logger


def test_initial_baselines(monitor_environment):
    directory, monitor, logger = monitor_environment

    (directory / "first.bin").write_bytes(b"A" * 4096)
    (directory / "second.bin").write_bytes(b"B" * 4096)

    assert monitor.initialize() == 2
    assert monitor.baselines.count() == 2


def test_empty_directory(monitor_environment):
    directory, monitor, logger = monitor_environment

    assert monitor.initialize() == 0
    assert monitor.scan_once() == []


def test_unchanged_file(monitor_environment):
    directory, monitor, logger = monitor_environment

    path = directory / "sample.bin"
    path.write_bytes(b"A" * 4096)

    monitor.initialize()

    assert monitor.scan_once() == []
    assert logger.read_events() == []


def test_new_file_detection(monitor_environment):
    directory, monitor, logger = monitor_environment

    monitor.initialize()

    path = directory / "new.bin"
    path.write_bytes(b"A" * 4096)

    events = monitor.scan_once()

    assert len(events) == 1
    assert events[0]["event_type"] == "CREATED"
    assert events[0]["risk"] == "BASELINE"
    assert monitor.baselines.exists(path)


def test_deleted_file_detection(monitor_environment):
    directory, monitor, logger = monitor_environment

    path = directory / "sample.bin"
    path.write_bytes(b"A" * 4096)

    monitor.initialize()
    path.unlink()

    events = monitor.scan_once()

    assert len(events) == 1
    assert events[0]["event_type"] == "DELETED"
    assert events[0]["risk"] == "INFORMATIONAL"
    assert not monitor.baselines.exists(path)


def test_normal_modification(monitor_environment):
    directory, monitor, logger = monitor_environment

    path = directory / "sample.bin"
    path.write_bytes(b"A" * 4096)

    monitor.initialize()

    path.write_bytes(b"AB" * 4096)

    events = monitor.scan_once()

    assert len(events) == 1
    assert events[0]["event_type"] == "MODIFIED"
    assert events[0]["risk"] == "NORMAL"


def test_high_risk_modification(monitor_environment):
    directory, monitor, logger = monitor_environment

    path = directory / "sample.bin"
    path.write_bytes(b"A" * 4096)

    monitor.initialize()

    path.write_bytes(bytes(range(256)) * 32)

    events = monitor.scan_once()

    assert len(events) == 1
    assert events[0]["risk"] == "HIGH_RISK"
    assert events[0]["high_risk_blocks"] == 1


def test_suspicious_baseline_preserved(monitor_environment):
    directory, monitor, logger = monitor_environment

    path = directory / "sample.bin"
    path.write_bytes(b"A" * 4096)

    monitor.initialize()

    path.write_bytes(bytes(range(256)) * 32)
    monitor.scan_once()

    baseline = monitor.baselines.get(path)

    assert baseline["average_entropy"] == 0.0


def test_normal_baseline_updated(monitor_environment):
    directory, monitor, logger = monitor_environment

    path = directory / "sample.bin"
    path.write_bytes(b"A" * 4096)

    monitor.initialize()

    path.write_bytes(b"AB" * 4096)
    monitor.scan_once()

    baseline = monitor.baselines.get(path)

    assert baseline["average_entropy"] == pytest.approx(1.0)


def test_no_duplicate_events(monitor_environment):
    directory, monitor, logger = monitor_environment

    monitor.initialize()

    (directory / "sample.bin").write_bytes(b"A" * 4096)

    assert len(monitor.scan_once()) == 1
    assert monitor.scan_once() == []


def test_subdirectories_ignored(monitor_environment):
    directory, monitor, logger = monitor_environment

    nested = directory / "nested"
    nested.mkdir()

    (nested / "sample.bin").write_bytes(b"A" * 4096)

    assert monitor.initialize() == 0


def test_missing_directory(tmp_path):
    logger = EventLogger(tmp_path / "events.csv")

    with pytest.raises(ValueError):
        FolderMonitor(
            tmp_path / "missing",
            logger=logger,
        )


@pytest.mark.parametrize("interval", [0, -1])
def test_invalid_interval(tmp_path, interval):
    logger = EventLogger(tmp_path / "events.csv")

    with pytest.raises(ValueError):
        FolderMonitor(
            tmp_path,
            interval=interval,
            logger=logger,
        )


def test_log_inside_monitored_directory(tmp_path):
    logger = EventLogger(tmp_path / "events.csv")

    with pytest.raises(ValueError):
        FolderMonitor(tmp_path, logger=logger)
