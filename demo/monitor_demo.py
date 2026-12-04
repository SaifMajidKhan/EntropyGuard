
"""Launch EntropyGuard on a dedicated demonstration folder."""

from pathlib import Path

from src.monitor import FolderMonitor


def main():
    directory = Path("demo/monitored")

    directory.mkdir(
        parents=True,
        exist_ok=True,
    )

    monitor = FolderMonitor(
        directory=directory,
        interval=1.0,
    )

    monitor.start()


if __name__ == "__main__":
    main()
