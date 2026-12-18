"""Safely archive a root-owned live canary receipt file."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import stat


def archive_receipts(source: Path, destination: Path) -> None:
    """Copy a root-owned regular source into a new root-only regular file."""
    source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    destination_fd = None
    created = False
    try:
        source_stat = os.fstat(source_fd)
        if not stat.S_ISREG(source_stat.st_mode) or source_stat.st_uid != 0:
            raise ValueError("receipt source must be a root-owned regular file")
        destination_fd = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
        )
        created = True
        destination_stat = os.fstat(destination_fd)
        if not stat.S_ISREG(destination_stat.st_mode) or destination_stat.st_uid != 0:
            raise ValueError("receipt archive must be a root-owned regular file")
        while True:
            chunk = os.read(source_fd, 1024 * 1024)
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                written = os.write(destination_fd, view)
                view = view[written:]
        os.fsync(destination_fd)
    except BaseException:
        if created:
            os.unlink(destination)
        raise
    finally:
        os.close(source_fd)
        if destination_fd is not None:
            os.close(destination_fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    args = parser.parse_args(argv)
    archive_receipts(args.source, args.destination)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
