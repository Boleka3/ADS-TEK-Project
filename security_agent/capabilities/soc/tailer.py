"""Rotation-aware log tailing (BUILD-SPEC §10).

The log is written while we read it, so three things must be handled or events vanish without
anyone noticing:

- **a partial last line.** We stop at the last newline, so half a line never becomes an event;
- **rotation.** logrotate replaces the file at the same path, so the inode changes: read the new
  file from the start, and say that it happened;
- **truncation in place** (``: > access.log``), which keeps the inode but shrinks the file.

Offsets are **byte** offsets, because they are part of the idempotent-ingest key
``(source, offset, sha256)`` and must mean the same thing across restarts.

A line with invalid UTF-8 is decoded with replacement rather than dropped: a log line can carry
arbitrary attacker bytes, and losing the rest of the file over one of them would be a coverage gap.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping

#: How much to read per pass. Big enough for a busy log, small enough not to hold the whole file.
READ_CHUNK_BYTES = 1 << 20  # 1 MiB


@dataclass(frozen=True)
class TailState:
    """Where we are in a file. Persisted so a restart does not re-read or skip."""

    offset: int = 0
    inode: int | None = None
    size: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {"offset": self.offset, "inode": self.inode, "size": self.size}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "TailState":
        return cls(
            offset=int(data.get("offset", 0)),
            inode=None if data.get("inode") is None else int(data["inode"]),
            size=int(data.get("size", 0)),
        )


class FileTailer:
    """Yields ``(line, byte_offset)`` for each complete new line in a file."""

    def __init__(
        self,
        path: str | Path,
        *,
        state: TailState | None = None,
        max_lines_per_read: int | None = None,
    ) -> None:
        self.path = Path(path)
        self.state = state or TailState()
        self.max_lines_per_read = max_lines_per_read
        self.last_rotation_detected = False
        self.exists = False

    def read_new(self) -> Iterator[tuple[str, int]]:
        """Read complete lines added since the last call. Materialized, so ``state`` is already
        updated when the caller starts iterating."""
        return iter(self._read_new())

    def _read_new(self) -> list[tuple[str, int]]:
        self.last_rotation_detected = False

        try:
            stat = self.path.stat()
        except (FileNotFoundError, NotADirectoryError):
            # The file is gone or not yet created. Keep the offset: it may come back (and if it
            # was rotated away, the inode check below restarts us cleanly).
            self.exists = False
            return []
        except OSError:
            self.exists = False
            return []

        self.exists = True
        start = self.state.offset

        rotated = self.state.inode is not None and stat.st_ino != self.state.inode
        truncated = stat.st_size < start
        if rotated or truncated:
            self.last_rotation_detected = True
            start = 0

        if stat.st_size <= start:
            self.state = TailState(offset=start, inode=stat.st_ino, size=stat.st_size)
            return []

        try:
            with self.path.open("rb") as handle:
                handle.seek(start)
                chunk = handle.read(READ_CHUNK_BYTES)
        except OSError:
            return []

        # Only complete lines: stop at the last newline in what we read.
        last_newline = chunk.rfind(b"\n")
        if last_newline == -1:
            self.state = TailState(offset=start, inode=stat.st_ino, size=stat.st_size)
            return []

        usable = chunk[: last_newline + 1]
        results: list[tuple[str, int]] = []
        position = start
        consumed = 0

        for raw in usable.splitlines(keepends=True):
            if self.max_lines_per_read is not None and len(results) >= self.max_lines_per_read:
                break
            text = raw.rstrip(b"\n").rstrip(b"\r").decode("utf-8", errors="replace")
            results.append((text, position))
            position += len(raw)
            consumed += len(raw)

        self.state = TailState(offset=start + consumed, inode=stat.st_ino, size=stat.st_size)
        return results
