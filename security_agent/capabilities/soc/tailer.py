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

#: How much to read at a time. A pass keeps reading chunks until end of file, so a busy log never
#: falls behind; this only bounds how much is held in memory at once.
READ_CHUNK_BYTES = 1 << 20  # 1 MiB

#: A "line" longer than this is not a log line. It is skipped and counted rather than waited for:
#: holding the offset until a newline arrives would let one over-long line blind a source for
#: good, and a request body is attacker-controlled, so that would be a denial of service.
MAX_LINE_BYTES = 1 << 20  # 1 MiB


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
        #: Over-long lines skipped in the last pass. The caller counts them as malformed, so they
        #: are visible rather than silently lost.
        self.oversized_skipped = 0

    def read_new(self) -> Iterator[tuple[str, int]]:
        """Read complete lines added since the last call. Materialized, so ``state`` is already
        updated when the caller starts iterating."""
        return iter(self._read_new())

    def _read_new(self) -> list[tuple[str, int]]:
        self.last_rotation_detected = False
        self.oversized_skipped = 0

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

        results: list[tuple[str, int]] = []
        buffer = b""
        # Byte offset of the start of `buffer`; also where the next emitted line begins.
        position = start
        # True while discarding the tail of a line that exceeded MAX_LINE_BYTES.
        skipping = False

        try:
            with self.path.open("rb") as handle:
                handle.seek(start)
                while True:
                    if self._reached_limit(results):
                        break
                    chunk = handle.read(READ_CHUNK_BYTES)
                    if not chunk:
                        break  # end of file: keep reading chunks until here, never just one
                    buffer += chunk

                    while True:
                        newline = buffer.find(b"\n")
                        if newline == -1:
                            if len(buffer) > MAX_LINE_BYTES:
                                # Not a log line. Drop what we hold and keep scanning for the
                                # newline, so the offset advances and the source is not blinded.
                                position += len(buffer)
                                buffer = b""
                                skipping = True
                            break

                        raw = buffer[: newline + 1]
                        buffer = buffer[newline + 1 :]

                        if skipping:
                            skipping = False
                            self.oversized_skipped += 1
                        else:
                            text = raw.rstrip(b"\n").rstrip(b"\r").decode("utf-8", errors="replace")
                            results.append((text, position))
                        position += len(raw)

                        if self._reached_limit(results):
                            break
        except OSError:
            return results

        self.state = TailState(offset=position, inode=stat.st_ino, size=stat.st_size)
        return results

    def _reached_limit(self, results: list[tuple[str, int]]) -> bool:
        return self.max_lines_per_read is not None and len(results) >= self.max_lines_per_read
