"""Base class for all log parsers."""
import gzip
from pathlib import Path

from core.config import DEFAULT_SYSLOG_YEAR


def open_text(path):
    path = Path(path)
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def guess_host_from_path(path):
    """AIT layout is gather/<host>/logs/... so the folder after 'gather' is the host."""
    parts = Path(path).parts
    for i, part in enumerate(parts):
        if part == "gather" and i + 1 < len(parts) - 1:
            return parts[i + 1]
    return None


class BaseParser:
    source_type = "unknown"

    def __init__(self, year=DEFAULT_SYSLOG_YEAR):
        self.year = year
        self.path_host = None
        self.reset_stats()

    def reset_stats(self):
        self.stats = {"lines": 0, "parsed": 0, "unrecognized": 0}
        self.unrecognized_samples = []

    def parse_line(self, line, source_file, line_no):
        """Return a NormalizedEvent, or None if the line is not recognized."""
        raise NotImplementedError

    def parse_file(self, path):
        """Yield one NormalizedEvent per recognized line. Stats are filled while iterating."""
        self.reset_stats()
        self.path_host = guess_host_from_path(path)
        source_file = str(path)
        with open_text(path) as fh:
            for line_no, raw in enumerate(fh, start=1):
                line = raw.rstrip("\r\n")
                if not line.strip():
                    continue
                self.stats["lines"] += 1
                try:
                    event = self.parse_line(line, source_file, line_no)
                except (ValueError, KeyError, IndexError):
                    event = None
                if event is None:
                    if getattr(self, "supplement", None):
                        self.supplement(line_no, line)
                    self.stats["unrecognized"] += 1
                    if len(self.unrecognized_samples) < 5:
                        self.unrecognized_samples.append(line[:200])
                    continue
                self.stats["parsed"] += 1
                yield event