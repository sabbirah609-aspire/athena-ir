"""Persisted baselines for frequency-based rarity scoring."""

from __future__ import annotations

import json
import threading
from pathlib import Path


class BaselineStore:
    """Tracks observed process-name frequencies (JSON, atomic writes)."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._data: dict[str, int] = {}
        self._lock = threading.Lock()
        if self.path.exists():
            self._data = json.loads(self.path.read_text())

    def observe(self, process: str) -> None:
        with self._lock:
            self._data[process] = self._data.get(process, 0) + 1
            self._data["__total__"] = self._data.get("__total__", 0) + 1

    @property
    def data(self) -> dict[str, int]:
        with self._lock:
            return dict(self._data)

    def flush(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._data))
        tmp.replace(self.path)
