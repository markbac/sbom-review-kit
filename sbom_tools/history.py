"""
history.py - every saved version of components.yaml, for the web UI.

When the UI runs with --history (SBOM_UI_HISTORY=1; the Docker image sets
it), each save keeps a copy of the file in a history folder beside it
(.history/ by default), with an entry in history.jsonl: when, who (the
name entered in the browser), the file's hash, and lines added and
removed. The UI lists them, shows the changes made by each save, and can
open an old version to look at or restore.

Locally, components.yaml normally lives in git, which already keeps its
history, so this is off unless asked for. Copies older than the newest
`keep` (default 500) are deleted.
"""

from __future__ import annotations

import datetime as dt
import difflib
import json
import re
import threading
from pathlib import Path

_LOCK = threading.Lock()
ID_RE = re.compile(r"^\d{8}T\d{6}(?:-\d+)?$")


class History:
    def __init__(self, folder: Path, keep: int = 500):
        self.folder = Path(folder)
        self.keep = keep
        self.log = self.folder / "history.jsonl"

    # -- reading -----------------------------------------------------------
    def entries(self) -> list[dict]:
        """Oldest first."""
        if not self.log.is_file():
            return []
        out = []
        for line in self.log.read_text(encoding="utf-8").splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if ID_RE.match(str(e.get("id", ""))) and (self.folder / f"{e['id']}.yaml").is_file():
                out.append(e)
        return out

    def text(self, version_id: str) -> str:
        if not ID_RE.match(str(version_id)):
            raise KeyError(version_id)
        path = self.folder / f"{version_id}.yaml"
        if not path.is_file():
            raise KeyError(version_id)
        return path.read_text(encoding="utf-8")

    def version(self, version_id: str) -> dict:
        """One version: its text, and the diff from the version before it."""
        entries = self.entries()
        ids = [e["id"] for e in entries]
        if version_id not in ids:
            raise KeyError(version_id)
        i = ids.index(version_id)
        text = self.text(version_id)
        before = self.text(ids[i - 1]) if i else ""
        diff = "".join(difflib.unified_diff(
            before.splitlines(True), text.splitlines(True),
            fromfile=ids[i - 1] if i else "(nothing)", tofile=version_id, n=2))
        return {"entry": entries[i], "text": text, "diff": diff}

    # -- writing -----------------------------------------------------------
    def record(self, text: str, file_hash: str, by: str = "", note: str = "") -> dict:
        """Keep `text` as a new version (unless it is the same as the last)."""
        with _LOCK:
            self.folder.mkdir(parents=True, exist_ok=True)
            entries = self.entries()
            previous = self.text(entries[-1]["id"]) if entries else ""
            if entries and entries[-1].get("hash") == file_hash:
                return entries[-1]
            now = dt.datetime.now()
            vid = now.strftime("%Y%m%dT%H%M%S")
            n = 1
            while (self.folder / f"{vid}.yaml").exists():
                n += 1
                vid = f"{now.strftime('%Y%m%dT%H%M%S')}-{n}"
            added = removed = 0
            for line in difflib.unified_diff(previous.splitlines(), text.splitlines(), lineterm="", n=0):
                if line.startswith("+") and not line.startswith("+++"):
                    added += 1
                elif line.startswith("-") and not line.startswith("---"):
                    removed += 1
            entry = {"id": vid, "time": now.isoformat(timespec="seconds"), "hash": file_hash,
                     "by": " ".join(str(by or "").split())[:80], "note": " ".join(str(note or "").split())[:200],
                     "added": added, "removed": removed, "first": not entries}
            (self.folder / f"{vid}.yaml").write_text(text, encoding="utf-8")
            with self.log.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
            self._prune()
            return entry

    def _prune(self):
        entries = self.entries()
        if len(entries) <= self.keep:
            return
        drop, keep = entries[:-self.keep], entries[-self.keep:]
        for e in drop:
            (self.folder / f"{e['id']}.yaml").unlink(missing_ok=True)
        self.log.write_text("".join(json.dumps(e) + "\n" for e in keep), encoding="utf-8")
