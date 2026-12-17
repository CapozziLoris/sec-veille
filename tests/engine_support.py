"""Aides communes aux tests du moteur (pas un conftest : importé explicitement)."""
from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures" / "engine"
NOW = datetime(2026, 12, 17, 10, 0, 0, tzinfo=timezone.utc)
REPO_ROOT = Path(__file__).resolve().parents[1]


def make_repo(tmp_path: Path, feeds: bool = True) -> Path:
    """Copie le dépôt factice (et ses sources) dans un dossier temporaire et renvoie sa racine."""
    root = tmp_path / "repo"
    shutil.copytree(FIXTURES / "repo", root)
    if feeds:
        shutil.copytree(FIXTURES / "feeds", root / "data" / "feeds")
    return root


def run(root: Path, now: datetime = NOW) -> dict:
    from secveille.engine import analyze

    out = analyze(root, now=now)
    return json.loads(out.read_text(encoding="utf-8"))


def by_id(result: dict) -> dict[str, dict]:
    return {f["id"]: f for f in result["findings"]}


def write_feed(root: Path, source: str, records: list[dict], ok: bool = True) -> None:
    feeds = root / "data" / "feeds"
    feeds.mkdir(parents=True, exist_ok=True)
    payload = {
        "source": source, "fetched_at": "2026-12-17T08:00:00Z", "ok": ok, "error": None,
        "count": len(records), "records": records,
    }
    (feeds / f"{source}.json").write_text(json.dumps(payload), encoding="utf-8")
