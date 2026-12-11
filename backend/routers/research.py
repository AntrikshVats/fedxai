"""Research results API: serves the files written by scripts/run_experiments.py (read-only)."""

import json
import os

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

from core import artifacts

router = APIRouter(prefix="/api/research", tags=["research"])
RESULTS_DIR = os.path.join(artifacts.REPO_DIR, "experiments", "results")
ALLOWED_EXT = (".json", ".csv")


def _load(name):
    p = os.path.join(RESULTS_DIR, name)
    if not os.path.exists(p):
        return None
    with open(p) as f:
        return json.load(f)


@router.get("/summary")
def research_summary():
    summary = _load("summary.json")
    if summary is None:
        raise HTTPException(status_code=404, detail="No experiment results. Run: cd backend && "
                                                    "./venv/bin/python scripts/run_experiments.py")
    return {"summary": summary, "config": _load("config.json"),
            "dataset_validation": _load("dataset_validation.json"),
            "partitions": _load("partitions.json")}


@router.get("/files")
def list_files():
    if not os.path.isdir(RESULTS_DIR):
        return {"files": []}
    files = []
    for f in sorted(os.listdir(RESULTS_DIR)):
        if f.endswith(ALLOWED_EXT):
            p = os.path.join(RESULTS_DIR, f)
            files.append({"name": f, "bytes": os.path.getsize(p), "modified": os.path.getmtime(p),
                          "url": f"/api/research/files/{f}"})
    return {"files": files}


@router.get("/files/{name}")
def download(name: str):
    safe = os.path.basename(name)
    p = os.path.join(RESULTS_DIR, safe)
    if safe != name or not safe.endswith(ALLOWED_EXT) or not os.path.exists(p):
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(p, filename=safe, media_type="text/csv" if safe.endswith(".csv") else "application/json")
