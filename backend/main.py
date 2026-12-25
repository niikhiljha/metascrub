"""MetaScrub FastAPI backend.

Run locally:
    pip install -r requirements.txt
    uvicorn backend.main:app --reload

Endpoints accept the file as base64 JSON and work purely in memory —
nothing is stored. The same engine powers the CLI (backend/cli.py).
"""
import base64
import binascii
import os
import sys

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend.meta_engine import CATEGORIES, extract_metadata, sanitise  # noqa: E402

app = FastAPI(title="MetaScrub", version="1.0.0",
              description="Metadata extraction, privacy-risk assessment and "
                          "selective sanitisation for JPEG/PNG/PDF/OOXML/MP3.")
app.add_middleware(CORSMiddleware, allow_origins=["*"],
                   allow_methods=["GET", "POST"], allow_headers=["*"])

MAX_BYTES = 25 * 1024 * 1024


class ExtractRequest(BaseModel):
    filename: str = "file"
    content_base64: str


class SanitiseRequest(BaseModel):
    filename: str = "file"
    content_base64: str
    remove_categories: list[str] = Field(default_factory=lambda: list(CATEGORIES))


def _decode(req) -> bytes:
    try:
        data = base64.b64decode(req.content_base64, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(status_code=400, detail="content_base64 is not valid base64")
    if len(data) > MAX_BYTES:
        raise HTTPException(status_code=413, detail="file exceeds 25 MB limit")
    return data


@app.get("/health")
def health():
    return {"service": "metascrub", "status": "ok", "categories": CATEGORIES}


@app.post("/extract")
def extract_endpoint(req: ExtractRequest):
    return extract_metadata(_decode(req), req.filename)


@app.post("/sanitise")
def sanitise_endpoint(req: SanitiseRequest):
    bad = [c for c in req.remove_categories if c not in CATEGORIES]
    if bad:
        raise HTTPException(status_code=400,
                            detail="unknown categories: %s" % ", ".join(bad))
    result = sanitise(_decode(req), req.filename, req.remove_categories)
    return {
        "filename": req.filename,
        "format": result["format"],
        "content_base64": base64.b64encode(result["data"]).decode("ascii"),
        "removed": result["removed"],
        "kept": result["kept"],
        "notes": result["notes"],
        "risk_before": result["risk_before"],
        "verification": result["verification"],
    }
