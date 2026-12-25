# MetaScrub — Metadata Privacy Sanitiser

**Live: https://metascrub-alpha.vercel.app**

Photos carry GPS coordinates. Documents carry author names, company names and
edit history. MetaScrub shows you exactly what a file reveals, scores the
privacy risk, removes the metadata you select, and hands back a verified clean
copy with a final report.

Built by **Nikhil Kumar Jha**, Software Engineer (Python · FastAPI · LangGraph · Graph RAG · MCP · AWS).

## The five steps

1. **Metadata extraction** — EXIF/TIFF, XMP, PNG text chunks, PDF info
   dictionaries, Office document properties (`docProps`) and ID3 tags are
   parsed from the file itself. The Python engine also merges **ExifTool**
   output automatically when ExifTool is installed on the machine.
2. **Sensitive information detection** — author details, timestamps, GPS
   coordinates and device information are flagged, plus emails, phone numbers
   and computer user-paths hiding inside other fields.
3. **Privacy-risk assessment** — every field gets a category (location,
   identity, organisation, device, time, software, content, technical), a
   severity (critical → info), a plain-language explanation of what it
   exposes, and the file gets a 0–100 risk score.
4. **Sanitisation** — you select what to remove (per field in the web tool,
   per category in the CLI/API). A clean copy is generated; the original is
   never touched. Image pixels and document bodies stay byte-identical, PDF
   edits preserve byte length so cross-references stay valid, and Office
   packages are rebuilt with ZIP timestamps reset so the copy leaks no edit
   time.
5. **Final report** — before vs after risk, removed vs kept fields, and a
   **re-scan verification** of the clean copy proving the selected fields are
   gone. Download the clean file plus the report as Markdown or JSON.

## Privacy by architecture

The web tool runs **100% in your browser** — files are never uploaded, stored
or logged. A privacy tool should not ask you to hand over the very file you
are worried about. Built-in sample files (photo with GPS, Word document, PDF)
let you try the full flow without using a real file.

## Supported formats

| Format | Extracted | Sanitised |
|---|---|---|
| JPEG | EXIF (incl. GPS, serials, owner), XMP, Photoshop IRB, comment | EXIF rebuilt with kept tags only; XMP/IRB/comment stripped |
| PNG | tEXt/iTXt/zTXt, eXIf, tIME | Matching chunks dropped/rebuilt; IDAT untouched |
| PDF | Info dictionary, XMP packet | Values blanked in place, byte length preserved |
| DOCX/XLSX/PPTX | core/app/custom properties, thumbnail | Values blanked; body parts byte-identical |
| MP3 | ID3v2 frames, ID3v1 | Tag rebuilt with kept frames; audio untouched |

## Architecture

```
index.html              Web tool — full JS engine, no build step, mobile responsive
backend/meta_engine.py  Python engine (pure stdlib) + optional ExifTool merge
backend/cli.py          CLI: report, selective removal, Markdown report, verification
backend/main.py         FastAPI: GET /health, POST /extract, POST /sanitise (in-memory only)
tests/                  22 unittest cases with synthetic fixtures for every format
```

The browser engine and the Python engine implement the same field model,
categories and severities, so a report from either surface reads the same.

## Run locally

```bash
# Tests (no dependencies needed for the engine tests)
python -m unittest discover -s tests -v

# CLI
python -m backend.cli photo.jpg
python -m backend.cli photo.jpg --remove location,identity --out clean.jpg --report report.md
python -m backend.cli report.docx --json

# API
pip install -r requirements.txt
uvicorn backend.main:app --reload
# POST /extract   {"filename": "photo.jpg", "content_base64": "..."}
# POST /sanitise  {"filename": "photo.jpg", "content_base64": "...", "remove_categories": ["location", "identity"]}

# Web tool: open index.html, or serve the folder
python -m http.server 8000
```

Install [ExifTool](https://exiftool.org/) and put it on PATH to have the
Python engine merge its deeper tag set into every report automatically.

## Honest limits

- Password-protected or encrypted files cannot be read.
- PDF metadata inside compressed object streams is not parsed (uncompressed
  info dictionary and XMP are).
- XMP packets, JPEG comments/IRB and ID3v1 are stripped as a whole when any
  of their fields is selected, not field-by-field — verification reports any
  residual honestly instead of claiming success.
- Office scrubbing covers `docProps` and the thumbnail, not document body,
  comments or track changes. Visible content is not metadata.
- GPS only appears if the camera saved it.

## Licence

MIT
