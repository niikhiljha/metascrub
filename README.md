# MetaScrub — Check what your photo or file secretly shares

**Live: https://metascrub-alpha.vercel.app**

**Photo ya file bhejne se pehle usme chhupi tumhari jaankari saaf karo.**

Maan lo tumhare paas ghar par li gayi ek photo hai aur tum use kisi anjaan
ko bhejne wale ho. Photo ke andar chhupa ho sakta hai ki wo kahan li gayi
thi, kis phone se li gayi aur kab — aur ye sab photo ke saath chala jata
hai. Yahan pehle dekho andar kya chhupa hai, jo nahi bhejna use hatao, aur
saaf copy download karo. Hum saaf copy ko dobara check karke dikhate hain ki
jaankari sach me gayi. Sab kuch browser me hota hai — file kahin upload nahi
hoti. Live page par ek click me nakli photo ka example chalta hai.

Built by **Nikhil Kumar Jha**, Software Engineer (Python · FastAPI · LangGraph · Graph RAG · MCP · AWS).

## How it works, in five steps

1. **Look inside** — read the hidden details stored in the file (the
   technical name is “metadata”: EXIF in photos, document properties in
   Office files, ID3 tags in MP3s, and so on). The Python version also
   uses **ExifTool** automatically when it is installed.
2. **Spot the private bits** — location, names, dates and device details
   get marked, plus emails, phone numbers and computer folder paths hiding
   inside other details.
3. **How risky is it?** — every detail gets a group (location, identity,
   company, device, time, software…), a simple severity, and a plain
   sentence saying why it matters. The file gets a 0–100 risk score.
4. **Remove what you pick** — tick the details that should go. You get a
   clean copy; your original is never changed. The photo itself and the
   words in your document stay exactly as they were.
5. **Check the clean copy** — we look inside it again and show before vs
   after: what is gone, what stayed. Download the clean file, plus a
   short summary if you want one.

## Your file stays yours

Everything happens **in your browser tab**. Your file is never uploaded,
stored or logged — a privacy tool should not ask you to hand over the very
file you are worried about. Made-up sample files (a photo with a location,
a Word document, a PDF) let you try it first without using a real file.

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

## What it can't do

- It can't open password-protected files.
- Some PDFs hide details in a compressed corner we can't read yet
  (the normal, uncompressed details are read).
- A few parts of a file can only be removed as a whole, not detail by
  detail. If anything you ticked is still there, the check says so
  plainly instead of claiming success.
- For Office files we clean the document properties and thumbnail, not
  the words, comments or tracked changes. Words you can see are not
  hidden details.
- A photo only has a location if the camera saved one.

## Licence

MIT
