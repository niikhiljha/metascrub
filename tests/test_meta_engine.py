"""MetaScrub engine tests — synthetic fixtures built in code, no sample files."""
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from backend.meta_engine import (  # noqa: E402
    CATEGORIES, detect_format, extract_metadata, sanitise, verify_sanitised)

# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------

def _ascii(s):
    return (2, s.encode() + b"\x00")


def _rationals(pairs):
    raw = b"".join(struct.pack("<II", n, d) for n, d in pairs)
    return (5, raw)


def build_tiff(ifd0, exif, gps):
    """Minimal little-endian TIFF from {tag: (type, raw_bytes)} dicts."""
    def size_of(items, pointers):
        return 2 + 12 * (len(items) + pointers) + 4

    n_ptr = (1 if exif else 0) + (1 if gps else 0)
    off0 = 8
    off_exif = off0 + size_of(ifd0, n_ptr)
    off_gps = off_exif + (size_of(exif, 0) if exif else 0)
    data_off = off_gps + (size_of(gps, 0) if gps else 0)
    external = bytearray()
    type_sizes = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1}

    def write_ifd(items, pointers):
        rows = [(tag, items[tag]) for tag in items] + \
               [(tag, None) for tag, _ in pointers]
        ptr = dict(pointers)
        out = bytearray(struct.pack("<H", len(rows)))
        for tag, val in sorted(rows):
            if val is None:
                out += struct.pack("<HHII", tag, 4, 1, ptr[tag])
                continue
            typ, raw = val
            count = len(raw) // type_sizes[typ]
            out += struct.pack("<HHI", tag, typ, count)
            if len(raw) <= 4:
                out += raw + b"\x00" * (4 - len(raw))
            else:
                if len(external) % 2:
                    external.extend(b"\x00")
                out += struct.pack("<I", data_off + len(external))
                external.extend(raw)
        out += struct.pack("<I", 0)
        return bytes(out)

    pointers = []
    if exif:
        pointers.append((0x8769, off_exif))
    if gps:
        pointers.append((0x8825, off_gps))
    body = write_ifd(ifd0, pointers)
    if exif:
        body += write_ifd(exif, [])
    if gps:
        body += write_ifd(gps, [])
    return b"II*\x00" + struct.pack("<I", off0) + body + bytes(external)


def sample_tiff():
    ifd0 = {
        0x010F: _ascii("Canon"),
        0x0110: _ascii("Canon EOS R6"),
        0x0112: (3, struct.pack("<H", 1)),
        0x0131: _ascii("Adobe Lightroom 7.0"),
        0x0132: _ascii("2026:12:25 10:30:00"),
        0x013B: _ascii("Nikhil Kumar Jha <nikhil@example.com>"),
        0x8298: _ascii("Copyright Nikhil"),
    }
    exif = {
        0x9003: _ascii("2026:12:25 10:29:58"),
        0xA430: _ascii("Nikhil Kumar Jha"),
        0xA431: _ascii("BODY-SERIAL-12345"),
        0xA434: _ascii("RF24-105mm"),
        0xA435: _ascii("LENS-SERIAL-678"),
    }
    gps = {
        0: (1, bytes([2, 3, 0, 0])),
        1: _ascii("N"),
        2: _rationals([(28, 1), (36, 1), (5004, 100)]),   # 28.6139
        3: _ascii("E"),
        4: _rationals([(77, 1), (12, 1), (3240, 100)]),   # 77.2090
        6: _rationals([(216, 1)]),
    }
    return build_tiff(ifd0, exif, gps)


SCAN_DATA = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00" + \
            bytes(range(256)) * 4 + b"\xff\xd9"


def _segment(marker, payload):
    return b"\xff" + bytes([marker]) + struct.pack(">H", len(payload) + 2) + payload


def sample_jpeg():
    xmp = (b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF>'
           b'<rdf:Description><dc:creator><rdf:Seq>'
           b'<rdf:li>Nikhil Kumar Jha</rdf:li></rdf:Seq></dc:creator>'
           b'<xmp:CreatorTool>Adobe Lightroom</xmp:CreatorTool>'
           b'</rdf:Description></rdf:RDF></x:xmpmeta>')
    return (b"\xff\xd8"
            + _segment(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
            + _segment(0xE1, b"Exif\x00\x00" + sample_tiff())
            + _segment(0xE1, b"http://ns.adobe.com/xap/1.0/\x00" + xmp)
            + _segment(0xFE, b"shot at home, call +1 415-555-0132")
            + SCAN_DATA)


def _png_chunk(ctype, payload):
    return (struct.pack(">I", len(payload)) + ctype + payload
            + struct.pack(">I", zlib.crc32(ctype + payload) & 0xFFFFFFFF))


def sample_png():
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x00\x00")
    return (b"\x89PNG\r\n\x1a\n"
            + _png_chunk(b"IHDR", ihdr)
            + _png_chunk(b"tEXt", b"Author\x00Nikhil Kumar Jha")
            + _png_chunk(b"tEXt", b"Software\x00MetaScrub Test 1.0")
            + _png_chunk(b"tEXt", b"Comment\x00from C:\\Users\\nikhil\\pics")
            + _png_chunk(b"eXIf", sample_tiff())
            + _png_chunk(b"tIME", struct.pack(">HBBBBB", 2026, 12, 25, 10, 30, 0))
            + _png_chunk(b"IDAT", idat)
            + _png_chunk(b"IEND", b""))


def sample_pdf():
    xmp = (b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF>'
           b'<rdf:Description><dc:creator><rdf:Seq>'
           b'<rdf:li>Nikhil Kumar Jha</rdf:li></rdf:Seq></dc:creator>'
           b'<pdf:Producer>MetaScrub Test</pdf:Producer>'
           b'</rdf:Description></rdf:RDF></x:xmpmeta>')
    return (b"%PDF-1.7\n"
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
            b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
            b"3 0 obj\n<< /Type /Metadata /Subtype /XML /Length "
            + str(len(xmp)).encode() + b" >>\nstream\n" + xmp
            + b"\nendstream\nendobj\n"
            b"4 0 obj\n<< /Title (Quarterly Report) "
            b"/Author (Nikhil Kumar Jha) /Creator (Microsoft Word) "
            b"/Producer (Acrobat Distiller) /Subject (Finance) "
            b"/Keywords (salary, budget) /Company (Example Corp) "
            b"/CreationDate (D:20261225103000+05'30') "
            b"/ModDate (D:20261225110000+05'30') >>\nendobj\n"
            b"trailer\n<< /Root 1 0 R /Info 4 0 R >>\n%%EOF\n")


def sample_docx():
    core = (b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<cp:coreProperties '
            b'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            b'xmlns:dc="http://purl.org/dc/elements/1.1/" '
            b'xmlns:dcterms="http://purl.org/dc/terms/">'
            b'<dc:title>Secret Plan</dc:title>'
            b'<dc:creator>Nikhil Kumar Jha</dc:creator>'
            b'<cp:lastModifiedBy>Priya Sharma</cp:lastModifiedBy>'
            b'<cp:revision>7</cp:revision>'
            b'<dcterms:created>2026-12-25T10:30:00Z</dcterms:created>'
            b'<dcterms:modified>2026-12-25T11:00:00Z</dcterms:modified>'
            b'</cp:coreProperties>')
    app = (b'<?xml version="1.0" encoding="UTF-8"?>'
           b'<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
           b'<Application>Microsoft Office Word</Application>'
           b'<Company>Example Corp</Company>'
           b'<Manager>Rahul Verma</Manager>'
           b'<Template>Normal.dotm</Template>'
           b'<TotalTime>42</TotalTime><Words>1234</Words>'
           b'</Properties>')
    custom = (b'<?xml version="1.0" encoding="UTF-8"?>'
              b'<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties">'
              b'<property name="ClientEmail"><vt:lpwstr '
              b'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
              b'client@example.com</vt:lpwstr></property></Properties>')
    document = b"<w:document><w:body>DOCUMENT-BODY-MARKER</w:body></w:document>"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", b"<Types/>")
        z.writestr("word/document.xml", document)
        z.writestr("docProps/core.xml", core)
        z.writestr("docProps/app.xml", app)
        z.writestr("docProps/custom.xml", custom)
    return buf.getvalue()


def _id3_frame(fid, text):
    payload = b"\x03" + text.encode("utf-8")
    return fid.encode() + struct.pack(">I", len(payload)) + b"\x00\x00" + payload


AUDIO = b"\xff\xfb\x90\x00" + bytes(range(200)) * 3


def sample_mp3():
    frames = b"".join([
        _id3_frame("TIT2", "Midnight Drive"),
        _id3_frame("TPE1", "Nikhil Kumar Jha"),
        _id3_frame("TALB", "First Album"),
        _id3_frame("TYER", "2026"),
        _id3_frame("TCOM", "Nikhil Kumar Jha"),
        _id3_frame("TPUB", "Example Records"),
        _id3_frame("TSSE", "LAME 3.100"),
    ])
    size = len(frames)
    syncsafe = bytes([(size >> 21) & 0x7F, (size >> 14) & 0x7F,
                      (size >> 7) & 0x7F, size & 0x7F])
    v1 = b"TAG" + b"Midnight Drive".ljust(30, b"\x00") \
        + b"Nikhil Kumar Jha".ljust(30, b"\x00") \
        + b"First Album".ljust(30, b"\x00") + b"2026" \
        + b"demo comment".ljust(30, b"\x00") + bytes([13])
    return b"ID3\x03\x00\x00" + syncsafe + frames + AUDIO + v1


def labels(result):
    return [f["label"] for f in result["fields"]]


def by_category(result, category):
    return [f for f in result["fields"] if f["category"] == category]


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestJpeg(unittest.TestCase):
    def setUp(self):
        self.data = sample_jpeg()
        self.result = extract_metadata(self.data, "photo.jpg")

    def test_format_and_shape(self):
        self.assertEqual(self.result["format"], "jpeg")
        self.assertEqual(self.result["size_bytes"], len(self.data))
        self.assertEqual(len(self.result["sha256"]), 64)
        for f in self.result["fields"]:
            self.assertIn(f["category"], CATEGORIES)
            self.assertTrue(f["explanation"])

    def test_extracts_gps_author_device_time(self):
        gps = [f for f in self.result["fields"] if f["key"] == "gps_coordinates"]
        self.assertEqual(len(gps), 1)
        self.assertEqual(gps[0]["severity"], "critical")
        self.assertAlmostEqual(float(gps[0]["value"].split(",")[0]), 28.6139, places=3)
        self.assertAlmostEqual(float(gps[0]["value"].split(",")[1]), 77.2090, places=3)
        text = " ".join(labels(self.result))
        for expected in ("Artist", "Camera make", "Camera model",
                         "Body serial number", "Date/time original", "Software"):
            self.assertIn(expected, text)
        # <rdf:Description> container must not become a dc:description field
        self.assertNotIn("XMP description", labels(self.result))
        self.assertIn("XMP creator", labels(self.result))

    def test_sensitive_patterns_flagged(self):
        keys = [f["key"] for f in self.result["fields"]]
        self.assertIn("detected_email", keys)   # in Artist value
        self.assertIn("detected_phone", keys)   # in JPEG comment

    def test_risk_reacts(self):
        self.assertGreaterEqual(self.result["risk"]["score"], 60)
        self.assertIn(self.result["risk"]["level"], ("critical", "high"))
        self.assertGreater(self.result["sensitive_count"], 5)

    def test_remove_location_only(self):
        out = sanitise(self.data, "photo.jpg", ["location"])
        self.assertTrue(out["verification"]["verified"], out["verification"])
        after = extract_metadata(out["data"], "photo.jpg")
        self.assertEqual(by_category(after, "location"), [])
        self.assertTrue(by_category(after, "identity"))  # artist survives
        self.assertIn(b"Canon EOS R6", out["data"])      # device survives
        self.assertTrue(out["data"].endswith(SCAN_DATA))  # scan byte-identical

    def test_remove_identity_only(self):
        out = sanitise(self.data, "photo.jpg", ["identity"])
        self.assertTrue(out["verification"]["verified"], out["verification"])
        after = extract_metadata(out["data"], "photo.jpg")
        self.assertEqual(by_category(after, "identity"), [])
        self.assertTrue(by_category(after, "location"))  # GPS survives
        self.assertNotIn(b"xmpmeta", out["data"])        # XMP stripped
        self.assertTrue(out["data"].endswith(SCAN_DATA))

    def test_remove_everything(self):
        out = sanitise(self.data, "photo.jpg", CATEGORIES)
        self.assertTrue(out["verification"]["verified"], out["verification"])
        after = extract_metadata(out["data"], "photo.jpg")
        self.assertEqual(after["fields"], [])
        self.assertEqual(after["risk"]["score"], 0)
        self.assertTrue(out["data"].endswith(SCAN_DATA))


class TestPng(unittest.TestCase):
    def setUp(self):
        self.data = sample_png()
        self.result = extract_metadata(self.data, "shot.png")

    def test_extract(self):
        self.assertEqual(self.result["format"], "png")
        text = " ".join(labels(self.result))
        for expected in ("PNG Author", "PNG Software", "PNG last-modified time",
                         "GPS coordinates"):
            self.assertIn(expected, text)
        self.assertIn("detected_user_path", [f["key"] for f in self.result["fields"]])

    def test_remove_identity_keeps_rest_and_idat(self):
        out = sanitise(self.data, "shot.png", ["identity"])
        after = extract_metadata(out["data"], "shot.png")
        self.assertEqual(by_category(after, "identity"), [])
        self.assertIn("PNG Software", labels(after))
        idat = zlib.compress(b"\x00\xff\x00\x00")
        self.assertIn(idat, out["data"])  # image data untouched

    def test_remove_time_and_location(self):
        out = sanitise(self.data, "shot.png", ["time", "location"])
        self.assertTrue(out["verification"]["verified"], out["verification"])
        after = extract_metadata(out["data"], "shot.png")
        self.assertEqual(by_category(after, "time"), [])
        self.assertEqual(by_category(after, "location"), [])
        self.assertIn("PNG Author", labels(after))


class TestPdf(unittest.TestCase):
    def setUp(self):
        self.data = sample_pdf()
        self.result = extract_metadata(self.data, "report.pdf")

    def test_extract(self):
        self.assertEqual(self.result["format"], "pdf")
        values = {f["label"]: f["value"] for f in self.result["fields"]}
        self.assertEqual(values["PDF Author"], "Nikhil Kumar Jha")
        self.assertEqual(values["PDF Company"], "Example Corp")
        self.assertIn("PDF Creation date", values)
        self.assertIn("XMP creator", values)

    def test_sanitise_preserves_length(self):
        out = sanitise(self.data, "report.pdf", ["identity", "organisation"])
        self.assertEqual(len(out["data"]), len(self.data))  # xref-safe
        self.assertTrue(out["verification"]["verified"], out["verification"])
        after = extract_metadata(out["data"], "report.pdf")
        values = {f["label"]: f["value"] for f in after["fields"]}
        self.assertNotIn("PDF Author", values)
        self.assertNotIn("XMP creator", values)
        self.assertEqual(values["PDF Title"], "Quarterly Report")  # kept
        self.assertTrue(out["data"].startswith(b"%PDF-"))


class TestOoxml(unittest.TestCase):
    def setUp(self):
        self.data = sample_docx()
        self.result = extract_metadata(self.data, "plan.docx")

    def test_extract(self):
        self.assertEqual(self.result["format"], "ooxml-docx")
        values = {f["label"]: f["value"] for f in self.result["fields"]}
        self.assertEqual(values["Creator / author"], "Nikhil Kumar Jha")
        self.assertEqual(values["Last modified by"], "Priya Sharma")
        self.assertEqual(values["Company"], "Example Corp")
        self.assertEqual(values["Manager"], "Rahul Verma")
        self.assertIn("detected_email", [f["key"] for f in self.result["fields"]])

    def test_selective_sanitise(self):
        out = sanitise(self.data, "plan.docx", ["identity", "organisation"])
        self.assertTrue(out["verification"]["verified"], out["verification"])
        after = extract_metadata(out["data"], "plan.docx")
        self.assertEqual(by_category(after, "identity"), [])
        self.assertEqual(by_category(after, "organisation"), [])
        values = {f["label"]: f["value"] for f in after["fields"]}
        self.assertEqual(values["Title"], "Secret Plan")       # content kept
        self.assertEqual(values["Template"], "Normal.dotm")    # software kept
        with zipfile.ZipFile(io.BytesIO(out["data"])) as z:
            self.assertEqual(z.read("word/document.xml"),
                             b"<w:document><w:body>DOCUMENT-BODY-MARKER</w:body></w:document>")

    def test_xlsx_pptx_detection(self):
        for part, fmt in (("xl/workbook.xml", "ooxml-xlsx"),
                          ("ppt/presentation.xml", "ooxml-pptx")):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr(part, b"<x/>")
                z.writestr("docProps/core.xml",
                           b'<cp:coreProperties xmlns:cp="urn:x" '
                           b'xmlns:dc="urn:y"><dc:creator>A B</dc:creator>'
                           b'</cp:coreProperties>')
            self.assertEqual(detect_format(buf.getvalue(), "f.bin"), fmt)
            result = extract_metadata(buf.getvalue(), "f.bin")
            self.assertIn("Creator / author", labels(result))


class TestMp3(unittest.TestCase):
    def setUp(self):
        self.data = sample_mp3()
        self.result = extract_metadata(self.data, "song.mp3")

    def test_extract(self):
        self.assertEqual(self.result["format"], "mp3")
        values = {f["label"]: f["value"] for f in self.result["fields"]}
        self.assertEqual(values["Artist"], "Nikhil Kumar Jha")
        self.assertEqual(values["Title"], "Midnight Drive")
        self.assertEqual(values["Publisher"], "Example Records")
        self.assertIn("Artist (ID3v1)", values)

    def test_remove_identity_keeps_title_and_audio(self):
        out = sanitise(self.data, "song.mp3", ["identity"])
        self.assertTrue(out["verification"]["verified"], out["verification"])
        after = extract_metadata(out["data"], "song.mp3")
        self.assertEqual(by_category(after, "identity"), [])
        self.assertIn("Title", labels(after))
        self.assertIn(AUDIO, out["data"])
        self.assertFalse(out["data"].endswith(b"TAG" + b"\x00" * 125))
        self.assertNotIn(b"TAGMidnight", out["data"])  # ID3v1 dropped

    def test_remove_content_keeps_artist(self):
        out = sanitise(self.data, "song.mp3", ["content"])
        after = extract_metadata(out["data"], "song.mp3")
        self.assertEqual(by_category(after, "content"), [])
        self.assertIn("Artist", labels(after))


class TestGeneral(unittest.TestCase):
    def test_unknown_format(self):
        result = extract_metadata(b"hello world", "notes.bin")
        self.assertEqual(result["format"], "unknown")
        self.assertEqual(result["fields"], [])
        self.assertEqual(result["risk"]["level"], "minimal")
        out = sanitise(b"hello world", "notes.bin", ["identity"])
        self.assertEqual(out["data"], b"hello world")

    def test_verify_helper_catches_residual(self):
        # Uncleaned file must fail verification for its present categories.
        v = verify_sanitised(sample_jpeg(), "photo.jpg", ["location"])
        self.assertFalse(v["verified"])
        self.assertTrue(v["residual_fields"])

    def test_cli_end_to_end(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "photo.jpg")
            clean = os.path.join(tmp, "clean.jpg")
            report = os.path.join(tmp, "report.md")
            with open(src, "wb") as fh:
                fh.write(sample_jpeg())
            proc = subprocess.run(
                [sys.executable, "-m", "backend.cli", src,
                 "--remove", "location,identity",
                 "--out", clean, "--report", report],
                capture_output=True, text=True, cwd=root)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Privacy risk", proc.stdout)
            self.assertIn("GPS coordinates", proc.stdout)
            self.assertIn("Verification: Verified", proc.stdout)
            with open(clean, "rb") as fh:
                after = extract_metadata(fh.read(), "clean.jpg")
            self.assertEqual(by_category(after, "location"), [])
            self.assertEqual(by_category(after, "identity"), [])
            with open(report) as fh:
                self.assertIn("MetaScrub report", fh.read())
            proc = subprocess.run(
                [sys.executable, "-m", "backend.cli", src, "--json"],
                capture_output=True, text=True, cwd=root)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["extract"]["format"], "jpeg")


class TestApi(unittest.TestCase):
    def test_fastapi_endpoints(self):
        try:
            from fastapi.testclient import TestClient
            from backend.main import app
        except ImportError:
            self.skipTest("fastapi not installed")
        import base64
        client = TestClient(app)
        self.assertEqual(client.get("/health").json()["status"], "ok")
        body = {"filename": "photo.jpg",
                "content_base64": base64.b64encode(sample_jpeg()).decode()}
        r = client.post("/extract", json=body)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["format"], "jpeg")
        r = client.post("/sanitise", json={**body,
                                           "remove_categories": ["location"]})
        self.assertEqual(r.status_code, 200)
        payload = r.json()
        self.assertTrue(payload["verification"]["verified"])
        clean = base64.b64decode(payload["content_base64"])
        after = extract_metadata(clean, "photo.jpg")
        self.assertEqual(by_category(after, "location"), [])
        r = client.post("/extract", json={"filename": "x.jpg",
                                          "content_base64": "!!!"})
        self.assertEqual(r.status_code, 400)


if __name__ == "__main__":
    unittest.main()
