"""MetaScrub engine: metadata extraction, privacy-risk assessment and
selective sanitisation for JPEG, PNG, PDF, OOXML (docx/xlsx/pptx) and MP3.

Pure standard library. If ExifTool happens to be installed it is used as an
optional enrichment source (extra fields merged, de-duplicated); it is never
required and the built-in parsers always run.

Public API:
    extract_metadata(data: bytes, filename: str) -> dict
    sanitise(data: bytes, filename: str, remove_categories: list[str]) -> dict
    verify_sanitised(clean: bytes, filename: str, remove_categories) -> dict
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib
import xml.etree.ElementTree as ET

CATEGORIES = ["location", "identity", "device", "time",
              "organisation", "software", "content", "technical"]
SEVERITIES = ["critical", "high", "medium", "low", "info"]
_SEV_WEIGHT = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}

_CATEGORY_EXPLANATION = {
    "location": "Reveals where the file (or its subject) was physically located.",
    "identity": "Names or otherwise identifies a person connected with the file.",
    "device": "Identifies the hardware used; serial numbers can link files to one owner.",
    "time": "Reveals when the file was created or changed, building a timeline of activity.",
    "organisation": "Reveals the company or organisation behind the file.",
    "software": "Reveals the tools and versions used, useful for fingerprinting or targeting.",
    "content": "Embedded descriptive text that may not be visible in the file itself.",
    "technical": "Technical capture/file settings; low risk alone, useful for fingerprinting.",
}


# --------------------------------------------------------------------------
# Field helpers / classification
# --------------------------------------------------------------------------

def _field(key, label, value, category, severity, source, explanation=None):
    if category not in CATEGORIES:
        category = "technical"
    if severity not in SEVERITIES:
        severity = "info"
    value = "" if value is None else str(value).strip()
    return {
        "key": key, "label": label, "value": value[:500],
        "category": category, "severity": severity, "source": source,
        "explanation": explanation or _CATEGORY_EXPLANATION[category],
    }


def classify_name(name: str):
    """Return (category, severity) guessed from a metadata field name."""
    n = re.sub(r"[^a-z]", "", name.lower())
    rules = [
        (("gps", "latitude", "longitude", "geolocation", "location", "altitude",
          "coordinates"), ("location", "critical")),
        (("serial",), ("device", "high")),
        (("author", "artist", "creator", "lastmodifiedby", "modifiedby", "owner",
          "manager", "composer", "performer", "editor", "username", "email",
          "phone", "credit", "byline", "contact"), ("identity", "high")),
        (("copyright",), ("identity", "medium")),
        (("company", "organisation", "organization", "publisher", "department",
          "label", "employer", "institution"), ("organisation", "medium")),
        (("make", "model", "camera", "lens", "device", "body"), ("device", "medium")),
        (("date", "time", "created", "modified", "timestamp"), ("time", "medium")),
        (("software", "producer", "application", "creatortool", "template",
          "encoder", "tool", "version", "generator"), ("software", "low")),
        (("title", "subject", "keyword", "description", "comment", "album",
          "genre", "lyric", "caption", "headline", "category", "name"),
         ("content", "low")),
    ]
    for needles, result in rules:
        if any(k in n for k in needles):
            return result
    return ("technical", "info")


_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(
    r"(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)[\s.-]?|\d{3}[\s.-])\d{3}[\s.-]\d{4}\b"
    r"|\+\d{1,3}[\s.-]\d{4,5}[\s.-]\d{5,6}\b")
_PATH_RE = re.compile(
    r"[A-Za-z]:\\Users\\([^\\\s]+)|/(?:home|Users)/([^/\s]+)")


def _value_sensitive_categories(value) -> set:
    """Categories of sensitive patterns (email/phone/user path) in a value.
    Removing 'identity' must scrub these wherever they hide, even inside a
    field whose own category is e.g. content or software."""
    v = str(value or "")
    if _EMAIL_RE.search(v) or _PHONE_RE.search(v) or _PATH_RE.search(v):
        return {"identity"}
    return set()


def _scan_sensitive_values(fields):
    """Flag emails / phone numbers / user paths hiding inside field values."""
    extra, seen = [], {(f["key"], f["value"]) for f in fields}
    for f in fields:
        v = f["value"]
        for m in _EMAIL_RE.finditer(v):
            key = "detected_email"
            if (key, m.group(0)) not in seen:
                seen.add((key, m.group(0)))
                extra.append(_field(
                    key, "Email address (in " + f["label"] + ")", m.group(0),
                    "identity", "high", "Sensitive-pattern scan",
                    "An email address embedded in metadata directly identifies "
                    "and lets anyone contact the person behind the file."))
        for m in _PHONE_RE.finditer(v):
            key = "detected_phone"
            if (key, m.group(0)) not in seen:
                seen.add((key, m.group(0)))
                extra.append(_field(
                    key, "Phone number (in " + f["label"] + ")", m.group(0),
                    "identity", "critical", "Sensitive-pattern scan",
                    "A phone number embedded in metadata directly identifies "
                    "the person behind the file."))
        for m in _PATH_RE.finditer(v):
            user = m.group(1) or m.group(2)
            key = "detected_user_path"
            if (key, m.group(0)) not in seen:
                seen.add((key, m.group(0)))
                extra.append(_field(
                    key, "User file path (in " + f["label"] + ")", m.group(0),
                    "identity", "high", "Sensitive-pattern scan",
                    "A local file path leaks the account username ('%s') and "
                    "the folder layout of the author's machine." % user))
    return extra


def _dedupe(fields):
    out, seen = [], set()
    for f in fields:
        sig = (f["label"].lower(), f["value"].lower())
        if f["value"] and sig not in seen:
            seen.add(sig)
            out.append(f)
    return out


def _risk(fields):
    score = min(100, sum(_SEV_WEIGHT[f["severity"]] for f in fields))
    if score >= 60:
        level = "critical"
    elif score >= 40:
        level = "high"
    elif score >= 20:
        level = "medium"
    elif score > 0:
        level = "low"
    else:
        level = "minimal"
    cats = []
    for f in fields:
        if f["severity"] in ("critical", "high", "medium") and f["category"] not in cats:
            cats.append(f["category"])
    if not fields:
        summary = "No embedded metadata found; nothing to leak."
    elif cats:
        summary = ("Metadata exposes %s information. Sharing this file as-is "
                   "would hand that to anyone who receives it."
                   % ", ".join(cats))
    else:
        summary = "Only low-risk technical metadata found."
    return {"score": score, "level": level, "summary": summary}


# --------------------------------------------------------------------------
# Format detection
# --------------------------------------------------------------------------

def detect_format(data: bytes, filename: str = "") -> str:
    ext = os.path.splitext(filename or "")[1].lower().lstrip(".")
    if data[:2] == b"\xff\xd8":
        return "jpeg"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if data[:5] == b"%PDF-":
        return "pdf"
    if data[:3] == b"ID3" or (len(data) > 2 and data[0] == 0xFF
                              and data[1] & 0xE0 == 0xE0 and ext == "mp3"):
        return "mp3"
    if data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names = set(z.namelist())
            if "word/document.xml" in names:
                return "ooxml-docx"
            if "xl/workbook.xml" in names:
                return "ooxml-xlsx"
            if "ppt/presentation.xml" in names:
                return "ooxml-pptx"
            if any(n.startswith("docProps/") for n in names) and ext in (
                    "docx", "xlsx", "pptx"):
                return "ooxml-" + ext
        except Exception:
            pass
        return "unknown"
    if ext in ("jpg", "jpeg"):
        return "jpeg"
    if ext in ("png", "pdf", "mp3"):
        return ext
    if ext in ("docx", "xlsx", "pptx"):
        return "ooxml-" + ext
    return "unknown"


# --------------------------------------------------------------------------
# TIFF / EXIF (shared by JPEG APP1 and PNG eXIf)
# --------------------------------------------------------------------------

_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4,
               10: 8, 11: 4, 12: 8, 13: 4}

# tag -> (label, category, severity)
_IFD0_TAGS = {
    0x010E: ("Image description", "content", "medium"),
    0x010F: ("Camera make", "device", "medium"),
    0x0110: ("Camera model", "device", "medium"),
    0x0112: ("Orientation", "technical", "info"),
    0x011A: ("X resolution", "technical", "info"),
    0x011B: ("Y resolution", "technical", "info"),
    0x0128: ("Resolution unit", "technical", "info"),
    0x0131: ("Software", "software", "low"),
    0x0132: ("Date/time modified", "time", "medium"),
    0x013B: ("Artist", "identity", "high"),
    0x013C: ("Host computer", "device", "medium"),
    0x8298: ("Copyright", "identity", "medium"),
    0x9C9B: ("XP title", "content", "low"),
    0x9C9C: ("XP comment", "content", "medium"),
    0x9C9D: ("XP author", "identity", "high"),
    0x9C9E: ("XP keywords", "content", "low"),
    0x9C9F: ("XP subject", "content", "low"),
}
_EXIF_TAGS = {
    0x829A: ("Exposure time", "technical", "info"),
    0x829D: ("F-number", "technical", "info"),
    0x8827: ("ISO speed", "technical", "info"),
    0x9000: ("Exif version", "technical", "info"),
    0x9003: ("Date/time original", "time", "medium"),
    0x9004: ("Date/time digitised", "time", "medium"),
    0x9101: ("Components configuration", "technical", "info"),
    0x9201: ("Shutter speed", "technical", "info"),
    0x9202: ("Aperture", "technical", "info"),
    0x9204: ("Exposure bias", "technical", "info"),
    0x9209: ("Flash", "technical", "info"),
    0x920A: ("Focal length", "technical", "info"),
    0x927C: ("Maker note", "device", "medium"),
    0x9286: ("User comment", "content", "medium"),
    0xA000: ("FlashPix version", "technical", "info"),
    0xA001: ("Colour space", "technical", "info"),
    0xA002: ("Image width", "technical", "info"),
    0xA003: ("Image height", "technical", "info"),
    0xA217: ("Sensing method", "technical", "info"),
    0xA405: ("Focal length (35mm)", "technical", "info"),
    0xA430: ("Camera owner name", "identity", "high"),
    0xA431: ("Body serial number", "device", "high"),
    0xA432: ("Lens specification", "device", "low"),
    0xA433: ("Lens make", "device", "medium"),
    0xA434: ("Lens model", "device", "medium"),
    0xA435: ("Lens serial number", "device", "high"),
    0xA500: ("Gamma", "technical", "info"),
}
_GPS_TAGS = {
    5: ("GPS altitude reference", "location", "low"),
    6: ("GPS altitude", "location", "high"),
    7: ("GPS timestamp", "time", "medium"),
    11: ("GPS DOP", "technical", "info"),
    16: ("GPS image direction", "location", "medium"),
    23: ("GPS destination bearing", "location", "medium"),
    29: ("GPS date stamp", "time", "medium"),
}
_POINTER_TAGS = {0x8769, 0x8825, 0xA005}
_XP_TAGS = {0x9C9B, 0x9C9C, 0x9C9D, 0x9C9E, 0x9C9F}


def _tag_info(ifd, tag):
    table = {"ifd0": _IFD0_TAGS, "exif": _EXIF_TAGS, "gps": _GPS_TAGS}.get(ifd, {})
    if tag in table:
        return table[tag]
    if ifd == "gps":
        return ("GPS tag %d" % tag, "location", "medium")
    return ("EXIF tag 0x%04X" % tag, "technical", "info")


def _decode_tiff_value(typ, count, raw, endian):
    try:
        if typ == 2:  # ASCII
            return raw.split(b"\x00")[0].decode("utf-8", "replace").strip()
        if typ == 7:  # UNDEFINED
            txt = raw.split(b"\x00")[0]
            try:
                s = txt.decode("utf-8").strip()
                if s and all(c.isprintable() for c in s):
                    return s
            except UnicodeDecodeError:
                pass
            return raw.hex()[:64]
        fmt = {1: "B", 3: "H", 4: "I", 6: "b", 8: "h", 9: "i",
               11: "f", 12: "d", 13: "I"}.get(typ)
        if fmt:
            vals = struct.unpack(endian + fmt * count,
                                 raw[:struct.calcsize(fmt) * count])
            return vals[0] if count == 1 else list(vals)
        if typ in (5, 10):  # RATIONAL / SRATIONAL
            code = "I" if typ == 5 else "i"
            vals = []
            for i in range(count):
                num, den = struct.unpack_from(endian + code * 2, raw, i * 8)
                vals.append(num / den if den else 0.0)
            return vals[0] if count == 1 else vals
    except Exception:
        return raw.hex()[:64]
    return raw.hex()[:64]


def _parse_tiff(data, base=0):
    """Parse a TIFF block at data[base:]. Returns (entries, has_ifd1).

    Each entry: {ifd, tag, type, count, raw, value}. raw holds the exact
    value bytes so the block can be rebuilt losslessly for kept tags.
    """
    entries = []
    if len(data) < base + 8:
        return entries, False
    bo = data[base:base + 2]
    if bo == b"II":
        endian = "<"
    elif bo == b"MM":
        endian = ">"
    else:
        return entries, False
    try:
        magic, ifd0_off = struct.unpack_from(endian + "HI", data, base + 2)
    except struct.error:
        return entries, False
    if magic != 42:
        return entries, False

    has_ifd1 = False
    visited = set()

    def read_ifd(offset, ifd_name):
        nonlocal has_ifd1
        pos = base + offset
        if offset in visited or pos + 2 > len(data):
            return
        visited.add(offset)
        (count,) = struct.unpack_from(endian + "H", data, pos)
        sub = []
        for i in range(count):
            epos = pos + 2 + i * 12
            if epos + 12 > len(data):
                break
            tag, typ, cnt = struct.unpack_from(endian + "HHI", data, epos)
            size = _TYPE_SIZES.get(typ, 1) * cnt
            if size <= 4:
                raw = data[epos + 8:epos + 8 + size]
            else:
                (voff,) = struct.unpack_from(endian + "I", data, epos + 8)
                raw = data[base + voff:base + voff + size]
                if len(raw) < size:
                    raw = raw + b"\x00" * (size - len(raw))
            entry = {"ifd": ifd_name, "tag": tag, "type": typ, "count": cnt,
                     "raw": raw, "endian": endian,
                     "value": _decode_tiff_value(typ, cnt, raw, endian)}
            if tag in _XP_TAGS and isinstance(entry["value"], str):
                try:
                    entry["value"] = raw.decode("utf-16-le").strip("\x00").strip()
                except Exception:
                    pass
            entries.append(entry)
            if tag in _POINTER_TAGS:
                sub.append((tag, entry["value"]))
        next_pos = pos + 2 + count * 12
        if next_pos + 4 <= len(data):
            (nxt,) = struct.unpack_from(endian + "I", data, next_pos)
            if nxt and ifd_name == "ifd0":
                has_ifd1 = True
        for tag, val in sub:
            if isinstance(val, int) and val:
                name = {0x8769: "exif", 0x8825: "gps", 0xA005: "interop"}[tag]
                read_ifd(val, name)

    read_ifd(ifd0_off, "ifd0")
    return entries, has_ifd1


def _format_value(v):
    if isinstance(v, float):
        return ("%.6f" % v).rstrip("0").rstrip(".") or "0"
    if isinstance(v, list):
        return ", ".join(_format_value(x) for x in v)
    return str(v)


def _tiff_fields(entries, source):
    fields = []
    gps = {e["tag"]: e for e in entries if e["ifd"] == "gps"}
    # Combined decimal coordinates: the single most sensitive EXIF item.
    if 2 in gps and 4 in gps:
        def dms(entry):
            vals = entry["value"] if isinstance(entry["value"], list) else [entry["value"]]
            vals = (vals + [0, 0, 0])[:3]
            return vals[0] + vals[1] / 60.0 + vals[2] / 3600.0
        lat, lon = dms(gps[2]), dms(gps[4])
        if str(gps.get(1, {}).get("value", "N")).upper().startswith("S"):
            lat = -lat
        if str(gps.get(3, {}).get("value", "E")).upper().startswith("W"):
            lon = -lon
        fields.append(_field(
            "gps_coordinates", "GPS coordinates",
            "%.6f, %.6f" % (lat, lon), "location", "critical", source,
            "Exact latitude and longitude where the photo was taken. Precise "
            "enough to identify a home, office or routine."))
    for e in entries:
        if e["tag"] in _POINTER_TAGS:
            continue
        if e["ifd"] == "gps" and e["tag"] in (0, 1, 2, 3, 4):
            continue  # folded into gps_coordinates above
        if e["ifd"] == "interop":
            continue
        label, category, severity = _tag_info(e["ifd"], e["tag"])
        value = _format_value(e["value"])
        if not value or value == "0" and severity == "info":
            if not value:
                continue
        key = re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")
        fields.append(_field(key, label, value, category, severity, source))
    return fields


def _build_tiff(entries):
    """Rebuild a little-endian TIFF block from kept entries (raw values)."""
    by_ifd = {"ifd0": [], "exif": [], "gps": []}
    for e in entries:
        if e["tag"] in _POINTER_TAGS or e["ifd"] not in by_ifd:
            continue
        by_ifd[e["ifd"]].append(e)
    for k in by_ifd:
        by_ifd[k].sort(key=lambda e: e["tag"])
    if not any(by_ifd.values()):
        return None

    def ifd_size(items, extra):
        return 2 + 12 * (len(items) + extra) + 4

    n_pointers = (1 if by_ifd["exif"] else 0) + (1 if by_ifd["gps"] else 0)
    off_ifd0 = 8
    off_exif = off_ifd0 + ifd_size(by_ifd["ifd0"], n_pointers)
    off_gps = off_exif + (ifd_size(by_ifd["exif"], 0) if by_ifd["exif"] else 0)
    data_off = off_gps + (ifd_size(by_ifd["gps"], 0) if by_ifd["gps"] else 0)

    external = bytearray()
    # Values were read with the source byte order; if it was big-endian the
    # raw bytes must be byte-swapped per element. Entries carry 'endian'
    # when the caller knows it; default little-endian (raw already LE).
    def raw_le(e):
        raw = e["raw"]
        if e.get("endian") == ">":
            size = _TYPE_SIZES.get(e["type"], 1)
            if e["type"] in (5, 10):
                size = 4
            if size > 1:
                raw = b"".join(raw[i:i + size][::-1]
                               for i in range(0, len(raw) - size + 1, size))
        return raw

    def write_ifd(items, pointers):
        nonlocal external
        all_items = sorted(items, key=lambda e: e["tag"])
        out = bytearray(struct.pack("<H", len(all_items) + len(pointers)))
        rows = [(e["tag"], e) for e in all_items] + \
               [(tag, None) for tag, _ in pointers]
        ptr_map = dict(pointers)
        for tag, e in sorted(rows, key=lambda r: r[0]):
            if e is None:
                out += struct.pack("<HHI", tag, 4, 1)
                out += struct.pack("<I", ptr_map[tag])
                continue
            raw = raw_le(e)
            out += struct.pack("<HHI", e["tag"], e["type"], e["count"])
            if len(raw) <= 4:
                out += raw + b"\x00" * (4 - len(raw))
            else:
                if len(external) % 2:
                    external += b"\x00"
                out += struct.pack("<I", data_off + len(external))
                external += raw
        out += struct.pack("<I", 0)
        return bytes(out)

    pointers = []
    if by_ifd["exif"]:
        pointers.append((0x8769, off_exif))
    if by_ifd["gps"]:
        pointers.append((0x8825, off_gps))
    # External data offsets depend only on data_off, computed above, so the
    # IFDs can be written in order while `external` accumulates.
    body = write_ifd(by_ifd["ifd0"], pointers)
    if by_ifd["exif"]:
        body += write_ifd(by_ifd["exif"], [])
    if by_ifd["gps"]:
        body += write_ifd(by_ifd["gps"], [])
    return b"II*\x00" + struct.pack("<I", off_ifd0) + body + bytes(external)


def _entry_category(e):
    if e["ifd"] == "gps" and e["tag"] in (0, 1, 2, 3, 4):
        return "location"
    return _tag_info(e["ifd"], e["tag"])[1]


# --------------------------------------------------------------------------
# XMP (JPEG APP1 / PDF metadata stream)
# --------------------------------------------------------------------------

_XMP_KNOWN = [
    ("creator", "XMP creator", "identity", "high"),
    ("credit", "XMP credit", "identity", "high"),
    ("rights", "XMP rights", "identity", "medium"),
    ("title", "XMP title", "content", "low"),
    ("description", "XMP description", "content", "medium"),
    ("subject", "XMP subject/keywords", "content", "low"),
    ("headline", "XMP headline", "content", "low"),
    ("instructions", "XMP instructions", "content", "medium"),
    ("creatortool", "XMP creator tool", "software", "low"),
    ("producer", "XMP producer", "software", "low"),
    ("createdate", "XMP create date", "time", "medium"),
    ("modifydate", "XMP modify date", "time", "medium"),
    ("metadatadate", "XMP metadata date", "time", "medium"),
    ("make", "XMP camera make", "device", "medium"),
    ("model", "XMP camera model", "device", "medium"),
    ("serialnumber", "XMP serial number", "device", "high"),
    ("gpslatitude", "XMP GPS latitude", "location", "critical"),
    ("gpslongitude", "XMP GPS longitude", "location", "critical"),
    ("city", "XMP city", "location", "high"),
    ("state", "XMP state/region", "location", "medium"),
    ("country", "XMP country", "location", "medium"),
    ("location", "XMP location", "location", "high"),
    ("company", "XMP company", "organisation", "medium"),
    ("organisation", "XMP organisation", "organisation", "medium"),
    ("organization", "XMP organisation", "organisation", "medium"),
]


def _xmp_fields(text, source):
    fields, found = [], set()
    for local, label, category, severity in _XMP_KNOWN:
        values = []
        # attribute form: prefix:Local="value"
        values += re.findall(r':%s\s*=\s*"([^"]+)"' % local, text, re.I)
        values += re.findall(r":%s\s*=\s*'([^']+)'" % local, text, re.I)
        # element form, optionally wrapping rdf:Alt/Bag/Seq + rdf:li
        # (?!rdf:) keeps the <rdf:Description> container from matching the
        # dc:description field.
        for m in re.finditer(r'<(?!rdf:)[\w.-]+:%s[^>]*>(.*?)</(?!rdf:)[\w.-]+:%s\s*>'
                             % (local, local), text, re.I | re.S):
            inner = m.group(1)
            lis = re.findall(r'<rdf:li[^>]*>(.*?)</rdf:li>', inner, re.I | re.S)
            if lis:
                values += lis
            else:
                values.append(re.sub(r"<[^>]+>", "", inner))
        for v in values:
            v = re.sub(r"\s+", " ", v).strip()
            if v and (local, v.lower()) not in found:
                found.add((local, v.lower()))
                fields.append(_field("xmp_" + local, label, v, category,
                                     severity, source))
    if not fields and "xmpmeta" in text.lower():
        fields.append(_field(
            "xmp_packet", "XMP metadata packet", "present (%d bytes)" % len(text),
            "content", "medium", source,
            "An XMP packet is embedded; it commonly carries creator, "
            "copyright, editing history and location details."))
    return fields


# --------------------------------------------------------------------------
# JPEG
# --------------------------------------------------------------------------

def _jpeg_segments(data):
    """Yield (marker, start, end, payload_start, payload_end). The final
    SOS segment runs to EOF so scan data is never touched."""
    segs = []
    pos = 2
    n = len(data)
    while pos + 4 <= n:
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        if marker == 0xDA:  # SOS: rest of file is scan data
            segs.append((marker, pos, n, pos + 2, n))
            return segs
        if marker == 0xD9:  # EOI
            segs.append((marker, pos, pos + 2, pos + 2, pos + 2))
            return segs
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:  # standalone
            segs.append((marker, pos, pos + 2, pos + 2, pos + 2))
            pos += 2
            continue
        (length,) = struct.unpack_from(">H", data, pos + 2)
        end = min(n, pos + 2 + length)
        segs.append((marker, pos, end, pos + 4, end))
        pos = end
    if pos < n:
        segs.append((0, pos, n, pos, n))
    return segs


_XMP_NS = b"http://ns.adobe.com/xap/1.0/\x00"
_EXIF_NS = b"Exif\x00\x00"


def _jpeg_extract(data):
    fields = []
    for marker, start, end, ps, pe in _jpeg_segments(data):
        payload = data[ps:pe]
        if marker == 0xE1 and payload.startswith(_EXIF_NS):
            entries, _ = _parse_tiff(payload, len(_EXIF_NS))
            fields += _tiff_fields(entries, "JPEG EXIF")
        elif marker == 0xE1 and payload.startswith(_XMP_NS):
            text = payload[len(_XMP_NS):].decode("utf-8", "replace")
            fields += _xmp_fields(text, "JPEG XMP")
        elif marker == 0xE1 and payload.startswith(
                b"http://ns.adobe.com/xmp/extension/\x00"):
            fields.append(_field(
                "xmp_extension", "Extended XMP packet", "present",
                "content", "medium", "JPEG XMP",
                "Extended XMP commonly carries editing history and creator details."))
        elif marker == 0xFE:  # COM
            text = payload.decode("utf-8", "replace").strip("\x00").strip()
            if text:
                fields.append(_field(
                    "jpeg_comment", "JPEG comment", text, "content", "medium",
                    "JPEG COM segment",
                    "A free-text comment embedded in the image file, invisible "
                    "when the image is viewed."))
        elif marker == 0xED:  # APP13 Photoshop IRB (IPTC often inside)
            fields.append(_field(
                "photoshop_irb", "Photoshop IRB / IPTC block",
                "present (%d bytes)" % len(payload), "content", "medium",
                "JPEG APP13",
                "Photoshop/IPTC blocks commonly carry caption, credit, "
                "copyright and location details."))
    return fields


def _jpeg_sanitise(data, remove, notes):
    strip_xmp = bool(remove & {"identity", "content", "organisation"})
    out = bytearray(data[:2])
    for marker, start, end, ps, pe in _jpeg_segments(data):
        payload = data[ps:pe]
        if marker == 0xE1 and payload.startswith(_EXIF_NS):
            entries, has_ifd1 = _parse_tiff(payload, len(_EXIF_NS))
            kept = [e for e in entries
                    if e["tag"] not in _POINTER_TAGS
                    and _entry_category(e) not in remove
                    and not (_value_sensitive_categories(
                        _format_value(e["value"])) & remove)]
            removed_any = len(kept) != len(
                [e for e in entries if e["tag"] not in _POINTER_TAGS])
            if not removed_any:
                out += data[start:end]  # untouched, thumbnail included
                continue
            tiff = _build_tiff(kept)
            if tiff is None:
                notes.append("JPEG EXIF block removed entirely.")
                continue
            new_payload = _EXIF_NS + tiff
            out += b"\xff\xe1" + struct.pack(">H", len(new_payload) + 2)
            out += new_payload
            if has_ifd1:
                notes.append("EXIF thumbnail (IFD1) dropped while rebuilding "
                             "the EXIF block.")
            continue
        if marker == 0xE1 and (payload.startswith(_XMP_NS) or payload.startswith(
                b"http://ns.adobe.com/xmp/extension/\x00")):
            if strip_xmp:
                notes.append("JPEG XMP packet removed.")
                continue
            out += data[start:end]
            continue
        if marker == 0xFE and strip_xmp:
            notes.append("JPEG comment segment removed.")
            continue
        if marker == 0xED and strip_xmp:
            notes.append("Photoshop IRB/IPTC block removed.")
            continue
        out += data[start:end]
    notes.append("JPEG scan (image) data copied byte-for-byte.")
    return bytes(out)


# --------------------------------------------------------------------------
# PNG
# --------------------------------------------------------------------------

_PNG_TEXT_MAP = {
    "author": ("identity", "high"), "creator": ("identity", "high"),
    "artist": ("identity", "high"), "copyright": ("identity", "medium"),
    "software": ("software", "low"), "creation time": ("time", "medium"),
    "creationtime": ("time", "medium"), "date": ("time", "medium"),
    "title": ("content", "low"), "description": ("content", "medium"),
    "comment": ("content", "medium"), "warning": ("content", "low"),
    "source": ("content", "low"), "disclaimer": ("content", "low"),
    "company": ("organisation", "medium"),
    "organisation": ("organisation", "medium"),
    "organization": ("organisation", "medium"),
    "location": ("location", "high"), "gps": ("location", "critical"),
    "make": ("device", "medium"), "model": ("device", "medium"),
    "camera": ("device", "medium"), "serial": ("device", "high"),
}


def _png_chunks(data):
    chunks = []
    pos = 8
    while pos + 8 <= len(data):
        (length,) = struct.unpack_from(">I", data, pos)
        ctype = data[pos + 4:pos + 8]
        end = min(len(data), pos + 8 + length + 4)
        chunks.append((ctype, pos, end, data[pos + 8:pos + 8 + length]))
        pos = end
        if ctype == b"IEND":
            break
    return chunks


def _png_text_value(ctype, payload):
    """Return (keyword, value) for tEXt/zTXt/iTXt, else None."""
    try:
        if ctype == b"tEXt":
            kw, _, val = payload.partition(b"\x00")
            return kw.decode("latin-1"), val.decode("latin-1", "replace")
        if ctype == b"zTXt":
            kw, _, rest = payload.partition(b"\x00")
            return (kw.decode("latin-1"),
                    zlib.decompress(rest[1:]).decode("latin-1", "replace"))
        if ctype == b"iTXt":
            kw, _, rest = payload.partition(b"\x00")
            if len(rest) < 2:
                return kw.decode("latin-1"), ""
            compressed = rest[0]
            rest = rest[2:]
            _lang, _, rest = rest.partition(b"\x00")
            _trans, _, val = rest.partition(b"\x00")
            if compressed:
                val = zlib.decompress(val)
            return kw.decode("latin-1"), val.decode("utf-8", "replace")
    except Exception:
        return None
    return None


def _png_chunk_category(ctype, payload):
    if ctype in (b"tEXt", b"zTXt", b"iTXt"):
        kv = _png_text_value(ctype, payload)
        if kv:
            return _PNG_TEXT_MAP.get(kv[0].strip().lower(),
                                     classify_name(kv[0]))[0]
        return "content"
    if ctype == b"tIME":
        return "time"
    return None


def _png_extract(data):
    fields = []
    for ctype, start, end, payload in _png_chunks(data):
        if ctype in (b"tEXt", b"zTXt", b"iTXt"):
            kv = _png_text_value(ctype, payload)
            if kv and kv[0].strip().lower() == "xml:com.adobe.xmp" and kv[1].strip():
                fields += _xmp_fields(kv[1], "PNG XMP")
            elif kv and kv[1].strip():
                category, severity = _PNG_TEXT_MAP.get(
                    kv[0].strip().lower(), classify_name(kv[0]))
                key = "png_" + re.sub(r"[^a-z0-9]+", "_",
                                      kv[0].lower()).strip("_")
                fields.append(_field(key, "PNG " + kv[0], kv[1].strip(),
                                     category, severity,
                                     "PNG " + ctype.decode()))
        elif ctype == b"eXIf":
            entries, _ = _parse_tiff(payload, 0)
            fields += _tiff_fields(entries, "PNG eXIf")
        elif ctype == b"tIME" and len(payload) >= 7:
            year, mo, day, hh, mm, ss = struct.unpack(">HBBBBB", payload[:7])
            fields.append(_field(
                "png_time", "PNG last-modified time",
                "%04d-%02d-%02d %02d:%02d:%02d UTC" % (year, mo, day, hh, mm, ss),
                "time", "medium", "PNG tIME chunk"))
        elif ctype == b"iTXt":
            pass
    return fields


def _png_sanitise(data, remove, notes):
    out = bytearray(data[:8])
    for ctype, start, end, payload in _png_chunks(data):
        if ctype == b"eXIf":
            entries, _ = _parse_tiff(payload, 0)
            kept = [e for e in entries
                    if e["tag"] not in _POINTER_TAGS
                    and _entry_category(e) not in remove
                    and not (_value_sensitive_categories(
                        _format_value(e["value"])) & remove)]
            total = len([e for e in entries if e["tag"] not in _POINTER_TAGS])
            if len(kept) == total:
                out += data[start:end]
                continue
            tiff = _build_tiff(kept)
            if tiff is None:
                notes.append("PNG eXIf chunk removed entirely.")
                continue
            out += struct.pack(">I", len(tiff)) + b"eXIf" + tiff
            out += struct.pack(">I", zlib.crc32(b"eXIf" + tiff) & 0xFFFFFFFF)
            continue
        category = _png_chunk_category(ctype, payload)
        # The XMP iTXt chunk is dropped with identity/content/organisation.
        kv = _png_text_value(ctype, payload) if ctype in (
            b"tEXt", b"zTXt", b"iTXt") else None
        if kv and kv[0].strip().lower() == "xml:com.adobe.xmp" and \
                remove & {"identity", "content", "organisation"}:
            notes.append("PNG XMP chunk removed.")
            continue
        if category is not None and (category in remove or
                (kv and _value_sensitive_categories(kv[1]) & remove)):
            notes.append("PNG %s chunk removed." % ctype.decode())
            continue
        out += data[start:end]
    notes.append("PNG image chunks (IDAT etc.) copied byte-for-byte.")
    return bytes(out)


# --------------------------------------------------------------------------
# PDF
# --------------------------------------------------------------------------

_PDF_INFO = {
    "Title": ("Title", "content", "low"),
    "Author": ("Author", "identity", "high"),
    "Creator": ("Creator application", "software", "low"),
    "Producer": ("Producer", "software", "low"),
    "Subject": ("Subject", "content", "low"),
    "Keywords": ("Keywords", "content", "low"),
    "CreationDate": ("Creation date", "time", "medium"),
    "ModDate": ("Modification date", "time", "medium"),
    "Company": ("Company", "organisation", "medium"),
    "Trapped": ("Trapped", "technical", "info"),
}
_PDF_INFO_RE = re.compile(
    rb"/(Title|Author|Creator|Producer|Subject|Keywords|CreationDate|"
    rb"ModDate|Company)\s*(\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\s]*>)")


def _pdf_decode_string(token: bytes) -> str:
    if token.startswith(b"<"):
        hexs = re.sub(rb"\s", b"", token[1:-1])
        if len(hexs) % 2:
            hexs += b"0"
        try:
            raw = bytes.fromhex(hexs.decode("ascii"))
        except Exception:
            return ""
    else:
        raw = token[1:-1]
        out, i = bytearray(), 0
        while i < len(raw):
            c = raw[i]
            if c == 0x5C and i + 1 < len(raw):  # backslash escape
                nxt = raw[i + 1:i + 2]
                mapping = {b"n": b"\n", b"r": b"\r", b"t": b"\t",
                           b"(": b"(", b")": b")", b"\\": b"\\"}
                if nxt in mapping:
                    out += mapping[nxt]
                    i += 2
                elif nxt.isdigit():
                    j = i + 1
                    oct_digits = b""
                    while j < len(raw) and len(oct_digits) < 3 and \
                            raw[j:j + 1].isdigit():
                        oct_digits += raw[j:j + 1]
                        j += 1
                    out.append(int(oct_digits, 8) & 0xFF)
                    i = j
                else:
                    out += nxt
                    i += 2
            else:
                out.append(c)
                i += 1
        raw = bytes(out)
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", "replace").strip("\x00").strip()
    return raw.decode("latin-1", "replace").strip("\x00").strip()


def _pdf_xmp_spans(data):
    """Byte spans of stream bodies that contain an XMP packet."""
    spans = []
    for m in re.finditer(rb"stream\r?\n", data):
        start = m.end()
        end = data.find(b"endstream", start)
        if end == -1:
            continue
        body = data[start:end]
        if b"xmpmeta" in body.lower() or b"<rdf:RDF" in body:
            spans.append((start, end))
    return spans


def _pdf_extract(data):
    fields, seen = [], set()
    for m in _PDF_INFO_RE.finditer(data):
        name = m.group(1).decode()
        value = _pdf_decode_string(m.group(2))
        if not value or (name, value) in seen:
            continue
        seen.add((name, value))
        label, category, severity = _PDF_INFO[name]
        fields.append(_field("pdf_" + name.lower(), "PDF " + label, value,
                             category, severity, "PDF Info dictionary"))
    for start, end in _pdf_xmp_spans(data):
        text = data[start:end].decode("utf-8", "replace")
        fields += _xmp_fields(text, "PDF XMP metadata")
    return fields


def _pdf_sanitise(data, remove, notes):
    buf = bytearray(data)

    def blank(start, end):
        for i in range(start, end):
            if buf[i] not in (0x0A, 0x0D):
                buf[i] = 0x20

    changed = 0
    for m in _PDF_INFO_RE.finditer(data):
        name = m.group(1).decode()
        if _PDF_INFO[name][1] in remove or \
                _value_sensitive_categories(_pdf_decode_string(m.group(2))) & remove:
            token = m.group(2)
            blank(m.start(2) + 1, m.end(2) - 1)  # keep () / <> delimiters
            changed += 1
    if changed:
        notes.append("Blanked %d PDF Info value(s) in place; byte length and "
                     "xref offsets preserved." % changed)
    if remove & {"identity", "organisation", "content"}:
        for start, end in _pdf_xmp_spans(data):
            blank(start, end)
            notes.append("PDF XMP metadata stream blanked in place "
                         "(length preserved).")
    if len(buf) != len(data):  # invariant guard
        raise AssertionError("PDF sanitisation changed byte length")
    return bytes(buf)


# --------------------------------------------------------------------------
# OOXML (docx / xlsx / pptx)
# --------------------------------------------------------------------------

_OOXML_MAP = {
    # docProps/core.xml
    "title": ("Title", "content", "low"),
    "subject": ("Subject", "content", "low"),
    "creator": ("Creator / author", "identity", "high"),
    "keywords": ("Keywords", "content", "low"),
    "description": ("Description", "content", "medium"),
    "lastmodifiedby": ("Last modified by", "identity", "high"),
    "revision": ("Revision number", "technical", "info"),
    "created": ("Created", "time", "medium"),
    "modified": ("Modified", "time", "medium"),
    "lastprinted": ("Last printed", "time", "medium"),
    "category": ("Category", "content", "low"),
    "version": ("Version", "technical", "info"),
    "identifier": ("Identifier", "technical", "low"),
    "language": ("Language", "technical", "info"),
    "contentstatus": ("Content status", "content", "low"),
    # docProps/app.xml
    "application": ("Application", "software", "low"),
    "appversion": ("Application version", "software", "low"),
    "company": ("Company", "organisation", "medium"),
    "manager": ("Manager", "identity", "high"),
    "template": ("Template", "software", "medium"),
    "totaltime": ("Total editing time (minutes)", "time", "low"),
    "hyperlinkbase": ("Hyperlink base", "content", "medium"),
    "pages": ("Page count", "technical", "info"),
    "words": ("Word count", "technical", "info"),
    "characters": ("Character count", "technical", "info"),
    "paragraphs": ("Paragraph count", "technical", "info"),
    "lines": ("Line count", "technical", "info"),
    "slides": ("Slide count", "technical", "info"),
    "notes": ("Notes count", "technical", "info"),
    "hiddenslides": ("Hidden slides", "technical", "info"),
    "presentationformat": ("Presentation format", "technical", "info"),
    "sharedoc": ("Shared document", "technical", "info"),
    "linksupodate": ("Links up to date", "technical", "info"),
    "scalecrop": ("Scale crop", "technical", "info"),
}
_OOXML_PROP_PARTS = ("docProps/core.xml", "docProps/app.xml",
                     "docProps/custom.xml")


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _ooxml_part_fields(part, raw):
    fields = []
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return fields
    source = "OOXML " + part
    for el in root.iter():
        name = _local(el.tag)
        if part == "docProps/custom.xml" and name == "property":
            prop = el.get("name", "custom property")
            value = "".join(el.itertext()).strip()
            if value:
                category, severity = classify_name(prop)
                fields.append(_field(
                    "custom_" + re.sub(r"[^a-z0-9]+", "_", prop.lower()).strip("_"),
                    "Custom property: " + prop, value, category, severity, source))
            continue
        if len(el):  # container element, leaves carry the values
            continue
        value = (el.text or "").strip()
        if not value:
            continue
        info = _OOXML_MAP.get(name.lower())
        if info is None:
            category, severity = classify_name(name)
            info = (name, category, severity)
        label, category, severity = info
        fields.append(_field("ooxml_" + name.lower(), label, value,
                             category, severity, source))
    return fields


def _ooxml_extract(data):
    fields = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = z.namelist()
            for part in _OOXML_PROP_PARTS:
                if part in names:
                    fields += _ooxml_part_fields(part, z.read(part))
            if "docProps/thumbnail.jpeg" in names:
                fields.append(_field(
                    "ooxml_thumbnail", "Document thumbnail preview", "present",
                    "content", "medium", "OOXML docProps/thumbnail.jpeg",
                    "A preview image of the first page travels with the file, "
                    "even if the document body is later emptied."))
    except zipfile.BadZipFile:
        pass
    return fields


def _ooxml_blank_part(part, raw, remove):
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return raw, False
    changed = False
    for el in root.iter():
        name = _local(el.tag)
        if part == "docProps/custom.xml" and name == "property":
            category, _ = classify_name(el.get("name", ""))
            if category in remove or _value_sensitive_categories(
                    "".join(el.itertext())) & remove:
                for child in el.iter():
                    if child.text and child.text.strip():
                        child.text = ""
                        changed = True
            continue
        if len(el) or not (el.text and el.text.strip()):
            continue
        info = _OOXML_MAP.get(name.lower())
        category = info[1] if info else classify_name(name)[0]
        if category in remove or _value_sensitive_categories(el.text) & remove:
            el.text = ""
            changed = True
    if not changed:
        return raw, False
    return ET.tostring(root, encoding="UTF-8", xml_declaration=True), True


def _ooxml_sanitise(data, remove, notes):
    src = zipfile.ZipFile(io.BytesIO(data))
    buf = io.BytesIO()
    drop_thumb = bool(remove & {"content", "identity"})
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as dst:
        for item in src.infolist():
            raw = src.read(item.filename)
            if item.filename == "docProps/thumbnail.jpeg" and drop_thumb:
                notes.append("Document thumbnail preview removed.")
                continue
            if item.filename in _OOXML_PROP_PARTS:
                raw, changed = _ooxml_blank_part(item.filename, raw, remove)
                if changed:
                    notes.append("Blanked selected values in %s."
                                 % item.filename)
            info = zipfile.ZipInfo(item.filename, date_time=item.date_time)
            info.compress_type = item.compress_type
            info.external_attr = item.external_attr
            info.create_system = item.create_system
            dst.writestr(info, raw)
    notes.append("All non-property parts copied byte-for-byte.")
    return buf.getvalue()


# --------------------------------------------------------------------------
# MP3 (ID3v2 + ID3v1)
# --------------------------------------------------------------------------

_ID3_MAP = {
    "TIT2": ("Title", "content", "low"), "TIT1": ("Grouping", "content", "low"),
    "TIT3": ("Subtitle", "content", "low"),
    "TPE1": ("Artist", "identity", "high"),
    "TPE2": ("Album artist / band", "identity", "medium"),
    "TPE3": ("Conductor", "identity", "medium"),
    "TPE4": ("Remixer", "identity", "medium"),
    "TCOM": ("Composer", "identity", "high"),
    "TEXT": ("Lyricist", "identity", "high"),
    "TALB": ("Album", "content", "low"),
    "TYER": ("Year", "time", "medium"), "TDAT": ("Date", "time", "medium"),
    "TDRC": ("Recording date", "time", "medium"),
    "TDOR": ("Original release date", "time", "medium"),
    "TCON": ("Genre", "content", "low"),
    "TCOP": ("Copyright", "identity", "medium"),
    "TPUB": ("Publisher", "organisation", "medium"),
    "TENC": ("Encoded by", "identity", "high"),
    "TSSE": ("Encoder software", "software", "low"),
    "TPE": ("Artist", "identity", "high"),
    "COMM": ("Comment", "content", "medium"),
    "USLT": ("Lyrics", "content", "medium"),
    "APIC": ("Embedded picture", "content", "medium"),
    "PRIV": ("Private frame (owner)", "identity", "high"),
    "WXXX": ("User URL", "content", "medium"),
    "TRCK": ("Track number", "technical", "info"),
    "TPOS": ("Disc number", "technical", "info"),
    "TBPM": ("BPM", "technical", "info"),
    "TKEY": ("Musical key", "technical", "info"),
}
_ID3_V22 = {"TT2": "TIT2", "TP1": "TPE1", "TAL": "TALB", "TYE": "TYER",
            "COM": "COMM", "TCM": "TCOM", "TCO": "TCON", "TPB": "TPUB"}


def _id3_frames(data):
    """Return (frames, tag_end, version). frames: [{id, raw_frame, payload}]."""
    if data[:3] != b"ID3" or len(data) < 10:
        return [], 0, None
    major = data[3]
    size = ((data[6] & 0x7F) << 21) | ((data[7] & 0x7F) << 14) | \
           ((data[8] & 0x7F) << 7) | (data[9] & 0x7F)
    tag_end = 10 + size
    frames = []
    pos = 10
    while pos < tag_end:
        if major == 2:
            if pos + 6 > tag_end:
                break
            fid = data[pos:pos + 3].decode("latin-1")
            fsize = (data[pos + 3] << 16) | (data[pos + 4] << 8) | data[pos + 5]
            header = 6
        else:
            if pos + 10 > tag_end:
                break
            fid = data[pos:pos + 4].decode("latin-1")
            if major == 4:
                fsize = ((data[pos + 4] & 0x7F) << 21) | \
                        ((data[pos + 5] & 0x7F) << 14) | \
                        ((data[pos + 6] & 0x7F) << 7) | (data[pos + 7] & 0x7F)
            else:
                (fsize,) = struct.unpack_from(">I", data, pos + 4)
            header = 10
        if not fid.strip("\x00") or fsize <= 0 or pos + header + fsize > len(data):
            break
        frames.append({"id": _ID3_V22.get(fid, fid),
                       "raw_id": fid,
                       "raw_frame": data[pos:pos + header + fsize],
                       "payload": data[pos + header:pos + header + fsize]})
        pos += header + fsize
    return frames, tag_end, major


def _id3_text(payload):
    if not payload:
        return ""
    enc, body = payload[0], payload[1:]
    try:
        if enc == 0:
            return body.decode("latin-1", "replace").strip("\x00").strip()
        if enc == 1:
            return body.decode("utf-16", "replace").strip("\x00").strip()
        if enc == 2:
            return body.decode("utf-16-be", "replace").strip("\x00").strip()
        return body.decode("utf-8", "replace").strip("\x00").strip()
    except Exception:
        return ""


def _id3_frame_field(frame):
    fid, payload = frame["id"], frame["payload"]
    label, category, severity = _ID3_MAP.get(
        fid, (fid + " frame",) + classify_name(fid))
    if fid.startswith("T") and fid not in ("TXXX",):
        value = _id3_text(payload)
    elif fid == "TXXX":
        text = _id3_text(payload)
        desc, _, val = text.partition("\x00")
        label = "Custom text: " + (desc or "TXXX")
        category, severity = classify_name(desc)
        value = val or text
    elif fid in ("COMM", "USLT"):
        # encoding(1) + language(3) + descriptor + separator + text
        value = _id3_text(payload[:1] + payload[4:]) if len(payload) > 4 else ""
        parts = value.split("\x00")
        value = parts[-1] if parts else value
    elif fid == "PRIV":
        value = payload.split(b"\x00")[0].decode("latin-1", "replace")
    elif fid == "APIC":
        value = "present (%d bytes)" % len(payload)
    elif fid == "WXXX":
        value = _id3_text(payload)
    else:
        value = payload[:80].decode("latin-1", "replace").strip("\x00").strip()
    if not value:
        return None
    return _field("id3_" + fid.lower(), label, value, category, severity,
                  "MP3 ID3v2 " + fid)


def _mp3_extract(data):
    fields = []
    frames, _, _ = _id3_frames(data)
    for frame in frames:
        f = _id3_frame_field(frame)
        if f:
            fields.append(f)
    if len(data) >= 128 and data[-128:-125] == b"TAG":
        tag = data[-128:]
        def s(b):
            return b.decode("latin-1", "replace").strip("\x00").strip()
        v1 = [("Title (ID3v1)", s(tag[3:33]), "content", "low"),
              ("Artist (ID3v1)", s(tag[33:63]), "identity", "high"),
              ("Album (ID3v1)", s(tag[63:93]), "content", "low"),
              ("Year (ID3v1)", s(tag[93:97]), "time", "medium"),
              ("Comment (ID3v1)", s(tag[97:127]), "content", "medium")]
        for label, value, category, severity in v1:
            if value:
                fields.append(_field(
                    "id3v1_" + label.split()[0].lower(), label, value,
                    category, severity, "MP3 ID3v1"))
    return fields


def _mp3_sanitise(data, remove, notes):
    frames, tag_end, major = _id3_frames(data)
    body = data[tag_end:]
    kept = []
    for frame in frames:
        f = _id3_frame_field(frame)
        category = f["category"] if f else classify_name(frame["id"])[0]
        if category in remove or (f and _value_sensitive_categories(f["value"]) & remove):
            notes.append("Removed ID3v2 frame %s (%s)."
                         % (frame["raw_id"], category))
        else:
            kept.append(frame)
    if kept:
        payload = b"".join(fr["raw_frame"] for fr in kept)
        size = len(payload)
        syncsafe = bytes([(size >> 21) & 0x7F, (size >> 14) & 0x7F,
                          (size >> 7) & 0x7F, size & 0x7F])
        header = b"ID3" + bytes([major or 3, 0, 0]) + syncsafe
        out = header + payload + body
    else:
        if frames:
            notes.append("ID3v2 tag removed entirely.")
        out = body
    if remove & {"identity", "content"} and len(out) >= 128 and \
            out[-128:-125] == b"TAG":
        out = out[:-128]
        notes.append("ID3v1 tag removed.")
    notes.append("Audio frames copied byte-for-byte.")
    return out


# --------------------------------------------------------------------------
# Optional ExifTool enrichment
# --------------------------------------------------------------------------

def _exiftool_fields(data, filename, existing):
    """Extra fields from ExifTool if installed; [] otherwise. Never raises."""
    exe = shutil.which("exiftool")
    if not exe:
        return [], False
    suffix = os.path.splitext(filename or "")[1] or ".bin"
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as fh:
            fh.write(data)
            tmp = fh.name
        proc = subprocess.run([exe, "-json", "-G", "-n", tmp],
                              capture_output=True, text=True, timeout=20)
        if proc.returncode != 0 or not proc.stdout.strip():
            return [], True
        records = json.loads(proc.stdout)
        if not records:
            return [], True
        seen = {(f["label"].lower(), f["value"].lower()) for f in existing}
        fields = []
        for key, value in records[0].items():
            group, _, tag = key.partition(":")
            if group in ("SourceFile", "ExifTool", "File", "System") or not tag:
                continue
            if isinstance(value, (list, tuple)):
                value = ", ".join(str(v) for v in value)
            value = str(value).strip()
            if not value or (tag.lower(), value.lower()) in seen:
                continue
            # Skip values the built-in parsers already reported under any label.
            if any(value.lower() == f["value"].lower() and len(value) > 3
                   for f in existing):
                continue
            category, severity = classify_name(tag)
            fields.append(_field(
                "exiftool_" + re.sub(r"[^a-z0-9]+", "_", tag.lower()).strip("_"),
                tag, value, category, severity, "ExifTool"))
        return fields, True
    except Exception:
        return [], True
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

_EXTRACTORS = {
    "jpeg": _jpeg_extract, "png": _png_extract, "pdf": _pdf_extract,
    "mp3": _mp3_extract,
}
_SANITISERS = {
    "jpeg": _jpeg_sanitise, "png": _png_sanitise, "pdf": _pdf_sanitise,
    "mp3": _mp3_sanitise,
}


def extract_metadata(data: bytes, filename: str) -> dict:
    fmt = detect_format(data, filename)
    if fmt.startswith("ooxml-"):
        fields = _ooxml_extract(data)
    elif fmt in _EXTRACTORS:
        fields = _EXTRACTORS[fmt](data)
    else:
        fields = []
    fields = _dedupe(fields)
    extra, exiftool_present = _exiftool_fields(data, filename, fields)
    if extra:
        fields = _dedupe(fields + extra)
    fields = fields + _scan_sensitive_values(fields)
    # Most severe first, then category, then label: stable report order.
    order = {s: i for i, s in enumerate(SEVERITIES)}
    fields.sort(key=lambda f: (order[f["severity"]],
                               CATEGORIES.index(f["category"]), f["label"]))
    return {
        "filename": filename,
        "format": fmt,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "fields": fields,
        "risk": _risk(fields),
        "sensitive_count": sum(1 for f in fields
                               if f["severity"] in ("critical", "high", "medium")),
        "engine": ("built-in parsers + ExifTool" if exiftool_present
                   else "built-in parsers (ExifTool not found)"),
    }


def verify_sanitised(clean: bytes, filename: str, remove_categories) -> dict:
    """Re-extract the cleaned file and confirm removed categories are gone."""
    remove = [c for c in (remove_categories or []) if c in CATEGORIES]
    after = extract_metadata(clean, filename)
    residual = [f for f in after["fields"] if f["category"] in remove]
    return {
        "verified": not residual,
        "removed_categories": remove,
        "residual_fields": residual,
        "risk_after": after["risk"],
        "fields_after": after["fields"],
        "summary": ("Verified: no %s metadata remains in the cleaned file."
                    % "/".join(remove)) if not residual else
                   ("%d field(s) in removed categories still present: %s"
                    % (len(residual),
                       ", ".join(f["label"] for f in residual))),
    }


def sanitise(data: bytes, filename: str, remove_categories) -> dict:
    remove = {c for c in (remove_categories or []) if c in CATEGORIES}
    before = extract_metadata(data, filename)
    fmt = before["format"]
    notes = []
    if fmt.startswith("ooxml-"):
        clean = _ooxml_sanitise(data, remove, notes)
    elif fmt in _SANITISERS:
        clean = _SANITISERS[fmt](data, remove, notes)
    else:
        clean = data
        notes.append("Format not recognised; file returned unchanged. "
                     "Supported: JPEG, PNG, PDF, DOCX/XLSX/PPTX, MP3.")
    if not remove:
        notes.append("No categories selected; nothing removed.")
    def _is_removed(f):
        if f["category"] in remove:
            return True
        if _value_sensitive_categories(f["value"]) & remove:
            return True
        # Whole-container strips: XMP packets, JPEG comment/IRB, ID3v1,
        # OOXML thumbnail go when their trigger categories are selected.
        if ("XMP" in f["source"] or f["source"] in
                ("JPEG COM segment", "JPEG APP13")) and \
                remove & {"identity", "content", "organisation"}:
            return True
        if f["source"] == "MP3 ID3v1" and remove & {"identity", "content"}:
            return True
        if f["key"] == "ooxml_thumbnail" and remove & {"content", "identity"}:
            return True
        return False

    removed = [f for f in before["fields"] if _is_removed(f)]
    kept = [f for f in before["fields"] if not _is_removed(f)]
    return {
        "data": clean,
        "removed": removed,
        "kept": kept,
        "notes": notes,
        "format": fmt,
        "risk_before": before["risk"],
        "verification": verify_sanitised(clean, filename, sorted(remove)),
    }
