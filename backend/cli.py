"""MetaScrub CLI.

    python -m backend.cli FILE [--json]
                               [--remove location,identity,...]
                               [--out CLEAN_FILE] [--report REPORT.md]

Without --remove it prints the extraction + privacy-risk report.
With --remove (or --out, which defaults to removing every category) it
sanitises selectively, writes the cleaned file if --out is given, and
verifies by re-extracting the cleaned bytes.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

try:
    from backend.meta_engine import CATEGORIES, extract_metadata, sanitise
except ImportError:  # run as a plain script inside backend/
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from meta_engine import CATEGORIES, extract_metadata, sanitise  # noqa: E402

_SEV_MARK = {"critical": "[CRITICAL]", "high": "[HIGH]", "medium": "[MEDIUM]",
             "low": "[LOW]", "info": "[INFO]"}


def build_report(result, clean_result=None) -> str:
    lines = []
    lines.append("MetaScrub report — %s" % result["filename"])
    lines.append("=" * len(lines[0]))
    lines.append("Format: %s   Size: %d bytes   Engine: %s"
                 % (result["format"], result["size_bytes"], result["engine"]))
    lines.append("SHA-256: %s" % result["sha256"])
    risk = result["risk"]
    lines.append("")
    lines.append("Privacy risk: %d/100 (%s) — %d sensitive field(s)"
                 % (risk["score"], risk["level"].upper(),
                    result["sensitive_count"]))
    lines.append(risk["summary"])
    lines.append("")
    if not result["fields"]:
        lines.append("No embedded metadata detected.")
    for category in CATEGORIES:
        group = [f for f in result["fields"] if f["category"] == category]
        if not group:
            continue
        lines.append("%s (%d)" % (category.upper(), len(group)))
        for f in group:
            lines.append("  %s %s: %s" % (_SEV_MARK[f["severity"]],
                                          f["label"], f["value"]))
            lines.append("      source: %s — %s" % (f["source"], f["explanation"]))
        lines.append("")
    if clean_result is not None:
        lines.append("Sanitisation")
        lines.append("------------")
        lines.append("Removed %d field(s):" % len(clean_result["removed"]))
        for f in clean_result["removed"]:
            lines.append("  - [%s] %s: %s" % (f["category"], f["label"], f["value"]))
        lines.append("Kept %d field(s):" % len(clean_result["kept"]))
        for f in clean_result["kept"]:
            lines.append("  + [%s] %s: %s" % (f["category"], f["label"], f["value"]))
        for note in clean_result["notes"]:
            lines.append("Note: " + note)
        v = clean_result["verification"]
        lines.append("Verification: %s" % v["summary"])
        lines.append("Risk after cleaning: %d/100 (%s)"
                     % (v["risk_after"]["score"], v["risk_after"]["level"].upper()))
    return "\n".join(lines) + "\n"


def build_markdown_report(result, clean_result=None) -> str:
    risk = result["risk"]
    lines = ["# MetaScrub report — `%s`" % result["filename"], "",
             "- **Format:** %s" % result["format"],
             "- **Size:** %d bytes" % result["size_bytes"],
             "- **SHA-256:** `%s`" % result["sha256"],
             "- **Engine:** %s" % result["engine"],
             "- **Privacy risk:** %d/100 (%s), %d sensitive field(s)"
             % (risk["score"], risk["level"], result["sensitive_count"]),
             "", "> " + risk["summary"], ""]
    if result["fields"]:
        lines += ["| Severity | Category | Field | Value | Source | Why it exposes |",
                  "|---|---|---|---|---|---|"]
        for f in result["fields"]:
            esc = lambda s: str(s).replace("|", "\\|").replace("\n", " ")
            lines.append("| %s | %s | %s | %s | %s | %s |" % (
                f["severity"], f["category"], esc(f["label"]), esc(f["value"]),
                esc(f["source"]), esc(f["explanation"])))
        lines.append("")
    else:
        lines += ["No embedded metadata detected.", ""]
    if clean_result is not None:
        v = clean_result["verification"]
        lines += ["## Sanitisation", "",
                  "Removed categories: %s"
                  % (", ".join(v["removed_categories"]) or "none"), "",
                  "### Removed (%d)" % len(clean_result["removed"]), ""]
        lines += ["- [%s] %s: %s" % (f["category"], f["label"], f["value"])
                  for f in clean_result["removed"]] or ["- none"]
        lines += ["", "### Kept (%d)" % len(clean_result["kept"]), ""]
        lines += ["- [%s] %s: %s" % (f["category"], f["label"], f["value"])
                  for f in clean_result["kept"]] or ["- none"]
        lines += ["", "### Notes", ""]
        lines += ["- " + n for n in clean_result["notes"]]
        lines += ["", "**Verification:** %s" % v["summary"],
                  "**Risk after cleaning:** %d/100 (%s)"
                  % (v["risk_after"]["score"], v["risk_after"]["level"]), ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="metascrub",
        description="Extract metadata, assess privacy risk, and selectively "
                    "sanitise JPEG/PNG/PDF/DOCX/XLSX/PPTX/MP3 files.")
    parser.add_argument("file", help="file to inspect")
    parser.add_argument("--json", action="store_true",
                        help="print JSON instead of the human report")
    parser.add_argument("--remove", metavar="CATS",
                        help="comma-separated categories to remove: "
                             + ",".join(CATEGORIES))
    parser.add_argument("--out", metavar="CLEAN_FILE",
                        help="write the sanitised file here (defaults to "
                             "removing every category if --remove is omitted)")
    parser.add_argument("--report", metavar="REPORT.md",
                        help="also write a Markdown report here")
    args = parser.parse_args(argv)

    with open(args.file, "rb") as fh:
        data = fh.read()
    filename = os.path.basename(args.file)
    result = extract_metadata(data, filename)

    remove = None
    if args.remove:
        remove = [c.strip() for c in args.remove.split(",") if c.strip()]
        bad = [c for c in remove if c not in CATEGORIES]
        if bad:
            parser.error("unknown categories: %s (choose from %s)"
                         % (", ".join(bad), ",".join(CATEGORIES)))
    elif args.out:
        remove = list(CATEGORIES)

    clean_result = None
    if remove is not None:
        clean_result = sanitise(data, filename, remove)
        if args.out:
            with open(args.out, "wb") as fh:
                fh.write(clean_result["data"])

    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(build_markdown_report(result, clean_result))

    if args.json:
        payload = {"extract": result}
        if clean_result is not None:
            payload["sanitise"] = {
                k: v for k, v in clean_result.items() if k != "data"}
            payload["sanitise"]["clean_size_bytes"] = len(clean_result["data"])
            if args.out:
                payload["sanitise"]["out"] = args.out
        print(json.dumps(payload, indent=2))
    else:
        sys.stdout.write(build_report(result, clean_result))
        if args.out:
            print("Cleaned file written to %s (%d bytes)"
                  % (args.out, len(clean_result["data"])))
        if args.report:
            print("Markdown report written to %s" % args.report)
    if clean_result is not None and not clean_result["verification"]["verified"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
