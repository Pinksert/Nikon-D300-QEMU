#!/usr/bin/env python3
"""Deterministic documentation audit for Pinksert/Nikon-D300-QEMU.

Checks (no runtime inference, all rule-based):
  1. Broken relative Markdown links across the whole repo (FAIL).
  2. Active entry/index documents exceeding the size budget (FAIL).
  3. Duplicate same-level headings inside a single Markdown file (WARN).

Usage:
    python3 qemu-fr/tools/audit_docs.py [--max-active-kb 100] [--json OUT]
"""
import argparse
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SKIP_DIRS = {".git", ".workbuddy", "__pycache__", "node_modules"}
ACTIVE_DOCS = [
    "README.md", "README.en.md", "KNOWN_ISSUES.md",
    "docs/progress-log.md", "docs/README.md", "docs/DOCUMENTATION_GUIDE.md",
    "results/analysis/README.md", "qemu-fr/docs/README.md",
]
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
EXTERNAL = ("http://", "https://", "mailto:", "#", "data:")


def md_files():
    out = []
    for root, dirs, files in os.walk(REPO):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if name.endswith(".md"):
                p = os.path.join(root, name)
                out.append(os.path.relpath(p, REPO).replace(os.sep, "/"))
    return sorted(out)


def rel(path):
    try:
        return os.path.relpath(path, REPO).replace(os.sep, "/")
    except ValueError:
        return os.path.abspath(path).replace(os.sep, "/")


def audit(max_active_kb):
    files = md_files()
    broken = []
    link_total = 0
    dup_headings = []
    for f in files:
        p = os.path.join(REPO, f)
        text = open(p, encoding="utf-8", errors="replace").read()
        # Duplicate headings are only actionable in actively maintained docs;
        # historical snapshots (docs/03-frbox.md, docs/archive/) intentionally repeat section names.
        if f in ACTIVE_DOCS:
            seen = {}
            for i, line in enumerate(text.splitlines(), 1):
                m = HEADING.match(line)
                if m:
                    key = (len(m.group(1)), m.group(2).strip())
                    if key in seen:
                        dup_headings.append({"file": f, "line": i, "first": seen[key], "title": key[1]})
                    else:
                        seen[key] = i
        for m in LINK.finditer(text):
            u = m.group(1)
            if u.startswith(EXTERNAL):
                continue
            link_total += 1
            target = u.split("#", 1)[0]
            if target and not os.path.exists(os.path.normpath(os.path.join(os.path.dirname(p), target))):
                broken.append({"file": f, "target": u})
    oversized = []
    active = []
    for f in ACTIVE_DOCS:
        p = os.path.join(REPO, f)
        if not os.path.exists(p):
            continue
        kb = os.path.getsize(p) / 1024.0
        active.append({"file": f, "kb": round(kb, 1)})
        if kb > max_active_kb:
            oversized.append({"file": f, "kb": round(kb, 1), "limit_kb": max_active_kb})
    return {
        "markdown_files": len(files),
        "relative_links": link_total,
        "broken_links": broken,
        "active_docs": active,
        "oversized_active_docs": oversized,
        "duplicate_headings": dup_headings,
        "pass": not broken and not oversized,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-active-kb", type=float, default=100.0)
    ap.add_argument("--json", dest="json_out", default=None)
    args = ap.parse_args()
    data = audit(args.max_active_kb)
    if args.json_out:
        out = args.json_out if os.path.isabs(args.json_out) else os.path.join(os.getcwd(), args.json_out)
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        print("JSON:", rel(out))
    print("DOCS-AUDIT: files=%d relative_links=%d broken=%d active=%d oversized=%d dup_headings=%d" % (
        data["markdown_files"], data["relative_links"], len(data["broken_links"]),
        len(data["active_docs"]), len(data["oversized_active_docs"]), len(data["duplicate_headings"])))
    for b in data["broken_links"][:20]:
        print("  BROKEN", b["file"], "->", b["target"])
    for o in data["oversized_active_docs"]:
        print("  OVERSIZED", o["file"], "%.1f KiB > %.1f KiB" % (o["kb"], o["limit_kb"]))
    for d in data["duplicate_headings"][:20]:
        print("  WARN DUP", d["file"], d["line"], d["title"])
    return 0 if data["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
