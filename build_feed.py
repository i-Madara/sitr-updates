#!/usr/bin/env python3
# Copyright 2026 Sitr contributors. Licensed under the Apache License, Version 2.0.
"""Builds feed.json, which Sitr downloads, from one Markdown file per privacy update.

Each file starts with a header between two --- lines, then the article:

    ---
    id: whatsapp-ai-photos
    title: ...
    date: 2026-12-15
    apps: com.whatsapp, com.whatsapp.w4b
    block: example.com, *.example.net
    summary: ...
    ---
    The article, in simple Markdown.

Usage: build_feed.py [folder] [--check]
--check validates every file and writes nothing (for pull requests).
"""
import hashlib
import html
import json
import os
import re
import sys
import time

ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,79}$")
PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
DOMAIN = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SKIP = {"README.md", "_template.md"}
STEPS_HEADINGS = {"الخطوات", "steps"}
BUTTON = re.compile(r"^\[([^\]]+)\]\(([^)\s]+)\)$")
# what a step's button can open; Sitr checks the same list
TARGET = re.compile(
    r"^(open:app|open:app-settings|open:app-notifications|open:settings/android\.settings\.[A-Z_]+|https://\S+)$"
)


def split_list(value):
    return [v.strip() for v in value.split(",") if v.strip()]


def inline(text):
    """Escapes HTML, then turns **bold** and [text](https://link) into tags."""
    text = html.escape(text, quote=False)
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
    return re.sub(
        r"\[([^\]]+)\]\((https?://[^\s)]+)\)",
        lambda m: '<a href="%s">%s</a>' % (html.escape(m.group(2), quote=True), m.group(1)),
        text,
    )


def markdown_to_html(md):
    """The small part of Markdown that Android's text views show well."""
    out, para, bullets = [], [], []

    def flush():
        if para:
            out.append("<p>" + "<br>".join(para) + "</p>")
            para.clear()
        if bullets:
            out.append("<ul>" + "".join("<li>%s</li>" % b for b in bullets) + "</ul>")
            bullets.clear()

    for raw in md.splitlines():
        line = raw.strip()
        if not line:
            flush()
        elif line.startswith("#"):
            flush()
            out.append("<h3>%s</h3>" % inline(line.lstrip("#").strip()))
        elif line.startswith(("- ", "* ")):
            if para:
                flush()
            bullets.append(inline(line[2:].strip()))
        else:
            if bullets:
                flush()
            # numbered steps stay as lines, since Android does not number <ol>
            para.append(inline(line))
    flush()
    return "".join(out)


def split_steps(md):
    """Splits the article from its "## الخطوات" section, whose "### " headings are steps.

    Inside a step: paragraphs and lists are its text, a line starting with "> " is a
    warning, and a line that is only [label](target) is a button.
    """
    article, steps, errors = [], [], []
    in_steps = False
    for line in md.splitlines():
        s = line.strip()
        if s.startswith("## ") and not s.startswith("### "):
            in_steps = s[3:].strip().lower() in STEPS_HEADINGS
            if in_steps:
                continue
        if not in_steps:
            article.append(line)
            continue
        if s.startswith("### "):
            steps.append({"title": s[4:].strip(), "body": [], "warning": [], "buttons": []})
            continue
        if not steps:
            if s:
                errors.append("the steps section must start with a '### ' step title")
            continue
        step = steps[-1]
        b = BUTTON.match(s)
        if b:
            if not TARGET.match(b.group(2)):
                errors.append("step '%s': unknown button target %s" % (step["title"], b.group(2)))
            step["buttons"].append({"label": b.group(1).strip(), "target": b.group(2)})
        elif s.startswith(">"):
            step["warning"].append(s.lstrip(">").strip())
        else:
            step["body"].append(line)

    out = []
    for st in steps:
        if not st["title"]:
            errors.append("a step has no title")
            continue
        out.append({
            "id": hashlib.sha1(st["title"].encode("utf-8")).hexdigest()[:10],
            "title": st["title"],
            "body_html": markdown_to_html("\n".join(st["body"])),
            "warning": " ".join(w for w in st["warning"] if w),
            "buttons": st["buttons"],
        })
    ids = [s["id"] for s in out]
    if len(set(ids)) != len(ids):
        errors.append("two steps have the same title")
    return "\n".join(article), out, errors


def parse(path):
    name = os.path.basename(path)
    with open(path, encoding="utf-8") as f:
        text = f.read().lstrip("﻿")
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n?(.*)$", text, re.S)
    if not m:
        raise ValueError("the header between two --- lines is missing")
    header = {}
    for line in m.group(1).splitlines():
        if not line.strip():
            continue
        if ":" not in line:
            raise ValueError("header line without ':' -> %r" % line)
        key, value = line.split(":", 1)
        header[key.strip().lower()] = value.strip()

    errors = []
    uid = header.get("id", "")
    if not ID.match(uid):
        errors.append("id must be small English letters, digits and dashes")
    elif name != uid + ".md":
        errors.append("the file must be named %s.md, like its id" % uid)
    if not header.get("title"):
        errors.append("title is missing")
    if not DATE.match(header.get("date", "")):
        errors.append("date must look like 2026-12-15")
    apps = split_list(header.get("apps", ""))
    if not apps:
        errors.append("apps is missing (package names, e.g. com.whatsapp)")
    errors += ["not a package name: %s" % a for a in apps if not PACKAGE.match(a)]
    block = [d.lower() for d in split_list(header.get("block", ""))]
    errors += ["not a domain: %s" % d for d in block if not DOMAIN.match(d)]
    article, steps, step_errors = split_steps(m.group(2))
    errors += step_errors
    article = article.strip()
    if not article and not steps:
        errors.append("the article is empty")
    if errors:
        raise ValueError("; ".join(errors))
    return {
        "id": uid,
        "title": header["title"],
        "summary": header.get("summary", ""),
        "date": header["date"],
        "apps": apps,
        "block": block,
        "article_html": markdown_to_html(article),
        "steps": steps,
    }


def main(argv):
    check = "--check" in argv
    args = [a for a in argv if a != "--check"]
    folder = args[0] if args else os.path.dirname(os.path.abspath(__file__))
    updates, failed = [], False
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".md") or name in SKIP:
            continue
        try:
            updates.append(parse(os.path.join(folder, name)))
        except ValueError as e:
            failed = True
            print("%s: %s" % (name, e), file=sys.stderr)
    ids = [u["id"] for u in updates]
    for dup in sorted({i for i in ids if ids.count(i) > 1}):
        failed = True
        print("id used twice: %s" % dup, file=sys.stderr)
    if failed:
        return 1
    updates.sort(key=lambda u: (u["date"], u["id"]), reverse=True)
    print("%d updates OK" % len(updates))
    if not check:
        path = os.path.join(folder, "feed.json")
        try:
            with open(path, encoding="utf-8") as f:
                old = json.load(f)
        except (OSError, ValueError):
            old = {}
        if old.get("updates") == updates and isinstance(old.get("issued"), int):
            print("feed.json unchanged")
            return 0
        # Sitr refuses a feed older than the one it has, so an old signed feed can't be
        # served again to bring back rules that were removed
        issued = max(int(time.time()), int(old.get("issued", 0)) + 1)
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "issued": issued, "updates": updates}, f, ensure_ascii=False, indent=1)
            f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
