#!/usr/bin/env python3
# Copyright 2026 Sitr contributors. Licensed under the Apache License, Version 2.0.
"""Builds security.json, the free security feed Sitr reads, and signs it.

Runs every day on GitHub Actions. It reads:
  - Google's Android security bulletins (source.android.com): the newest patch level,
    which CVEs each patch level fixes, and the ones Google says are being exploited.
  - CISA's Known Exploited Vulnerabilities catalog: holes attackers already use.
  - NVD: when each app hole's fix came out (its CVE's publication date).
  - apps.json here: which KEV products are Android itself, and which are apps on phones.
  - upcoming/*.md here: updates whose day was announced officially, written by hand.

It writes only facts (dates, patch levels, CVE numbers, package names); Sitr writes the
words, and compares them with the phone on the phone.

Usage:
  build_security.py               fetch, build ../security.json, sign it to ../security.sig
  build_security.py --check       check apps.json and upcoming/*.md only (pull requests)
  build_security.py --fixtures D  read the sources from folder D instead of the web (tests)
  build_security.py --today YYYY-MM-DD   pretend it is that day (tests)

Signing needs the SECURITY_SIGNING_KEY environment variable (PEM, EC P-256). Without it,
security.json is built but not signed, and Sitr ignores it until it is.
"""
import base64
import datetime as dt
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "security.json")
SIG = os.path.join(ROOT, "security.sig")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
BULLETIN_URL = "https://source.android.com/docs/security/bulletin/{y}/{y}-{m:02d}-01"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"
# NVD allows 5 requests in 30 seconds without a key
NVD_PAUSE_S = 6.5
NVD_MAX_PER_RUN = 40

# how far back the feed goes: a hole older than this is old news, and its fix is in
# every phone that still gets updates
KEEP_DAYS = 180
# bulletins read to find which patch level fixes a CVE
BULLETIN_MONTHS = 14
# an announced update stays in the feed this long after its day
UPCOMING_KEEP_DAYS = 2

DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
PATCH_PROP = re.compile(r"\[ro\.build\.version\.security_patch\]:\[(\d{4}-\d{2}-\d{2})\]")
PUBLISHED = re.compile(r"Published\s+([A-Z][a-z]+ \d{1,2},\s*\d{4})")
EXPLOITED = re.compile(r"limited,?\s+targeted\s+exploitation", re.I)
USER_AGENT = "sitr-security-feed (+https://github.com/i-Madara/sitr-updates)"


class Sources:
    """The web, or a folder of saved copies for tests."""

    def __init__(self, fixtures=None):
        self.fixtures = fixtures

    def get(self, url):
        """The page's text, or None when it doesn't exist (404)."""
        if self.fixtures:
            name = re.sub(r"[^A-Za-z0-9.-]+", "_", url.split("://", 1)[1])
            path = os.path.join(self.fixtures, name)
            if not os.path.exists(path):
                return None
            with open(path, encoding="utf-8") as f:
                return f.read()
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise


def text_of(page):
    """A bulletin page as plain text, so searches don't trip on tags."""
    page = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", page)
    page = re.sub(r"(?s)<[^>]+>", " ", page)
    return re.sub(r"\s+", " ", html.unescape(page))


def month_back(year, month, n):
    i = year * 12 + (month - 1) - n
    return i // 12, i % 12 + 1


def parse_bulletin(year, month, page):
    """What one monthly bulletin says, or None when it has no patch levels."""
    text = text_of(page)
    levels = sorted(set(PATCH_PROP.findall(text)))
    prefix = "%04d-%02d-" % (year, month)
    levels = [lv for lv in levels if lv.startswith(prefix)]
    if not levels:
        # the property table may be missing: fall back to the usual -01 / -05 wording
        levels = [prefix + d for d in ("01", "05") if (prefix + d + " security patch level") in text]
    if not levels:
        return None
    published = None
    m = PUBLISHED.search(text)
    if m:
        try:
            published = dt.datetime.strptime(re.sub(r"\s+", " ", m.group(1)), "%B %d, %Y").date().isoformat()
        except ValueError:
            pass
    # CVEs after the "-05" details heading are fixed only by -05; the rest by -01
    split = None
    later = [lv for lv in levels if not lv.endswith("-01")]
    if later:
        marker = later[-1] + " security patch level vulnerability details"
        split = text.rfind(marker)
        if split < 0:
            split = None
    fixes = {}
    for m in CVE.finditer(text):
        cve = m.group(0)
        if split is None:
            # without the heading Sitr can't tell the two apart: the higher level is safer
            fixes.setdefault(cve, levels[-1])
        else:
            level = levels[-1] if m.start() >= split else levels[0]
            fixes[cve] = min(fixes.get(cve, level), level)
    exploited = set()
    for m in EXPLOITED.finditer(text):
        # the CVEs named in the same sentence as Google's exploitation note
        start = max(text.rfind(". ", 0, m.start()), m.start() - 400, 0)
        end = text.find(". ", m.end())
        end = m.end() + 400 if end < 0 else min(end, m.end() + 400)
        window = text[start:end]
        exploited.update(CVE.findall(window))
    return {
        "levels": levels,
        "published": published,
        "url": BULLETIN_URL.format(y=year, m=month),
        "fixes": fixes,
        "exploited": exploited,
    }


def read_bulletins(src, today):
    out = []
    for n in range(BULLETIN_MONTHS):
        y, m = month_back(today.year, today.month, n)
        page = src.get(BULLETIN_URL.format(y=y, m=m))
        if page is None:
            continue
        b = parse_bulletin(y, m, page)
        if b is not None:
            out.append(b)
    return out  # newest first


def load_rules():
    with open(os.path.join(HERE, "apps.json"), encoding="utf-8") as f:
        rules = json.load(f)
    errors = []
    for kind in ("system", "apps"):
        for i, r in enumerate(rules.get(kind, [])):
            for k in ("vendor", "product"):
                try:
                    re.compile(r.get(k, ""))
                except re.error as e:
                    errors.append("%s[%d].%s: %s" % (kind, i, k, e))
            for pkg in r.get("packages", []):
                if not PACKAGE.match(pkg):
                    errors.append("%s[%d]: bad package %r" % (kind, i, pkg))
            if kind == "apps" and not r.get("packages"):
                errors.append("apps[%d]: no packages" % i)
    return rules, errors


def matches(rule, vuln):
    if not re.search(rule.get("vendor", ""), vuln.get("vendorProject", ""), re.I):
        return False
    if not re.search(rule.get("product", ""), vuln.get("product", ""), re.I):
        return False
    skip = rule.get("skip_if")
    text = vuln.get("shortDescription", "") + " " + vuln.get("vulnerabilityName", "")
    return not (skip and re.search(skip, text, re.I))


def fix_dates(src, cves, known):
    """When each app hole's fix came out: the CVE's publication date in NVD.

    CISA often lists a hole long after it was fixed (CVE-2024-3157 was listed in December
    2026), so without this Sitr would warn about apps updated many times since. Dates
    already in yesterday's feed are reused; NVD is asked only for new ones.
    """
    out, asked = {}, 0
    for cve in sorted(cves):
        if cve in known:
            out[cve] = known[cve]
            continue
        if asked >= NVD_MAX_PER_RUN:
            continue
        if asked and not src.fixtures:
            time.sleep(NVD_PAUSE_S)
        asked += 1
        try:
            page = src.get(NVD_URL.format(cve=cve))
            vulns = json.loads(page).get("vulnerabilities", []) if page else []
            published = vulns[0]["cve"]["published"][:10] if vulns else ""
            if DATE.match(published):
                out[cve] = published
        except Exception as e:
            print("::warning::NVD date for %s unavailable: %s" % (cve, e))
    return out


def build_urgent(kev, bulletins, rules, today, src=None, known_fixed=None):
    oldest = (today - dt.timedelta(days=KEEP_DAYS)).isoformat()
    fixed_in = {}
    for b in reversed(bulletins):  # oldest first, so the newest bulletin wins
        fixed_in.update(b["fixes"])
    out = {}
    for v in kev.get("vulnerabilities", []):
        cve, added = v.get("cveID", ""), v.get("dateAdded", "")
        if not CVE.fullmatch(cve) or not DATE.match(added) or added < oldest:
            continue
        product = ("%s %s" % (v.get("vendorProject", ""), v.get("product", ""))).strip()[:80]
        app = next((r for r in rules.get("apps", []) if matches(r, v)), None)
        if app:
            out[cve] = {"id": cve, "kind": "app", "product": product, "added": added,
                        "packages": sorted(set(app["packages"])),
                        "url": "https://nvd.nist.gov/vuln/detail/" + cve}
            continue
        system = next((r for r in rules.get("system", []) if matches(r, v)), None)
        if not system:
            continue
        fixed = fixed_in.get(cve)
        if fixed is None and system.get("fallback_month_added"):
            # the maker's own bulletin, not Google's: its fix comes in the month it was listed
            fixed = added[:8] + "01"
        if fixed is None:
            continue
        out[cve] = {"id": cve, "kind": "system", "product": product, "added": added,
                    "fixed_patch": fixed, "url": "https://nvd.nist.gov/vuln/detail/" + cve}
    apps = [u for u in out.values() if u["kind"] == "app"]
    if src is not None and apps:
        dates = fix_dates(src, [u["id"] for u in apps], known_fixed or {})
        for u in apps:
            d = dates.get(u["id"])
            if d and d <= u["added"]:
                u["fixed"] = d
    # holes Google itself says are being exploited, even before CISA lists them
    for b in bulletins:
        added = b["published"] or b["levels"][0]
        if added < oldest:
            continue
        for cve in sorted(b["exploited"]):
            if cve in out or cve not in b["fixes"]:
                continue
            out[cve] = {"id": cve, "kind": "system", "product": "Android", "added": added,
                        "fixed_patch": b["fixes"][cve], "url": b["url"]}
    return sorted(out.values(), key=lambda u: (u["added"], u["id"]), reverse=True)


def read_upcoming(today):
    folder = os.path.join(HERE, "upcoming")
    out, errors = [], []
    oldest = (today - dt.timedelta(days=UPCOMING_KEEP_DAYS)).isoformat()
    for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        if not name.endswith(".md") or name.startswith("_"):
            continue
        with open(os.path.join(folder, name), encoding="utf-8") as f:
            text = f.read()
        m = re.match(r"^---\s*\n(.*?)\n---\s*(\n|$)", text, re.S)
        if not m:
            errors.append("%s: no header between --- lines" % name)
            continue
        head = {}
        for line in m.group(1).splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                head[k.strip()] = v.strip()
        item = {k: head.get(k, "") for k in ("id", "title", "date", "summary", "url")}
        if not ID.match(item["id"]) or item["id"] != name[:-3]:
            errors.append("%s: id must be the file name without .md" % name)
        if not item["title"]:
            errors.append("%s: no title" % name)
        if not DATE.match(item["date"]):
            errors.append("%s: date must look like 2027-01-05" % name)
        if item["url"] and not item["url"].startswith("https://"):
            errors.append("%s: url must start with https://" % name)
        if not item["url"]:
            errors.append("%s: url of the official announcement is required" % name)
        if DATE.match(item["date"]) and item["date"] >= oldest:
            out.append({k: v for k, v in item.items() if v})
    return sorted(out, key=lambda u: u["date"]), errors


def previous():
    try:
        with open(OUT, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def sign(data):
    pem = os.environ.get("SECURITY_SIGNING_KEY", "").strip()
    if not pem:
        print("::warning::SECURITY_SIGNING_KEY is not set: security.json left unsigned")
        return False
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = serialization.load_pem_private_key(pem.encode(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise SystemExit("SECURITY_SIGNING_KEY must be an EC P-256 key")
    sig = key.sign(data, ec.ECDSA(hashes.SHA256()))
    key.public_key().verify(sig, data, ec.ECDSA(hashes.SHA256()))
    with open(SIG, "w", encoding="ascii") as f:
        f.write(base64.b64encode(sig).decode("ascii") + "\n")
    return True


def main(argv):
    fixtures, today, check = None, dt.datetime.now(dt.timezone.utc).date(), False
    it = iter(argv)
    for a in it:
        if a == "--check":
            check = True
        elif a == "--fixtures":
            fixtures = next(it)
        elif a == "--today":
            today = dt.date.fromisoformat(next(it))
        else:
            print("unknown argument: " + a, file=sys.stderr)
            return 2
    rules, errors = load_rules()
    upcoming, up_errors = read_upcoming(today)
    errors += up_errors
    if errors:
        for e in errors:
            print("::error::" + e)
        return 1
    if check:
        print("apps.json and upcoming/ are fine")
        return 0

    src = Sources(fixtures)
    old = previous()
    feed = {"version": 1, "android": old.get("android", {}), "upcoming": upcoming, "urgent": old.get("urgent", [])}
    bulletins, kev = None, None
    try:
        bulletins = read_bulletins(src, today)
    except Exception as e:  # keep yesterday's facts rather than none
        print("::warning::Android bulletins unreachable, keeping the previous ones: %s" % e)
    try:
        page = src.get(KEV_URL)
        kev = json.loads(page) if page else None
    except Exception as e:
        print("::warning::CISA catalog unreachable, keeping the previous one: %s" % e)
    if bulletins:
        newest = bulletins[0]
        feed["android"] = {k: v for k, v in {
            "latest_patch": newest["levels"][-1],
            "published": newest["published"],
            "url": newest["url"],
        }.items() if v}
    if bulletins is not None and kev is not None:
        known = {u["id"]: u["fixed"] for u in old.get("urgent", []) if u.get("fixed")}
        feed["urgent"] = build_urgent(kev, bulletins, rules, today, src, known)
    elif not old:
        print("::error::no source reachable and no previous feed")
        return 1

    same = {k: v for k, v in old.items() if k != "issued"} == feed
    if same and os.path.exists(SIG):
        print("security.json unchanged")
        return 0
    feed["issued"] = int(dt.datetime.now(dt.timezone.utc).timestamp())
    data = (json.dumps(feed, ensure_ascii=False, indent=1, sort_keys=True) + "\n").encode("utf-8")
    with open(OUT, "wb") as f:
        f.write(data)
    signed = sign(data)
    print("security.json written: %d urgent, %d upcoming, newest patch %s%s" % (
        len(feed["urgent"]), len(feed["upcoming"]), feed["android"].get("latest_patch", "?"),
        "" if signed else " (unsigned)"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
