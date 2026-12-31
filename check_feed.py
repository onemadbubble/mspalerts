#!/usr/bin/env python3
"""Pull-only MSP vendor security alert tracker (stdlib only, no secrets)."""
import hashlib
import html
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime, parsedate_to_datetime

ROOT = os.path.dirname(os.path.abspath(__file__))
UA = "msp-alert-tracker/1.0 (+https://msp.justinbuckley.co.uk/)"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
TAG_RE = re.compile(r"<[^>]+>")


def path(name):
    return os.path.join(ROOT, name)


def load_json(name, default):
    try:
        with open(path(name), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(name, data):
    with open(path(name), "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")


def fetch(url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def clean(text):
    return re.sub(r"\s+", " ", html.unescape(TAG_RE.sub(" ", text or ""))).strip()


def parse_date(s):
    """Return an aware UTC datetime or None. Never substitutes 'now'."""
    if not s:
        return None
    s = s.strip()
    try:
        d = parsedate_to_datetime(s)
    except (TypeError, ValueError):
        d = None
    if d is None:
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc)


def iso(d):
    return d.strftime("%Y-%m-%dT%H:%M:%SZ") if d else None


def local(tag):
    return tag.rsplit("}", 1)[-1]


def child_text(el, *names):
    for c in el:
        if local(c.tag) in names and (c.text or "").strip():
            return c.text.strip()
    return ""


# ---------- parsers ----------
def parse_kev(raw, feed):
    data = json.loads(raw)
    out = []
    for v in data.get("vulnerabilities", []):
        cve = v.get("cveID", "")
        vendor, product = v.get("vendorProject", ""), v.get("product", "")
        name = v.get("vulnerabilityName", "")
        out.append({
            "id": cve,
            "title": f"{cve}: {vendor} {product} - {name}".strip(),
            "link": f"https://nvd.nist.gov/vuln/detail/{cve}",
            "summary": clean(f"{v.get('shortDescription', '')} Required action: {v.get('requiredAction', '')}"),
            "published": parse_date(v.get("dateAdded")),
            "source": feed["name"],
            "kev": True,
        })
    return out


def parse_rss_atom(raw, feed):
    root = ET.fromstring(raw)
    out = []
    for el in root.iter():
        if local(el.tag) not in ("item", "entry"):
            continue
        title = clean(child_text(el, "title"))
        link = child_text(el, "link")
        if not link:
            for c in el:
                if local(c.tag) == "link" and c.get("href"):
                    link = c.get("href")
                    break
        guid = child_text(el, "guid", "id") or link or title
        summary = clean(child_text(el, "description", "summary", "encoded", "content"))[:600]
        date = parse_date(child_text(el, "pubDate", "published", "updated", "date"))
        out.append({"id": guid, "title": title, "link": link, "summary": summary,
                    "published": date, "source": feed["name"], "kev": False})
    return out


def parse_status(raw, feed):
    items = parse_rss_atom(raw, feed)
    for it in items:
        it["title"] = f"{feed['vendor']} status: {it['title']}"
    return items


def cvss_score(cve):
    best = 0.0
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
        for m in cve.get("metrics", {}).get(key, []):
            best = max(best, float(m.get("cvssData", {}).get("baseScore", 0)))
    return best


def parse_nvd(raw, feed):
    out = []
    for v in json.loads(raw).get("vulnerabilities", []):
        c = v.get("cve", {})
        cve = c.get("id", "")
        score = cvss_score(c)
        if score < 7.0:
            continue
        desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        out.append({
            "id": cve,
            "title": f"{cve} (CVSS {score}): {feed['vendor']} - {clean(desc)[:110]}",
            "link": f"https://nvd.nist.gov/vuln/detail/{cve}",
            "summary": clean(desc)[:600],
            "published": parse_date(c.get("published")),
            "source": feed["name"],
            "kev": False,
        })
    return out


PARSERS = {"kev": parse_kev, "rss": parse_rss_atom, "atom": parse_rss_atom,
           "status": parse_status, "nvd": parse_nvd}


# ---------- filtering ----------
def kw_pattern(words):
    return re.compile(r"(?<![A-Za-z0-9])(" + "|".join(re.escape(w) for w in words) + r")(?![A-Za-z0-9])", re.I)


def canonical_id(item):
    m = CVE_RE.search(item["id"]) or CVE_RE.search(item["title"])
    if m:
        return m.group(0).upper()
    base = item["id"] or item["link"] or item["title"]
    return f"{item['source']}:{hashlib.sha1(base.encode('utf-8')).hexdigest()[:16]}"


def passes(item, cfg, kw_re, sec, crit, noise):
    text = f"{item['title']} {item['summary']}".lower()
    if item.get("trusted"):  # vendor-specific CVEs from NVD: critical, or high with a serious attack type
        m = re.search(r"CVSS (\d+(?:\.\d)?)", item["title"])
        score = float(m.group(1)) if m else 10.0
        if score >= 9.0 or any(t in text for t in cfg.get("nvd_high_terms", [])):
            return item["vendors"]
        return None
    if item.get("status"):  # vendor status pages: real outages only, not maintenance
        if "maintenance" in text or "scheduled" in text:
            return None
        if not any(t in text for t in cfg.get("status_terms", [])):
            return None
        return item["vendors"]
    if any(n in text for n in noise):
        return None
    always = item["source"] in cfg.get("always_alert_sources", [])
    title = item["title"].lower()
    if not always and any(n in title for n in cfg.get("news_noise_terms", [])):
        return None
    if item.get("news"):
        # News sites: the vendor and the incident must both be in the headline.
        matched = sorted({m.group(1) for m in kw_re.finditer(item["title"])}, key=str.lower)
        if not matched or not any(s in title for s in sec) or not any(c in title for c in crit):
            return None
        return matched
    matched = sorted({m.group(1) for m in kw_re.finditer(f"{item['title']} {item['summary']}")}, key=str.lower)
    if not matched and not cfg.get("alert_all_vendors", False):
        return None
    if always:
        return matched
    if not any(s in text for s in sec):
        return None
    if not any(c in text for c in crit):
        return None
    return matched


# ---------- output ----------
def slug(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def write_feed(incidents, cfg, filename="feed.xml", title="MSP Vendor Security Alerts",
               description="Critical and actively exploited vulnerabilities affecting the MSP and remote-support stack."):
    site = cfg["site_url"]
    now = format_datetime(datetime.now(timezone.utc))
    parts = ['<?xml version="1.0" encoding="UTF-8"?>',
             '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel>',
             f"<title>{html.escape(title)}</title>",
             f"<link>{html.escape(site)}</link>",
             f'<atom:link href="{html.escape(site + filename)}" rel="self" type="application/rss+xml"/>',
             f"<description>{html.escape(description)}</description>",
             "<language>en</language>",
             f"<lastBuildDate>{now}</lastBuildDate>"]
    for i in incidents:
        d = parse_date(i.get("published"))
        desc = i["summary"] + (f" [Matched: {', '.join(i['matched'])}]" if i.get("matched") else "")
        parts.append("<item>")
        parts.append(f"<title>{html.escape(i['title'])}</title>")
        parts.append(f"<link>{html.escape(i['link'] or site)}</link>")
        parts.append(f'<guid isPermaLink="false">{html.escape(i["id"])}</guid>')
        if d:
            parts.append(f"<pubDate>{format_datetime(d)}</pubDate>")
        parts.append(f"<category>{html.escape(i['source'])}</category>")
        parts.append(f"<description>{html.escape(desc)}</description>")
        parts.append("</item>")
    parts.append("</channel></rss>")
    out = path(filename)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(parts) + "\n")


def is_security_text(text, cfg):
    return any(re.search(r"\b" + re.escape(t.lower()) + r"\b", text.lower()) for t in cfg.get("status_security_terms", []))


def outage_only(i, cfg, status_names):
    """Vendor status items stay out of the main feed unless the incident text is security related."""
    return i["source"] in status_names and not is_security_text(f"{i['title']} {i.get('summary', '')}", cfg)


def write_filtered_feeds(incidents, cfg):
    """Static per-vendor, per-category and exploited-only feeds so subscribers can pick what they receive."""
    def has(item, names):
        wanted = {n.lower() for n in names}
        return any(m.lower() in wanted for m in item.get("matched", []))

    exploit_re = re.compile(r"exploit|in the wild|zero-day|0-day", re.I)
    write_feed([i for i in incidents if i["source"] in cfg.get("always_alert_sources", [])
                or exploit_re.search(f"{i['title']} {i['summary']}")],
               cfg, "feeds/exploited.xml", "MSP Alerts: actively exploited only",
               "Only actively exploited vulnerabilities affecting the MSP stack.")
    count = 2
    for group, names in cfg.get("vendor_groups", {}).items():
        write_feed([i for i in incidents if has(i, names)], cfg, f"feeds/group-{slug(group)}.xml",
                   f"MSP Alerts: {group}", f"Critical and exploited vulnerabilities for: {group}.")
        count += 1
        for n in names:
            write_feed([i for i in incidents if has(i, [n])], cfg, f"feeds/{slug(n)}.xml",
                       f"MSP Alerts: {n}", f"Critical and exploited vulnerabilities and breaches affecting {n}.")
            count += 1
    return count

def title_key(title):
    t = re.sub(r"\s+[-|–]\s+[^-|–]{2,60}$", "", title)  # drop trailing " - Publisher"
    return re.sub(r"[^a-z0-9]+", " ", t.lower()).strip()


def diversify(items, per_source, exempt=(), per_vendor=4):
    """Newest-first list with duplicate stories removed; sources and vendors are capped."""
    out, titles, counts, vcounts = [], set(), {}, {}
    for i in items:
        tk = title_key(i["title"])
        vkey = (i.get("matched") or [""])[0].lower()
        capped = i["source"] not in exempt and (
            counts.get(i["source"], 0) >= per_source
            or (vkey and vcounts.get(vkey, 0) >= per_vendor))
        if tk in titles or capped:
            continue
        vcounts[vkey] = vcounts.get(vkey, 0) + 1
        titles.add(tk)
        counts[i["source"]] = counts.get(i["source"], 0) + 1
        out.append(i)
    return out


def sort_key(i):
    d = i.get("published")
    return (d is not None, d or "", i.get("first_seen", ""))


def tokens(title, vendors):
    skip = {w.lower() for v in vendors for w in re.findall(r"[A-Za-z0-9]+", v)}
    return {w.rstrip("s") for w in re.findall(r"[a-z0-9]{4,}", title.lower()) if w not in skip} - STOP


STOP = {"that", "with", "this", "from", "have", "been", "after", "over", "into", "about",
        "rolls", "roll", "out", "fixes", "fixed", "warns", "warning", "flaw", "flaws", "bug", "bugs"}


def same_story(a, b, broad=()):
    """True when a news/bulletin item repeats an event already reported (same vendor, close in time).

    `b` may be any stored item, including KEV. A single shared vendor within 2 days is enough,
    except for broad vendors (many unrelated products) which need a similar headline as well."""
    if a.get("source") == b.get("source"):
        return False
    shared = set(a["matched"]) & set(b["matched"])
    if not shared:
        return False
    da, db = parse_date(a.get("published")), parse_date(b.get("published"))
    if da and db and abs(da - db) > timedelta(days=3):
        return False
    narrow = {v for v in shared if v.lower() not in broad}
    if narrow and da and db and abs(da - db) <= timedelta(days=2):
        return True
    ta, tb = tokens(a["title"], a["matched"]), tokens(b["title"], b["matched"])
    common = ta & tb
    return len(common) >= 2 and len(common) / max(1, min(len(ta), len(tb))) >= 0.5

def item_flags(feed):
    kind = feed.get("type", "rss")
    return {"news": bool(feed.get("news")), "status": kind == "status", "trusted": kind == "nvd",
            "vendors": [feed["vendor"]] if feed.get("vendor") else []}


def feed_url(feed, now, default_days):
    if feed.get("type") != "nvd":
        return feed["url"]
    start = (now - timedelta(days=feed.get("max_age_days", default_days))).strftime("%Y-%m-%dT%H:%M:%S.000")
    end = now.strftime("%Y-%m-%dT%H:%M:%S.000")
    kw = urllib.parse.quote(feed["keyword"]) if feed.get("keyword") else ""
    query = (f"virtualMatchString={urllib.parse.quote(feed['cpe'])}" if feed.get("cpe")
             else f"keywordSearch={kw}")
    return ("https://services.nvd.nist.gov/rest/json/cves/2.0?"
            f"{query}&pubStartDate={start}&pubEndDate={end}")


def main():
    cfg = load_json("config.json", None)
    if not cfg:
        print("config.json missing or invalid", file=sys.stderr)
        return 1
    timeout = cfg.get("request_timeout", 30)
    kw_re = kw_pattern(cfg["keywords"])
    sec = [s.lower() for s in cfg["security_terms"]]
    crit = [s.lower() for s in cfg.get("critical_terms", [])]
    noise = [s.lower() for s in cfg.get("noise_terms", [])]
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=cfg.get("max_age_days", 30))

    seen = load_json("seen.json", [])
    seen_set = set(seen)
    stored = load_json("incidents.json", [])
    if isinstance(stored, dict):
        incidents, updated = stored.get("items", []), stored.get("updated")
    else:
        incidents, updated = stored, None
    known = {i["id"] for i in incidents}
    matched_new = []
    news_sources = {f["name"] for f in cfg["feeds"] if f.get("news")}
    by_name = {f["name"]: f for f in cfg["feeds"]}
    before = len(incidents)
    # Re-apply the current rules to stored alerts and drop ones that no longer qualify
    def still_ok(i):
        f = by_name.get(i["source"])
        if f is None:
            return False  # feed has been removed from config
        if f.get("type") == "kev":
            return True
        probe = {"title": i["title"], "summary": i.get("summary", ""), "source": i["source"], **item_flags(f)}
        return passes(probe, cfg, kw_re, sec, crit, noise) is not None
    incidents = [i for i in incidents if still_ok(i)]
    pruned = len(incidents) != before
    if pruned:
        print(f"Pruned {before - len(incidents)} stored items that failed the current filter")

    broad = {v.lower() for v in cfg.get("broad_vendors", [])}
    merged_dupes = 0
    src_prev = {s["name"]: s for s in load_json("sources.json", {}).get("sources", [])}
    src_stats = []
    today = now.strftime("%Y-%m-%d")

    def record(feed, ok, hits=0, err=""):
        p = src_prev.get(feed["name"], {})
        src_stats.append({
            "name": feed["name"], "type": feed.get("type", "rss"), "news": bool(feed.get("news")),
            "url": feed["url"] if feed.get("type") != "nvd" else feed_url(feed, now, 30).split("&pubStart")[0],
            "status": "ok" if ok else "error", "error": err[:120],
            "last_ok": today if ok else p.get("last_ok"),
            "last_match": today if hits else p.get("last_match"),
            "matches": p.get("matches", 0) + hits,
        })

    for feed in cfg["feeds"]:
        name = feed["name"]
        try:
            if feed.get("type") == "nvd":
                time.sleep(7)  # NVD allows 5 unauthenticated requests per 30 s
            items = PARSERS[feed.get("type", "rss")](fetch(feed_url(feed, now, cfg.get("max_age_days", 30)), timeout), feed)
        except Exception as e:  # one broken feed must not stop the others
            print(f"[{name}] Error: {type(e).__name__}: {e}")
            record(feed, False, err=f"{type(e).__name__}: {e}")
            continue
        fresh = hits = 0
        flags = item_flags(feed)
        feed_cutoff = now - timedelta(days=feed.get("max_age_days", cfg.get("max_age_days", 30)))
        for it in items:
            it.update(flags)
            if it["published"] and it["published"] < feed_cutoff:
                continue
            fresh += 1
            cid = canonical_id(it)
            if cid in seen_set or cid in known:
                continue
            matched = passes(it, cfg, kw_re, sec, crit, noise)
            seen_set.add(cid)
            seen.append(cid)
            if matched is None:
                continue
            cand = {"title": it["title"], "matched": matched, "published": iso(it["published"]),
                    "source": it["source"], "kev": it["kev"]}
            dup = None
            if not (it.get("trusted") or it.get("status") or it.get("kev")):
                dup = next((o for o in incidents + matched_new if same_story(cand, o, broad)), None)
            if dup:
                merged_dupes += 1
                print(f"[{name}] Merged duplicate: '{it['title'][:80]}' ~ '{dup['title'][:80]}' ({dup['source']})")
                continue
            hits += 1
            matched_new.append({
                "id": cid, "title": it["title"], "link": it["link"], "summary": it["summary"][:500],
                "source": it["source"], "matched": matched, "published": iso(it["published"]),
                "first_seen": iso(now),
            })
        print(f"[{name}] parsed={len(items)} within_age={fresh} new_matched={hits}")
        record(feed, True, hits)

    if src_stats != list(src_prev.values()):
        save_json("sources.json", {"sources": src_stats})

    print(f"Merged {merged_dupes} duplicate alerts this run")

    def age_ok(i):
        d = parse_date(i.get("published")) or parse_date(i.get("first_seen"))
        return d is None or d >= cutoff

    merged = [i for i in incidents + matched_new if age_ok(i)]
    merged.sort(key=sort_key, reverse=True)
    merged = diversify(merged, cfg.get("max_per_source", 8), cfg.get("always_alert_sources", []), cfg.get("max_per_vendor", 4))
    merged = merged[: cfg.get("max_web_items", 50)]
    status_names = {f["name"] for f in cfg["feeds"] if f.get("type") == "status"}
    flags_changed = False
    for i in merged:
        flag = outage_only(i, cfg, status_names)
        flags_changed |= i.get("outage_only") != flag
        i["outage_only"] = flag

    seen = seen[-cfg.get("max_seen", 5000):]
    save_json("seen.json", seen)
    if matched_new or merged != incidents or updated is None or flags_changed:
        save_json("incidents.json", {"updated": iso(now), "items": merged})
    missing_feeds = not all(os.path.exists(path(f"feeds/{slug(n)}.xml"))
                            for names in cfg.get("vendor_groups", {}).values() for n in names)
    if (matched_new or pruned or flags_changed or not os.path.exists(path("feed.xml")) or missing_feeds
            or not os.path.exists(path("feeds/status.xml"))):
        main_items = [i for i in merged if not i["outage_only"]]
        write_feed(main_items, cfg)
        n = write_filtered_feeds(main_items, cfg)
        write_feed([i for i in merged if i["source"] in status_names], cfg, "feeds/status.xml",
                   "MSP Alerts: vendor status incidents",
                   "Service outages from vendor status pages. Not security alerts unless the text says so.")
        print(f"feed.xml written ({len(merged)} items) plus {n} filtered feeds")
    else:
        print("Quiet run: no new matches, feed.xml unchanged")
    print(f"Total new matched: {len(matched_new)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
