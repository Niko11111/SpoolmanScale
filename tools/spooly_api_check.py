#!/usr/bin/env python3
"""Checks that Spooly still answers every Spoolman route the scale relies on.

Run it before and after Spooly ships a release: each line says whether a route
or a field behaves as the firmware expects (ok), behaves differently but
harmlessly (changed), or breaks the scale (FAIL). The read checks change
nothing. --write also exercises the write paths on one dedicated spool
("SpoolmanScale check" / "API check"), which is archived again at the end.

  python3 tools/spooly_api_check.py                     # read only
  python3 tools/spooly_api_check.py --write --save a.json
  python3 tools/spooly_api_check.py --write --compare a.json

The key is read from ~/.config/spoolmanscale/spooly_live.env (--env for
another account) and is never printed.
"""
import argparse
import json
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from spooly_http import DEFAULT_ENV_PATH, NO_KEY, Client, load_env  # noqa: E402

CHECK_VENDOR = "SpoolmanScale check"
CHECK_FILAMENT = "API check"
CHECK_SPOOL_WEIGHT_G = 200
CHECK_INITIAL_WEIGHT_G = 1000
CHECK_TAG_UID = "04C0FFEE5C0A1E"     # 7-byte NTAG form, no real tag carries it
CHECK_UNKNOWN_LOCATION = "SpoolmanScale check nowhere"
WEIGHT_TOLERANCE_G = 0.5
UNKNOWN_SPOOL_ID = 999999

STORED, DROPPED = "stored", "dropped"
OK, CHANGED, FAIL = "ok", "changed", "FAIL"


# ---------------------------------------------------------------- pure rules

def values_match(sent, stored):
    """True when the stored value is what was sent, allowing for the forms a
    server may normalise to: rounded weights, a JSON-quoted extra value, an
    ISO time with or without milliseconds."""
    if isinstance(sent, (int, float)) and isinstance(stored, (int, float)):
        return abs(float(sent) - float(stored)) <= WEIGHT_TOLERANCE_G
    if isinstance(sent, str) and isinstance(stored, str):
        return _normalise_text(sent) == _normalise_text(stored)
    return sent == stored


def _normalise_text(text):
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1]
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return moment.replace(microsecond=0).isoformat()
    except ValueError:
        return text


def field_verdict(expect, sent, stored):
    """expect is STORED or DROPPED. A field the scale needs that is dropped
    fails; a field known to be dropped that now sticks is only a change."""
    observed = STORED if values_match(sent, stored) else DROPPED
    if observed == expect:
        return OK
    return FAIL if expect == STORED else CHANGED


def status_verdict(wanted, status):
    wanted_set = wanted if isinstance(wanted, (tuple, list, set)) else (wanted,)
    return OK if status in wanted_set else FAIL


def compare_snapshots(old, new):
    """Lines whose verdict moved between two saved runs, plus vanished or new checks."""
    moved = []
    for name in sorted(set(old) | set(new)):
        before = old.get(name, {}).get("verdict", "-")
        after = new.get(name, {}).get("verdict", "-")
        if before != after:
            moved.append((name, before, after))
    return moved


# ---------------------------------------------------------------- report

class Report:
    def __init__(self):
        self.results = {}

    def add(self, name, verdict, detail=""):
        self.results[name] = {"verdict": verdict, "detail": detail}
        print(f"  {verdict:<8} {name:<34} {detail}")

    def failed(self):
        return [name for name, r in self.results.items() if r["verdict"] == FAIL]


def _short(body, limit=90):
    text = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)
    return text if len(text) <= limit else text[:limit] + "..."


# ---------------------------------------------------------------- read checks

def check_service(client, report):
    reply = client.get("/health")
    healthy = reply.status == 200 and isinstance(reply.body, dict) \
        and reply.body.get("status") == "healthy"
    report.add("health", OK if healthy else FAIL, f"{reply.status} {_short(reply.body)}")
    reply = client.get("/info")
    server = (reply.body or {}).get("server", {}) if isinstance(reply.body, dict) else {}
    version = reply.body.get("version", "?") if isinstance(reply.body, dict) else "?"
    named = reply.status == 200 and bool(server.get("name"))
    report.add("info names the server", OK if named else FAIL,
               f"{server.get('name', '?')} {version}")
    return version


def check_spool_list(client, report):
    reply = client.get("/spool?allow_archived=false")
    if reply.status != 200 or not isinstance(reply.body, list):
        report.add("spool list", FAIL, f"{reply.status} {_short(reply.body)}")
        return []
    needed = ("id", "filament", "remaining_weight", "tags", "url")
    lacking = [s.get("id") for s in reply.body if any(k not in s for k in needed)]
    report.add("spool list", FAIL if lacking else OK,
               f"{len(reply.body)} spools" + (f", missing fields on {lacking[:5]}" if lacking else ""))
    newest = client.get("/spool?allow_archived=false&limit=1&sort=id:desc")
    top = max((s["id"] for s in reply.body), default=None)
    got = newest.body[0]["id"] if newest.status == 200 and newest.body else None
    report.add("newest spool (sort, limit)", OK if got == top else FAIL, f"expected {top}, got {got}")
    return reply.body


def check_lookups(client, report):
    reply = client.get(f"/spool/{UNKNOWN_SPOOL_ID}")
    report.add("unknown spool is 404", status_verdict(404, reply.status), str(reply.status))
    reply = client.get("/location")
    is_list = reply.status == 200 and isinstance(reply.body, list)
    locations = reply.body if is_list else []
    report.add("locations", OK if is_list else FAIL,
               f"{len(reply.body)} places" if is_list else f"{reply.status}")
    reply = client.get("/field/spool")
    keys = [f.get("key") for f in reply.body] if isinstance(reply.body, list) else []
    report.add("extra field last_dried", OK if "last_dried" in keys else FAIL, ", ".join(keys))
    reply = client.get("/tag/reader")
    report.add("native tags (tag/reader)", status_verdict(200, reply.status), str(reply.status))
    reply = client.get(f"/spool?allow_archived=false&tag={CHECK_TAG_UID}")
    empty = reply.status == 200 and reply.body == []
    report.add("tag filter, unknown uid", OK if empty else FAIL, f"{reply.status} {_short(reply.body)}")
    return locations


def check_catalogue(client, report):
    reply = client.get("/external/manufacturer")
    count = len(reply.body) if isinstance(reply.body, list) else 0
    report.add("catalogue makers", OK if reply.status == 200 and count else FAIL, f"{count} makers")
    reply = client.get("/external/filament?manufacturer=Bambu%20Lab&material=PLA")
    count = len(reply.body) if isinstance(reply.body, list) else 0
    report.add("catalogue by maker+material", OK if reply.status == 200 and count else FAIL,
               f"{count} entries")
    # Spooly offers only the short catalogue form (404 here, 02.12.2026). The
    # scale detects that and searches the maker list instead (SM_FDB_LIGHT in
    # spoolman_filament.cpp), so a 404 is expected and a 200 only news.
    reply = client.get("/external/filament/search?limit=20&query=Bambu%20Lab%20PLA%20Basic")
    report.add("catalogue word search", OK if reply.status == 404 else CHANGED,
               f"{reply.status} {_short(reply.body, 60)}")
    reply = client.get("/external/material")
    report.add("catalogue materials", status_verdict(200, reply.status), str(reply.status))


def check_access(client, report):
    reply = client.get("/spool", api_key=NO_KEY)
    report.add("no key is 401", status_verdict(401, reply.status), f"{reply.status} {_short(reply.body, 60)}")
    reply = client.get("/spool", api_key="spoolmanscale-check-wrong-key")
    report.add("wrong key is 401", status_verdict(401, reply.status), f"{reply.status} {_short(reply.body, 60)}")


# ---------------------------------------------------------------- write checks

def find_or_create(client, kind, match, payload):
    """Returns (id, created) for the first entry of /<kind> that match()
    accepts, creating it from payload when there is none."""
    list_path = "/spool?allow_archived=true" if kind == "spool" else f"/{kind}"
    reply = client.get(list_path)
    for entry in reply.body if isinstance(reply.body, list) else []:
        if match(entry):
            return entry["id"], False
    created = client.call("POST", f"/{kind}", payload)
    if created.status not in (200, 201):
        raise SystemExit(f"creating the check {kind} failed: {created.status} {_short(created.body)}")
    return created.body["id"], True


def ensure_check_spool(client, report):
    vendor_id, v_new = find_or_create(
        client, "vendor", lambda v: v.get("name") == CHECK_VENDOR,
        {"name": CHECK_VENDOR, "empty_spool_weight": CHECK_SPOOL_WEIGHT_G})
    filament_id, f_new = find_or_create(
        client, "filament", lambda f: f.get("name") == CHECK_FILAMENT
        and (f.get("vendor") or {}).get("id") == vendor_id,
        {"name": CHECK_FILAMENT, "vendor_id": vendor_id, "material": "PLA", "density": 1.24,
         "diameter": 1.75, "weight": CHECK_INITIAL_WEIGHT_G,
         "spool_weight": CHECK_SPOOL_WEIGHT_G, "color_hex": "888888"})
    spool_id, s_new = find_or_create(
        client, "spool", lambda s: (s.get("filament") or {}).get("id") == filament_id,
        {"filament_id": filament_id, "initial_weight": CHECK_INITIAL_WEIGHT_G,
         "spool_weight": CHECK_SPOOL_WEIGHT_G, "remaining_weight": CHECK_INITIAL_WEIGHT_G})
    made = [n for n, new in (("vendor", v_new), ("filament", f_new), ("spool", s_new)) if new]
    report.add("check spool", OK, f"id {spool_id}" + (f", created {', '.join(made)}" if made else ""))
    return spool_id, filament_id, vendor_id


def patch_and_read(client, spool_id, payload):
    reply = client.call("PATCH", f"/spool/{spool_id}", payload)
    after = client.get(f"/spool/{spool_id}")
    return reply.status, after.body if isinstance(after.body, dict) else {}


def check_field(client, report, spool_id, case):
    """case: (name, payload, [(field path, expectation)])."""
    name, payload, expectations = case
    status, stored = patch_and_read(client, spool_id, payload)
    if status not in (200, 204):
        report.add(name, FAIL, f"PATCH {status}")
        return
    for path, expect in expectations:
        sent, got = _dig(payload, path), _dig(stored, path)
        report.add(f"{name}: {path}", field_verdict(expect, sent, got), f"sent {sent!r}, stored {got!r}")


def _dig(doc, path):
    for part in path.split("."):
        doc = doc.get(part) if isinstance(doc, dict) else None
    return doc


def field_cases(location):
    stamp = datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
    cases = [
        ("reactivate", {"archived": False, "remaining_weight": 500},
         [("archived", STORED), ("remaining_weight", STORED)]),
        # last_used was dropped up to Spooly 10.2.2 and is kept since 10.3.1.
        ("weigh", {"remaining_weight": 432, "last_used": stamp},
         [("remaining_weight", STORED), ("last_used", STORED)]),
        ("initial weight", {"initial_weight": 1000, "remaining_weight": 600},
         [("initial_weight", STORED), ("remaining_weight", STORED)]),
        ("spool weight", {"spool_weight": 210}, [("spool_weight", STORED)]),
        ("price", {"price": 12.34}, [("price", STORED)]),
        ("dried", {"extra": {"last_dried": json.dumps(stamp)}}, [("extra.last_dried", STORED)]),
        ("location cleared", {"location": None}, [("location", STORED)]),
    ]
    if location:
        cases.append(("location", {"location": location}, [("location", STORED)]))
    return cases


def check_measure(client, report, spool_id):
    gross_g = 700
    client.call("PATCH", f"/spool/{spool_id}", {"spool_weight": CHECK_SPOOL_WEIGHT_G})
    reply = client.call("PUT", f"/spool/{spool_id}/measure", {"weight": gross_g})
    stored = client.get(f"/spool/{spool_id}").body or {}
    want = gross_g - CHECK_SPOOL_WEIGHT_G
    got = stored.get("remaining_weight")
    verdict = OK if reply.status in (200, 204) and values_match(want, got) else FAIL
    report.add("measure (gross weight)", verdict, f"{reply.status}, remaining {got}, expected {want}")


def check_unknown_location(client, report, spool_id):
    reply = client.call("PATCH", f"/spool/{spool_id}", {"location": CHECK_UNKNOWN_LOCATION})
    # Spooly creates places only in its web page and refuses an unknown one
    # (400, 30.11.2026). The scale offers only places from GET /location.
    report.add("unknown location refused", OK if reply.status == 400 else CHANGED,
               f"{reply.status} {_short(reply.body, 60)}")


def _holds_tag(spool, uid):
    plain = uid.replace(":", "").upper()
    return any(str(t.get("uid", "")).replace(":", "").upper() == plain
               for t in spool.get("tags") or [])


def check_tags(client, report, spool_id):
    client.call("DELETE", f"/spool/{spool_id}/tag/{CHECK_TAG_UID}")  # left over from an aborted run
    reply = client.call("POST", f"/spool/{spool_id}/tag", {"uid": CHECK_TAG_UID, "format": "ntag"})
    linked = _holds_tag(client.get(f"/spool/{spool_id}").body or {}, CHECK_TAG_UID)
    report.add("tag link", OK if reply.status in (200, 201) and linked else FAIL,
               f"{reply.status}, in tags: {linked}")
    found = client.get(f"/spool?allow_archived=false&tag={CHECK_TAG_UID}")
    ids = [s.get("id") for s in found.body] if isinstance(found.body, list) else []
    report.add("find spool by tag", OK if ids == [spool_id] else FAIL, f"{found.status} {ids}")
    scan = client.call("POST", "/tag/scan", {"uid": CHECK_TAG_UID, "reader_id": "spoolmanscale-check",
                                             "name": "API check", "format": "ntag"})
    report.add("tag scan", status_verdict((200, 201), scan.status), f"{scan.status} {_short(scan.body, 60)}")
    reply = client.call("DELETE", f"/spool/{spool_id}/tag/{CHECK_TAG_UID}")
    gone = not _holds_tag(client.get(f"/spool/{spool_id}").body or {}, CHECK_TAG_UID)
    report.add("tag unlink", OK if reply.status in (200, 204) and gone else FAIL,
               f"{reply.status}, gone: {gone}")


def check_shared_weights(client, report, filament_id, vendor_id):
    """The empty-spool weight the scale learns goes to the filament and the maker too."""
    for kind, entry_id, field in (("filament", filament_id, "spool_weight"),
                                  ("vendor", vendor_id, "empty_spool_weight")):
        sent = CHECK_SPOOL_WEIGHT_G + 1
        reply = client.call("PATCH", f"/{kind}/{entry_id}", {field: sent})
        stored = _dig(client.get(f"/{kind}/{entry_id}").body or {}, field)
        verdict = field_verdict(STORED, sent, stored) if reply.status in (200, 204) else FAIL
        report.add(f"{kind} {field}", verdict, f"PATCH {reply.status}, stored {stored!r}")
        client.call("PATCH", f"/{kind}/{entry_id}", {field: CHECK_SPOOL_WEIGHT_G})


def check_empty_and_archive(client, report, spool_id):
    # Spooly archives a spool that reaches 0 g on its own (auto_archive_empty,
    # on by default). The scale then no longer finds it by tag: worth knowing.
    _, stored = patch_and_read(client, spool_id, {"remaining_weight": 0})
    report.add("0 g archives the spool", OK if stored.get("archived") is True else CHANGED,
               f"archived {stored.get('archived')!r}")
    _, stored = patch_and_read(client, spool_id, {"archived": True})
    report.add("archive", OK if stored.get("archived") is True else FAIL,
               f"archived {stored.get('archived')!r}")


def run_write_checks(client, report, locations):
    spool_id, filament_id, vendor_id = ensure_check_spool(client, report)
    place = next((p for p in locations if isinstance(p, str) and p), "")
    for case in field_cases(place):
        check_field(client, report, spool_id, case)
    check_unknown_location(client, report, spool_id)
    check_measure(client, report, spool_id)
    check_tags(client, report, spool_id)
    check_shared_weights(client, report, filament_id, vendor_id)
    check_empty_and_archive(client, report, spool_id)


# ---------------------------------------------------------------- main

def parse_args():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--env", default=DEFAULT_ENV_PATH, help="env file with *_URL and *_KEY")
    parser.add_argument("--write", action="store_true", help="also exercise the write paths")
    parser.add_argument("--save", help="write the results as JSON to this file")
    parser.add_argument("--compare", help="show what moved against an earlier --save")
    return parser.parse_args()


def print_comparison(path, report, version):
    with open(path, encoding="utf-8") as old_file:
        old = json.load(old_file)
    print(f"\nAgainst {path} (server {old.get('_server_version', '?')} -> {version}):")
    moved = compare_snapshots(old.get("results", {}), report.results)
    for name, before, after in moved:
        print(f"  {name:<40} {before} -> {after}")
    if not moved:
        print("  nothing moved")


def main():
    args = parse_args()
    base_url, api_key = load_env(args.env)
    client = Client(base_url, api_key)
    report = Report()
    print(f"Spooly API check against {base_url} ({'read and write' if args.write else 'read only'})")
    version = check_service(client, report)
    check_spool_list(client, report)
    locations = check_lookups(client, report)
    check_catalogue(client, report)
    check_access(client, report)
    if args.write:
        run_write_checks(client, report, locations)
    if args.compare:
        print_comparison(args.compare, report, version)
    if args.save:
        with open(args.save, "w", encoding="utf-8") as out:
            json.dump({"_server_version": version, "results": report.results}, out, indent=1)
    failed = report.failed()
    print(f"\n{len(report.results)} checks, {len(failed)} failed" + (f": {', '.join(failed)}" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
