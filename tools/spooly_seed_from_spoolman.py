#!/usr/bin/env python3
"""Copies chosen spools from a Spoolman server into a Spooly account, for tests.

Makers and filaments are matched by name and created when missing; the spool
gets its weights, price, drying date and, if Spooly knows the place, its
location. Tags are copied only for the ids given with --tags-for, so the other
spools can be linked at the scale. The Spoolman side is only read.

  python3 tools/spooly_seed_from_spoolman.py 16 297 7 --tags-for 16 297
  python3 tools/spooly_seed_from_spoolman.py 16 --dry-run

A map of Spoolman id to Spooly id is kept next to the key, so a second run
skips spools it copied before.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from spooly_http import DEFAULT_ENV_PATH, Client, load_env  # noqa: E402

DEFAULT_SOURCE_URL = "http://192.168.4.100:7912"
MAP_PATH = os.path.expanduser("~/.config/spoolmanscale/spooly_seed_map.json")
FILAMENT_FIELDS = ("material", "density", "diameter", "weight", "spool_weight", "color_hex",
                   "multi_color_hexes", "multi_color_direction", "article_number",
                   "settings_extruder_temp", "settings_bed_temp")


def same_name(a, b):
    return (a or "").strip().casefold() == (b or "").strip().casefold()


def filament_matches(candidate, source, vendor_id):
    return ((candidate.get("vendor") or {}).get("id") == vendor_id
            and same_name(candidate.get("name"), source.get("name"))
            and same_name(candidate.get("material"), source.get("material"))
            and same_name(candidate.get("color_hex"), source.get("color_hex")))


def filament_payload(source, vendor_id):
    payload = {"name": source["name"], "vendor_id": vendor_id}
    payload.update({k: source[k] for k in FILAMENT_FIELDS if source.get(k) not in (None, "")})
    drying = (source.get("extra") or {}).get("drying")
    if drying:
        payload["extra"] = {"drying": drying}
    return payload


def spool_payload(source, filament_id, places):
    payload = {"filament_id": filament_id,
               "initial_weight": source.get("initial_weight") or source["filament"].get("weight"),
               "remaining_weight": source.get("remaining_weight")}
    if source.get("spool_weight"):
        payload["spool_weight"] = source["spool_weight"]
    price = source.get("price") or source["filament"].get("price")
    if price:
        payload["price"] = price
    if source.get("location") in places:
        payload["location"] = source["location"]
    last_dried = (source.get("extra") or {}).get("last_dried")
    if last_dried and last_dried not in ('""', "null"):
        payload["extra"] = {"last_dried": last_dried}
    return payload


class Seeder:
    def __init__(self, source, target, dry_run):
        self.source, self.target, self.dry_run = source, target, dry_run
        self.vendors = target.get("/vendor").body or []
        self.filaments = target.get("/filament").body or []
        self.places = target.get("/location").body or []

    def create(self, kind, payload):
        if self.dry_run:
            return {"id": f"new {kind}", **payload}
        reply = self.target.call("POST", f"/{kind}", payload)
        if reply.status not in (200, 201):
            raise SystemExit(f"creating {kind} {payload.get('name', '')} failed: {reply.status} {reply.body}")
        return reply.body

    def vendor_id(self, vendor):
        found = next((v for v in self.vendors if same_name(v.get("name"), vendor.get("name"))), None)
        if not found:
            found = self.create("vendor", {"name": vendor["name"],
                                           "empty_spool_weight": vendor.get("empty_spool_weight")})
            self.vendors.append(found)
        return found["id"]

    def filament_id(self, filament):
        vendor_id = self.vendor_id(filament.get("vendor") or {"name": "Unknown"})
        found = next((f for f in self.filaments if filament_matches(f, filament, vendor_id)), None)
        if not found:
            found = self.create("filament", filament_payload(filament, vendor_id))
            found.setdefault("vendor", {"id": vendor_id})
            self.filaments.append(found)
        return found["id"]

    def copy_spool(self, spool, with_tags):
        created = self.create("spool", spool_payload(spool, self.filament_id(spool["filament"]), self.places))
        copied = 0
        for tag in spool.get("tags") or [] if with_tags else []:
            if self.dry_run:
                copied += 1
                continue
            reply = self.target.call("POST", f"/spool/{created['id']}/tag",
                                     {"uid": tag["uid"], "format": tag.get("format", "")})
            copied += reply.status in (200, 201)
            if reply.status not in (200, 201):
                print(f"    tag {tag['uid']} refused: {reply.status} {reply.body}")
        return created, copied


def load_map():
    try:
        with open(MAP_PATH, encoding="utf-8") as map_file:
            return json.load(map_file)
    except FileNotFoundError:
        return {}


def save_map(mapping):
    with open(MAP_PATH, "w", encoding="utf-8") as map_file:
        json.dump(mapping, map_file, indent=1)
    os.chmod(MAP_PATH, 0o600)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("ids", nargs="+", type=int, help="Spoolman spool ids to copy")
    parser.add_argument("--tags-for", nargs="*", type=int, default=[], help="ids whose tags are copied")
    parser.add_argument("--source", default=DEFAULT_SOURCE_URL, help="Spoolman address, read only")
    parser.add_argument("--env", default=DEFAULT_ENV_PATH, help="env file of the Spooly account")
    parser.add_argument("--dry-run", action="store_true", help="show what would be created")
    return parser.parse_args()


def main():
    args = parse_args()
    target = Client(*load_env(args.env))
    source = Client(args.source, "")
    seeder = Seeder(source, target, args.dry_run)
    mapping = load_map()
    for spool_id in args.ids:
        key = f"{args.source}#{spool_id}"
        if key in mapping and target.get(f"/spool/{mapping[key]}").status == 200:
            print(f"  #{spool_id:<4} already in Spooly as id {mapping[key]}, skipped")
            continue
        reply = source.get(f"/spool/{spool_id}")
        if reply.status != 200:
            print(f"  #{spool_id:<4} not readable from {args.source}: {reply.status}")
            continue
        spool = reply.body
        created, tags = seeder.copy_spool(spool, spool_id in args.tags_for)
        if not args.dry_run:
            mapping[key] = created["id"]
            save_map(mapping)
        filament = spool["filament"]
        print(f"  #{spool_id:<4} -> Spooly {created['id']}: {(filament.get('vendor') or {}).get('name')} "
              f"{filament.get('name')}, {spool.get('remaining_weight', 0):.0f} g, "
              f"{tags} tags, place {created.get('location') or '-'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
