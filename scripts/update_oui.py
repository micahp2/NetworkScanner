#!/usr/bin/env python3
"""Rebuild services/Data/oui.tsv.gz from the IEEE registries (MA-L, MA-M and MA-S)."""
import csv
import gzip
import io
import pathlib
import urllib.request

SOURCES = ("oui/oui.csv", "oui28/mam.csv", "oui36/oui36.csv")
TARGET = pathlib.Path(__file__).resolve().parent.parent / "services" / "Data" / "oui.tsv.gz"

entries = {}
for source in SOURCES:
    request = urllib.request.Request(f"https://standards-oui.ieee.org/{source}",
                                     headers={"User-Agent": "Mozilla/5.0 (compatible; oui-update)"})
    with urllib.request.urlopen(request, timeout=120) as response:
        text = response.read().decode("utf-8-sig")
    for row in csv.DictReader(io.StringIO(text)):
        name = " ".join(row["Organization Name"].split())
        # "IEEE Registration Authority" marks a block that is split up in MA-M and MA-S.
        if name and name != "IEEE Registration Authority":
            entries[row["Assignment"].strip().upper()] = name

body = "".join(f"{prefix}\t{name}\n" for prefix, name in sorted(entries.items()))
TARGET.parent.mkdir(exist_ok=True)
TARGET.write_bytes(gzip.compress(body.encode("utf-8"), 9, mtime=0))
print(f"{len(entries)} prefixes, {TARGET.stat().st_size} bytes")
