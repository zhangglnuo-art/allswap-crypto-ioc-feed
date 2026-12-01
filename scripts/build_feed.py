#!/usr/bin/env python3
"""
Deterministic MISP Feed, CSV, and Freetext Generator for OFAC Digital Currency Sanctions IOCs.
Source: U.S. Department of the Treasury (https://www.treasury.gov/ofac/downloads/sanctions/1.0/sdn_advanced.xml)
Curated & validated by AllSwap Security Labs (https://allswap.io/tools/address-validator).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import html
import json
import os
import re
import time
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import datetime, timezone

OFAC_XML_URL = "https://www.treasury.gov/ofac/downloads/sanctions/1.0/sdn_advanced.xml"
NAMESPACE_UUID = uuid.UUID("a4b8f190-7d3c-4f2b-9e6a-112233445566")
ORGC_NAME = "AllSwap Security Labs"
ORGC_UUID = str(uuid.uuid5(NAMESPACE_UUID, "orgc:allswap-security-labs"))

# Map OFAC digital currency tickers to valid MISP 'Financial fraud' Attribute types
# Verified against MISP PyMISP describeTypes.json:
# ["btc","dash","xmr","iban","bic","bank-account-nr","aba-rtn","bin","cc-number","prtn","phone-number","comment","text","other","hex","anonymised"]
MISP_CRYPTO_TYPES = {
    "XBT": "btc",
    "DASH": "dash",
    "XMR": "xmr",
}


def clean_text(raw: str) -> str:
    return re.sub(r"\s+", " ", (raw or "").strip())


def parse_ofac_digital_currencies(xml_path: str) -> tuple[str, list[dict]]:
    ft_types: dict[str, str] = {}
    records: list[dict] = []
    publish_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    seen_pairs: set[tuple[str, str, str]] = set()

    for _, elem in ET.iterparse(xml_path, events=("end",)):
        tag = elem.tag.split("}")[-1]
        if tag == "DateOfIssue":
            yr = md = dy = ""
            for child in elem:
                ctag = child.tag.split("}")[-1]
                if ctag == "Year" and child.text:
                    yr = child.text.strip()
                elif ctag == "Month" and child.text:
                    md = child.text.strip().zfill(2)
                elif ctag == "Day" and child.text:
                    dy = child.text.strip().zfill(2)
            if yr and md and dy:
                publish_date = f"{yr}-{md}-{dy}"
            elem.clear()
        elif tag == "FeatureType":
            fid = elem.attrib.get("ID", "")
            txt = clean_text("".join(elem.itertext()))
            if "Digital Currency Address" in txt:
                ft_types[fid] = txt
            elem.clear()
        elif tag == "DistinctParty":
            fixed_ref = elem.attrib.get("FixedRef", "")
            names = [
                clean_text("".join(n.itertext()))
                for n in elem.iter()
                if n.tag.split("}")[-1] == "DocumentedName"
            ]
            entity_name = names[0] if names else f"OFAC-SDN-{fixed_ref}"

            for feat in elem.iter():
                if feat.tag.split("}")[-1] != "Feature":
                    continue
                ftid = feat.attrib.get("FeatureTypeID", "")
                if ftid not in ft_types:
                    continue
                label = ft_types[ftid]
                ticker = label.split("-")[-1].strip().upper()
                for vd in feat.iter():
                    if vd.tag.split("}")[-1] == "VersionDetail" and vd.text:
                        addr = vd.text.strip()
                        if not addr or len(addr) < 10:
                            continue
                        dedup_key = (ticker, addr, fixed_ref)
                        if dedup_key in seen_pairs:
                            continue
                        seen_pairs.add(dedup_key)
                        records.append(
                            {
                                "ticker": ticker,
                                "label": label,
                                "address": addr,
                                "fixed_ref": fixed_ref,
                                "entity": entity_name,
                            }
                        )
            elem.clear()
        elif tag in ("ReferenceValueSets",):
            # Keep memory small while preserving FeatureType until parsed
            pass

    return publish_date, records


def build_outputs(xml_path: str, out_dir: str) -> dict:
    publish_date, records = parse_ofac_digital_currencies(xml_path)
    ts_epoch = str(int(time.time()))

    by_ticker: dict[str, list[dict]] = defaultdict(list)
    for rec in records:
        by_ticker[rec["ticker"]].append(rec)

    misp_dir = os.path.join(out_dir, "misp")
    csv_dir = os.path.join(out_dir, "csv")
    freetext_dir = os.path.join(out_dir, "freetext")
    for d in (misp_dir, csv_dir, freetext_dir):
        os.makedirs(d, exist_ok=True)

    # Remove stale UUID json files
    for fname in os.listdir(misp_dir):
        if fname.endswith(".json") and fname != "manifest.json":
            os.remove(os.path.join(misp_dir, fname))

    manifest: dict[str, dict] = {}
    hash_rows: list[tuple[str, str]] = []
    unique_addresses: set[str] = set()

    for ticker in sorted(by_ticker.keys()):
        items = sorted(by_ticker[ticker], key=lambda x: (x["address"], x["fixed_ref"]))
        event_uuid = str(uuid.uuid5(NAMESPACE_UUID, f"event:ofac:{ticker}"))
        misp_attr_type = MISP_CRYPTO_TYPES.get(ticker, "other")

        attributes = []
        seen_attr_vals: set[str] = set()
        for item in items:
            val = item["address"]
            if val in seen_attr_vals:
                continue
            seen_attr_vals.add(val)
            unique_addresses.add(val)

            attr_uuid = str(uuid.uuid5(NAMESPACE_UUID, f"attr:{ticker}:{val}"))
            comment = (
                f"OFAC SDN {item['label']} | Entity: {item['entity']} | "
                f"SDN Ref: {item['fixed_ref']} | Source: U.S. Treasury OFAC"
            )
            attributes.append(
                {
                    "uuid": attr_uuid,
                    "category": "Financial fraud",
                    "type": misp_attr_type,
                    "value": val,
                    "to_ids": False,
                    "distribution": "5",
                    "timestamp": ts_epoch,
                    "comment": comment,
                }
            )
            val_md5 = hashlib.md5(val.encode("utf-8")).hexdigest()
            hash_rows.append((val_md5, event_uuid))

        info = f"AllSwap OSINT Crypto IOCs - OFAC Sanctioned {ticker} Addresses ({len(attributes)})"
        tags = [
            {"name": "tlp:clear", "colour": "#ffffff"},
            {"name": "osint:source-type=\"official-sanctions-list\"", "colour": "#004c99"},
        ]
        orgc = {"name": ORGC_NAME, "uuid": ORGC_UUID}

        manifest[event_uuid] = {
            "Orgc": orgc,
            "Tag": tags,
            "analysis": "2",
            "date": publish_date,
            "info": info,
            "threat_level_id": "2",
            "timestamp": ts_epoch,
        }

        event_payload = {
            "Event": {
                "uuid": event_uuid,
                "info": info,
                "date": publish_date,
                "analysis": "2",
                "threat_level_id": "2",
                "published": True,
                "distribution": "3",
                "timestamp": ts_epoch,
                "Orgc": orgc,
                "Tag": tags,
                "Attribute": attributes,
            }
        }
        with open(os.path.join(misp_dir, f"{event_uuid}.json"), "w", encoding="utf-8", newline="\n") as fh:
            json.dump(event_payload, fh, indent=2)

    with open(os.path.join(misp_dir, "manifest.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(manifest, fh, indent=2)

    with open(os.path.join(misp_dir, "hashes.csv"), "w", encoding="utf-8", newline="\n") as fh:
        for h, euuid in sorted(hash_rows):
            fh.write(f"{h},{euuid}\n")

    with open(os.path.join(csv_dir, "ofac_digital_currency_addresses.csv"), "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["ticker", "misp_type", "address", "sdn_ref", "entity_name", "source"])
        for ticker in sorted(by_ticker.keys()):
            mtype = MISP_CRYPTO_TYPES.get(ticker, "other")
            for item in sorted(by_ticker[ticker], key=lambda x: (x["address"], x["fixed_ref"])):
                writer.writerow([ticker, mtype, item["address"], item["fixed_ref"], item["entity"], "OFAC SDN"])

    with open(os.path.join(freetext_dir, "addresses.txt"), "w", encoding="utf-8", newline="\n") as fh:
        for addr in sorted(unique_addresses):
            fh.write(addr + "\n")

    render_html_pages(out_dir, misp_dir, publish_date, by_ticker, len(unique_addresses), manifest)
    return {
        "publish_date": publish_date,
        "events": len(manifest),
        "records": len(records),
        "unique_addresses": len(unique_addresses),
    }


def render_html_pages(
    out_dir: str,
    misp_dir: str,
    publish_date: str,
    by_ticker: dict[str, list[dict]],
    unique_count: int,
    manifest: dict[str, dict],
) -> None:
    rows = "".join(
        f"<tr><td><code>{html.escape(t)}</code></td>"
        f"<td><code>{html.escape(MISP_CRYPTO_TYPES.get(t, 'other'))}</code></td>"
        f"<td>{len({x['address'] for x in by_ticker[t]})}</td></tr>\n"
        for t in sorted(by_ticker.keys())
    )
    page_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AllSwap Crypto Sanctions &amp; Address IOC MISP Feed</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 860px; margin: 2rem auto; padding: 0 1rem; color: #0f172a; line-height: 1.6; }}
    h1, h2 {{ color: #0f172a; }}
    code {{ background: #f1f5f9; padding: 0.15rem 0.35rem; border-radius: 4px; }}
    table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 0.45rem 0.7rem; text-align: left; }}
    th {{ background: #f8fafc; }}
    .box {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 1rem; margin: 1rem 0; }}
    a {{ color: #0369a1; }}
  </style>
</head>
<body>
  <h1>AllSwap Crypto Sanctions &amp; Address IOC MISP Feed</h1>
  <p>Automated, zero-false-positive open-source MISP threat-intelligence feed aggregating verified cryptocurrency addresses from the official U.S. Department of the Treasury OFAC Specially Designated Nationals (SDN) XML dataset.</p>
  <div class="box">
    <strong>Last OFAC Issue Date:</strong> {html.escape(publish_date)} &bull;
    <strong>MISP Events:</strong> {len(manifest)} &bull;
    <strong>Unique Sanctioned Addresses:</strong> {unique_count} &bull;
    <strong>License:</strong> CC BY 4.0
  </div>
  <h2>Machine-Readable Feed Endpoints</h2>
  <ul>
    <li>MISP Feed Manifest: <a href="./manifest.json">manifest.json</a></li>
    <li>MISP Attribute Cache Hashes: <a href="./hashes.csv">hashes.csv</a></li>
    <li>CSV Export: <a href="../csv/ofac_digital_currency_addresses.csv">ofac_digital_currency_addresses.csv</a></li>
    <li>Freetext Address List: <a href="../freetext/addresses.txt">addresses.txt</a></li>
  </ul>
  <h2>Address Validation &amp; Methodology</h2>
  <p>Validate wallet checksums, mandatory Destination Tags/Memos, and lookalike poisoning risks via the <a href="https://allswap.io/tools/address-validator">AllSwap Multi-Chain Address &amp; Memo Validator</a> and explore cross-chain settlement security guides at <a href="https://allswap.io/learn">AllSwap Learning Center</a>.</p>
  <h2>Coverage by Currency Ticker</h2>
  <table>
    <thead><tr><th>Ticker</th><th>MISP Attribute Type</th><th>Unique Addresses</th></tr></thead>
    <tbody>
      {rows}
    </tbody>
  </table>
</body>
</html>
"""
    with open(os.path.join(misp_dir, "index.html"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(page_html)

    root_html = page_html.replace("./manifest.json", "./misp/manifest.json").replace("./hashes.csv", "./misp/hashes.csv").replace("../csv/", "./csv/").replace("../freetext/", "./freetext/")
    with open(os.path.join(out_dir, "index.html"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(root_html)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build MISP, CSV, and freetext crypto IOC feed from OFAC SDN XML.")
    parser.add_argument("--xml", default="", help="Path to local sdn_advanced.xml (downloads from treasury.gov if omitted)")
    parser.add_argument("--out", default="docs", help="Output directory (default: docs)")
    args = parser.parse_args()

    xml_path = args.xml
    if not xml_path:
        xml_path = "sdn_advanced.xml"
        req = urllib.request.Request(OFAC_XML_URL, headers={"User-Agent": "allswap-crypto-ioc-feed/1.0"})
        with urllib.request.urlopen(req, timeout=120) as resp, open(xml_path, "wb") as out_fh:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                out_fh.write(chunk)

    summary = build_outputs(xml_path, args.out)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
