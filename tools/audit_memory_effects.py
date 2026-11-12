"""Inventory recovered native-memory effects without silently hiding any region.

This is evidence collection, not an equivalence certificate. In particular,
unmapped addresses are not assumed to be private stack and image reads are not
assumed immutable. Caller-visible effects require an explicit ABI contract.
"""
import argparse
from collections import Counter
import json
from pathlib import Path

from prove_block_program import digest


def audit(prefix):
    metadata_path = Path(str(prefix) + ".blocks.meta.json")
    blocks_path = Path(str(prefix) + ".blocks.jsonl")
    metadata = json.loads(metadata_path.read_text())
    if not metadata.get("ordered_memory_accesses"):
        raise ValueError("export lacks ordered memory accesses; regenerate with --memory-semantics")
    segments = metadata["image_segments"]
    footprints = Counter()
    outcomes = []
    for line in blocks_path.read_text().splitlines():
        record = json.loads(line)
        for index, outcome in enumerate(record["semantics"]["outcomes"]):
            if not outcome.get("memory_trace_complete"):
                raise ValueError(f"incomplete trace in block {record['block']}, outcome {index}")
            events = []
            for access in outcome["memory_accesses"]:
                at, size = int(access["address"], 16), access["bytes"]
                section = next((s for s in segments if int(s["address"], 16) <= at and at + size <= int(s["address"], 16) + s["bytes"]), None)
                region = section["name"] if section else "outside-image"
                permissions = section["permissions"] if section else "unestablished"
                footprints[(access["kind"], at, size, region, permissions)] += 1
                if section and "w" in permissions:
                    events.append({k: v for k, v in access.items() if k != "value"})
            outcomes.append(dict(block=record["block"], variant=record["variant"], outcome=index,
                                 stop=outcome["stop"], event_count=len(outcome["memory_accesses"]), mutable_image_events=events))
    return dict(schema="taroo.memory_inventory.v1", status="inventory-only", function=metadata["function"],
                inputs=[digest(metadata_path), digest(blocks_path)],
                note="Counts are occurrences across exported outcomes, not dynamic execution counts. No region has been proved private or unobservable.",
                footprints=[dict(kind=k, address=hex(a), bytes=b, region=r, permissions=p, exported_occurrences=n)
                            for (k,a,b,r,p), n in sorted(footprints.items())], outcomes=outcomes)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prefix", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    report = audit(args.prefix)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"{report['function']}: {len(report['outcomes'])} complete outcome traces; {len(report['footprints'])} distinct access footprints")
    for item in report["footprints"]:
        if "w" in item["permissions"]: print(json.dumps(item))
