#!/usr/bin/env python3
"""Print a compact view of investigator reports (read-only) for calibration."""
import asyncio
import importlib.util
import sys

spec = importlib.util.spec_from_file_location("host_agent_dump", sys.argv[1])
ha = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ha)


async def main():
    for target in sys.argv[2:] or [""]:
        rep = await ha.investigate("" if target == "-" else target, "", 60)
        print(f"\n===== {target or 'server'}: {rep['status']} — {rep['summary']} ({rep['took_ms']} ms)")
        print("target:", rep["target"])
        for h in rep["hypotheses"]:
            print(f"  HYP {h['confidence']}% {h['title']} | cites {h['evidence']} | gaps {h['gaps']}")
        for f in rep["evidence"]:
            if f["level"] in ("bad", "warn"):
                print(f"  {f['id']} [{f['level']}] {f['time']} {f['source']}: {f['text'][:170]}")
        print("  gaps:", rep["gaps"])
        print("  actions:", [a["label"] for a in rep["next_actions"]])
        print("  timeline:", len(rep["timeline"]), "events; anchors", rep["anchors"])


asyncio.run(main())
