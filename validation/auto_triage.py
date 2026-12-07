"""Auto-triage: close detections PROVEN to be the platform's own attack simulations.

    .venv/bin/python -m validation.auto_triage             # dry run: show what would close
    .venv/bin/python -m validation.auto_triage --apply     # close them (status "closed")
    .venv/bin/python -m validation.auto_triage --hours 24  # only look at the last day

A detection is closed only when the offensive engine executed the SAME ATT&CK technique
0-60s before it (provenance from data/offensive/execution_log.json; see
defensive/correlation.py). It is never done by signature: your own admin commands, shell
start-up activity and a real attacker using the same technique have no matching execution,
so they stay open for a human. Only untriaged ("new") alerts are touched; anything you
already marked investigating / true positive / false positive is left alone.

Writes go through the defensive server's WebSocket (the same TRIAGE_UPDATE path the
dashboards use), so open dashboards update live and the server stays the only writer.
"""

import argparse
import asyncio
import json
import sys

from defensive.correlation import GAP_MINUTES, build_incidents

WS_URL = "ws://127.0.0.1:8765"
NOTE = ("Auto-triage: proven purple-team simulation — the offensive engine executed this "
        "technique <=60s before the detection (validation.auto_triage).")


def plan(hours: int):
    incs = build_incidents(hours=hours, gap_minutes=GAP_MINUTES)
    return [i for i in incs if i["sim_new_alert_ids"]], incs


async def _send(batches):
    import websockets
    from urllib.parse import quote
    from common.auth import load_or_create_token
    url = f"{WS_URL}/?token={quote(load_or_create_token())}"
    async with websockets.connect(url, max_size=2 ** 24) as ws:
        while True:   # the server replays history on connect; wait for it to finish
            if json.loads(await asyncio.wait_for(ws.recv(), 30)).get("type") == "HISTORY_DONE":
                break
        done = 0
        for ids in batches:
            await ws.send(json.dumps({"type": "TRIAGE_UPDATE", "alert_ids": ids,
                                      "status": "closed", "notes": NOTE}))
            while True:   # the server answers each batch with TRIAGE_DELTAs, then STATS
                msg = json.loads(await asyncio.wait_for(ws.recv(), 30))
                if msg.get("type") == "ERROR":
                    raise RuntimeError(msg.get("message"))
                if msg.get("type") == "STATS":
                    break
            done += len(ids)
        return done


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--apply", action="store_true", help="close them (default: dry run)")
    ap.add_argument("--hours", type=int, default=168, help="look-back window (default 168)")
    args = ap.parse_args(argv)

    todo, incs = plan(args.hours)
    total = sum(len(i["sim_new_alert_ids"]) for i in todo)
    open_before = sum(1 for i in incs if not i["resolved"])
    print(f"{len(incs)} incidents in the last {args.hours}h ({open_before} open). "
          f"{total} untriaged detections in {len(todo)} incidents are proven simulations:\n")
    for i in todo:
        a = i["attribution"]
        rest = i["open_count"] - len(i["sim_new_alert_ids"])
        print(f"  {i['id']}  {i['start'][:16]}  {i['actor']}")
        print(f"      close {len(i['sim_new_alert_ids'])} · proven {a['matched']}/{a['tagged']} tagged"
              + (f" · {rest} stay open (not provably ours)" if rest else " · incident resolves"))
    if not total:
        print("  nothing to do.")
        return 0
    if not args.apply:
        print("\nDry run. Re-run with --apply to close them.")
        return 0

    # One TRIAGE_UPDATE per incident (each well under the server's 1000-id bulk cap).
    try:
        done = asyncio.run(_send([i["sim_new_alert_ids"] for i in todo]))
    except (OSError, asyncio.TimeoutError) as e:
        print(f"\nCould not reach the defensive server at {WS_URL} ({e}). Is purple-defensive running?")
        return 1
    after = sum(1 for i in build_incidents(hours=args.hours, gap_minutes=GAP_MINUTES) if not i["resolved"])
    print(f"\nClosed {done} detections. Open incidents: {open_before} -> {after}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
