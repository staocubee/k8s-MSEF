#!/usr/bin/env python3
"""
Randomised complete-block order for the ablation configurations.

The cluster must be reconfigured between configurations, so latency trials of
different configurations cannot be interleaved request by request. Instead,
run B blocks; inside each block every configuration is measured once, in an
order drawn here from a recorded seed. Drift over the session (node warm-up,
noisy neighbours, image caches) is then spread over all configurations
instead of being confounded with one of them.

  ablation_schedule.py --seed N --blocks B [--configs C0 C2 C3 C4 C5]

C1 is omitted by default: its cluster state is identical to C0 by design.
The schedule is written to <results_root>/runs/schedule-<ts>/schedule.json.
"""
import argparse, json, os, random, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import msef_common as mc  # noqa: E402

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, required=True); ap.add_argument("--blocks", type=int, required=True)
    ap.add_argument("--configs", nargs="+", default=["C0", "C2", "C3", "C4", "C5"])
    a = ap.parse_args()
    rng = random.Random(a.seed)
    blocks = []
    for b in range(1, a.blocks + 1):
        order = a.configs[:]; rng.shuffle(order); blocks.append({"block": b, "order": order})
    rid, d = mc.new_run_dir("schedule")
    out = {"kind": "ablation-schedule", "run_id": rid, "seed": a.seed, "blocks": blocks, "configs": a.configs,
           "created": mc.utcnow().isoformat()}
    json.dump(out, open(os.path.join(d, "schedule.json"), "w"), indent=2)
    for b in blocks: print(f"block {b['block']}: {' -> '.join(b['order'])}")
    print(f"[+] {os.path.join(d, 'schedule.json')}")
