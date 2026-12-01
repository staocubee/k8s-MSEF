#!/usr/bin/env python3
"""Write SYNTHETIC bench-<config> run directories so analyze_latency.py and the
table exporter can be exercised offline. Latencies are draws from a seeded
log-normal; they are not measurements. Only usable under results/rehearsal."""
import csv, json, os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "lib"))
import msef_common as mc  # noqa: E402
import numpy as np  # noqa: E402

if not mc.is_rehearsal():
    sys.exit("refusing: MSEF_RESULTS_ROOT must be <repo>/results/rehearsal")
rng = np.random.default_rng(1)
for cfg, mu in (("C0", 2.0), ("C2", 2.6), ("C5", 2.7)):
    for trial in (1, 2):
        rid = f"bench-{cfg}-SYNTHETIC-t{trial}"
        d = os.path.join(mc.results_root(), "runs", rid)
        os.makedirs(d)
        rows = [{"seq": i, "phase": "warmup" if i < 5 else "measure", "t_wall": 0, "latency_ms": float(rng.lognormal(mu, 0.3)),
                 "ok": not (cfg == "C5" and i == 9), "status": 201, "error": ""} for i in range(65)]
        with open(os.path.join(d, "latencies.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
        with open(os.path.join(d, "api_rtt.csv"), "w", newline="") as f:
            w = csv.writer(f); w.writerow(["before_seq", "t_wall", "latency_ms", "ok", "error"])
            for i in range(6): w.writerow([i * 10, 0, float(rng.lognormal(0.5, 0.2)), True, ""])
        with open(os.path.join(d, "resources.csv"), "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["t_sampled", "metrics_timestamp", "namespace", "pod", "container", "cpu_millicores", "memory_mib", "note"])
            w.writerow([0, "", "falco", "falco-x", "falco", 12.5, 200.0, ""])
            w.writerow([0, "", "hardened", "", "", "", "", "unavailable: X"])
        hooks = [] if cfg == "C0" else [{"webhook": "validation.gatekeeper.sh", "type": "validating", "calls": 65, "calls_rejected": 0,
                                         "sum_seconds": 0.26, "mean_ms": 4.0, "p50_ms_est": 2.5, "p95_ms_est": 4.75, "p99_ms_est": 4.95,
                                         "buckets_delta": {"0.005": 65, "0.025": 65, "+Inf": 65}}]
        json.dump({"metric": "apiserver_admission_webhook_admission_duration_seconds", "operation": "CREATE", "webhooks": hooks},
                  open(os.path.join(d, "apiserver_webhook_latency.json"), "w"), indent=2)
        json.dump({"kind": "bench", "run_id": rid, "started": f"2000-01-01T00:0{trial}:00+00:00", "finished": "2000-01-01T00:09:00+00:00",
                   "not_for_publication": True, "git": {"commit": "SYNTHETIC"}, "ablation": {"forced": False, "verified": True},
                   "settle": {"stable": True, "settle_seconds": 0, "warmup_requests_sent": 5, "time_to_stable_seconds": 0.0},
                   "params": {"config": cfg, "client_location": "remote", "image": "x", "concurrency": 1, "namespace": "hardened",
                              "trial": 1, "block": trial}},
                  open(os.path.join(d, "run.json"), "w"), indent=2)
print("[+] synthetic bench runs written under", mc.results_root())
