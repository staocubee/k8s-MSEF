#!/usr/bin/env python3
"""
Pod-creation stress harness: Falco and KRE CPU/memory, event loss and achieved
creation rate at a requested rate of real pod creations per minute.

This is the only harness behind the manuscript's claims about (a) Falco/KRE
resource use "under stress" and (b) behaviour above 500 pod creations/minute.
Run it once per rate, e.g. 100, 250, 500, 750 pods/min, and report the
ACHIEVED rate, not the requested one: a three-node 2-OCPU cluster may be
unable to reach the higher rates, and that is itself the result.

  stress_runtime.py --config C5 --mode benign --rate-per-min 500 --duration 300 --pod-ttl 20
  stress_runtime.py --config C5 --mode attack --rate-per-min 100 --duration 300 --pod-ttl 20

Modes
  benign  compliant busybox pods in namespace msef-stress doing short file I/O.
          Loads Falco's syscall path and the API server; no MSEF rule applies
          there, so KRE only sees whatever Falcosidekick forwards.
  attack  pods in namespace hardened that open a TCP connection to a TEST-NET
          address on a mining-pool port ("MSEF Crypto Mining Outbound Beacon").
          Every pod should produce one alert and one KRE containment, so this
          loads the whole detect -> respond path and measures KRE event loss.

Raw outputs (run dir): creations.csv (every create call: time, latency, result),
resources.csv (metrics.k8s.io samples for Falco and KRE containers),
falco/*.log, kre-audit.jsonl (attack mode), summary.json.
Values that could not be measured are null and are exported as NOT MEASURED.
Pods are created through one API client at a fixed pace; if a create call takes
longer than the pacing interval the schedule slips and the achieved rate drops.
"""
import argparse, csv, json, os, sys, threading, time, uuid

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import msef_common as mc  # noqa: E402
import numpy as np  # noqa: E402
from kubernetes import client, config  # noqa: E402
from kubernetes.client.rest import ApiException  # noqa: E402
from bench_admission import sampler, RESOURCE_TARGETS  # noqa: E402

STRESS_NS = "msef-stress"
BENIGN_CMD = 'i=0; while [ $i -lt 200 ]; do cat /etc/hostname > /dev/null; i=$((i+1)); done; sleep 3600'
ATTACK_CMD = 'nc -w 1 192.0.2.1 3333 < /dev/null; sleep 3600'


def pod(ns, mode, sa, run_id):
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": f"msef-stress-{uuid.uuid4().hex[:12]}", "namespace": ns,
                         "labels": {"app": "msef-stress", "msef.stress/run": run_id, "msef.stress/mode": mode}},
            "spec": {"serviceAccountName": sa, "automountServiceAccountToken": False, "restartPolicy": "Never",
                     "terminationGracePeriodSeconds": 0,
                     "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                     "containers": [{"name": "c", "image": "busybox:1.36", "command": ["sh", "-c", ATTACK_CMD if mode == "attack" else BENIGN_CMD],
                         "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                             "runAsNonRoot": True, "runAsUser": 10001, "capabilities": {"drop": ["ALL"]}},
                         "resources": {"limits": {"cpu": "50m", "memory": "32Mi"}, "requests": {"cpu": "5m", "memory": "8Mi"}}}]}}


def stats_of(v):
    if not v: return {"n_samples": 0, "mean": None, "p95": None, "max": None}
    return {"n_samples": len(v), "mean": round(float(np.mean(v)), 3), "p95": round(float(np.percentile(v, 95)), 3), "max": round(float(np.max(v)), 3)}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True); ap.add_argument("--mode", required=True, choices=["benign", "attack"])
    ap.add_argument("--rate-per-min", type=float, required=True); ap.add_argument("--duration", type=float, required=True, help="seconds")
    ap.add_argument("--pod-ttl", type=float, required=True, help="seconds a stress pod lives before the harness deletes it")
    ap.add_argument("--sample-interval", type=float, default=5.0); ap.add_argument("--cooldown", type=float, default=60.0)
    ap.add_argument("--service-account", default="hardened-app-sa", help="attack mode only (namespace hardened)")
    a = ap.parse_args()
    if a.rate_per_min <= 0 or a.duration <= 0: sys.exit("--rate-per-min and --duration must be > 0")
    config.load_kube_config(); core = client.CoreV1Api()
    ns = "hardened" if a.mode == "attack" else STRESS_NS
    sa = a.service_account if a.mode == "attack" else "default"
    rid, d = mc.new_run_dir(f"stress-{a.config}-{a.mode}-{int(a.rate_per_min)}pm")
    try:
        meta = mc.collect_run_metadata("stress", rid, params={**vars(a), "namespace": ns,
                                       "expected_peak_concurrent_pods": round(a.rate_per_min * a.pod_ttl / 60, 1)})
    except mc.MetadataError as e:
        sys.exit(f"[!] {e}")
    json.dump(meta, open(os.path.join(d, "run.json"), "w"), indent=2)
    if a.mode == "benign":
        mc.kubectl("create", "namespace", STRESS_NS)  # exists already -> non-zero, checked next
        mc.kubectl("get", "namespace", STRESS_NS, check=True)
    t_run0 = mc.utcnow()
    stop = threading.Event()
    th = threading.Thread(target=sampler, args=(stop, os.path.join(d, "resources.csv"), a.sample_interval, RESOURCE_TARGETS("hardened")), daemon=True)
    th.start()
    interval = 60.0 / a.rate_per_min; rows, live = [], []
    t0 = time.perf_counter(); n = 0
    try:
        while True:
            now = time.perf_counter() - t0
            if now >= a.duration: break
            due = n * interval
            if now < due: time.sleep(min(due - now, 0.05)); continue
            body = pod(ns, a.mode, sa, rid); wall = time.time(); c0 = time.perf_counter()
            try:
                core.create_namespaced_pod(ns, body); ok, err = True, ""; live.append((time.perf_counter(), body["metadata"]["name"]))
            except ApiException as e:
                ok, err = False, f"{e.status} {(e.body or '')[:200]}".replace("\n", " ")
            except Exception as e:
                ok, err = False, repr(e)[:200]
            rows.append({"seq": n, "t_wall": wall, "scheduled_offset_s": round(due, 4), "actual_offset_s": round(now, 4),
                         "latency_ms": round((time.perf_counter() - c0) * 1000, 3), "ok": ok, "error": err})
            n += 1
            while live and time.perf_counter() - live[0][0] > a.pod_ttl:
                _, name = live.pop(0)
                try: core.delete_namespaced_pod(name, ns, grace_period_seconds=0)
                except ApiException: pass   # already removed (e.g. by KRE in attack mode)
    finally:
        elapsed = time.perf_counter() - t0
        time.sleep(a.cooldown)   # keep sampling while the system drains
        stop.set(); th.join(timeout=a.sample_interval + 5)
        core.delete_collection_namespaced_pod(ns, label_selector=f"msef.stress/run={rid}", grace_period_seconds=0)
        with open(os.path.join(d, "creations.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["seq", "t_wall", "scheduled_offset_s", "actual_offset_s", "latency_ms", "ok", "error"]); w.writeheader(); w.writerows(rows)

    created = sum(r["ok"] for r in rows)
    res = {"falco": {"cpu": [], "mem": []}, "kre": {"cpu": [], "mem": []}}
    for r in csv.DictReader(open(os.path.join(d, "resources.csv"))):
        if not r["cpu_millicores"]: continue
        key = "falco" if (r["namespace"] == "falco" and r["container"] == "falco") else "kre" if r["namespace"] == "hardened" else None
        if key: res[key]["cpu"].append(float(r["cpu_millicores"])); res[key]["mem"].append(float(r["memory_mib"]))
    # Falco syscall drops: Falco's own internal rule, read from the logs of this run.
    os.makedirs(os.path.join(d, "falco")); falco_drops, alerts = None, None
    pods = mc.kubectl("get", "pods", "-n", "falco", "-l", "app.kubernetes.io/name=falco", "-o", "jsonpath={.items[*].metadata.name}")
    if pods.returncode == 0 and pods.stdout.split():
        falco_drops, alerts, readable = 0, 0, True
        for fp in pods.stdout.split():
            lg = mc.kubectl("logs", "-n", "falco", fp, "-c", "falco", f"--since-time={t_run0.strftime('%Y-%m-%dT%H:%M:%SZ')}", timeout=300)
            open(os.path.join(d, "falco", f"{fp}.log"), "w", errors="replace").write(lg.stdout)
            if lg.returncode != 0: readable = False; continue
            for line in lg.stdout.splitlines():
                if not line.startswith("{"): continue
                try: e = json.loads(line)
                except json.JSONDecodeError: continue
                if e.get("rule") == "Falco internal: syscall event drop":
                    falco_drops += int((e.get("output_fields") or {}).get("n_drops", 0) or 0)
                elif str(e.get("rule", "")).startswith("MSEF "): alerts += 1
        if not readable: falco_drops, alerts = None, None
    kre_lost, kre_counts = None, None
    if a.mode == "attack":
        au = mc.kubectl("exec", "-n", "hardened", "deploy/msef-kre-handler", "--", "cat", "/data/results/remediation-events.jsonl", timeout=300)
        if au.returncode == 0:
            open(os.path.join(d, "kre-audit.jsonl"), "w").write(au.stdout); kre_counts = {}
            for line in au.stdout.splitlines():
                try: r = json.loads(line)
                except json.JSONDecodeError: continue
                if r.get("t_received") and r["t_received"] >= t_run0.timestamp() and str(r.get("target_pod", "")).startswith("msef-stress-"):
                    kre_counts[r.get("status", "?")] = kre_counts.get(r.get("status", "?"), 0) + 1
            kre_lost = kre_counts.get("dropped_queue_full", 0) + kre_counts.get("worker_error", 0)
    lat = [r["latency_ms"] for r in rows if r["ok"]]
    summary = {"kind": "stress-summary", "run_id": rid, "config": a.config, "mode": a.mode,
               "target_rate_per_min": a.rate_per_min, "achieved_rate_per_min": round(created / elapsed * 60, 3) if elapsed else None,
               "duration_s": round(elapsed, 3), "pods_created": created, "create_errors": len(rows) - created,
               "create_latency_ms": stats_of(lat), "pod_ttl_s": a.pod_ttl,
               "resources": {k: {"cpu_millicores": stats_of(v["cpu"]), "memory_mib": stats_of(v["mem"])} for k, v in res.items()},
               "falco_drops": falco_drops, "msef_alerts": alerts,
               "kre_audit_status_counts": kre_counts, "kre_events_lost": kre_lost,
               "git_commit": meta["git"]["commit"], "not_for_publication": meta["not_for_publication"]}
    json.dump(summary, open(os.path.join(d, "summary.json"), "w"), indent=2)
    mc.finish_run_metadata(os.path.join(d, "run.json"))
    print(json.dumps(summary, indent=2)); print(f"[+] {d}")


if __name__ == "__main__":
    main()
