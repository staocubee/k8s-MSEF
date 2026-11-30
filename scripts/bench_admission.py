#!/usr/bin/env python3
"""
Admission-latency and resource-footprint benchmark: one trial of one cluster
configuration per invocation.

Latency: client-observed latency of server-side dry-run Pod CREATE requests
(dry_run="All": the full admission chain runs, nothing is persisted), issued
from one long-lived HTTP client so process start-up and TLS handshakes are
excluded. EVERY request is written to latencies.csv, including the warm-up
requests (phase=warmup) and failures; the analysis drops warm-up rows, nothing
is dropped here.

Network share: the client is not the API server, so every `--rtt-every`-th
measured request is preceded by a GET /version on the same connection
(api_rtt.csv). Run from the benchmark VM in the cluster's VCN and declare it
with --client-location; analyze_latency.py refuses to compare runs taken from
different client locations.

Order effects: the cluster configuration cannot be switched from inside this
script, so interleaving happens across invocations: run the configurations in
the randomised block order printed by scripts/ablation_schedule.py and pass
--block/--trial so the order is recorded with the samples.

Server side: apiserver admission histograms are snapshotted before and after
when /metrics is readable (managed control planes usually refuse; recorded).
Resources: metrics.k8s.io is sampled every --sample-interval seconds for the
Falco and KRE pods; unavailable values are written as empty, never as 0.
"""
import argparse, csv, json, os, sys, threading, time, uuid
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import msef_common as mc  # noqa: E402
from kubernetes import client, config  # noqa: E402
from kubernetes.client.rest import ApiException  # noqa: E402


def pod(ns, image, sa):
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": f"msef-bench-{uuid.uuid4().hex[:10]}", "namespace": ns, "labels": {"app": "msef-bench"}},
            "spec": {"serviceAccountName": sa, "automountServiceAccountToken": False, "restartPolicy": "Never",
                     "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                     "containers": [{"name": "c", "image": image,
                         "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                             "runAsNonRoot": True, "runAsUser": 10001, "capabilities": {"drop": ["ALL"]}},
                         "resources": {"limits": {"cpu": "50m", "memory": "64Mi"}, "requests": {"cpu": "10m", "memory": "32Mi"}}}]}}


def one(core, ns, image, sa):
    body = pod(ns, image, sa)
    wall = time.time(); t0 = time.perf_counter()
    try:
        core.create_namespaced_pod(ns, body, dry_run="All")
        return {"t_wall": wall, "latency_ms": (time.perf_counter() - t0) * 1000, "ok": True, "status": 201, "error": ""}
    except ApiException as e:
        return {"t_wall": wall, "latency_ms": (time.perf_counter() - t0) * 1000, "ok": False, "status": e.status,
                "error": (e.body or str(e))[:300].replace("\n", " ")}
    except Exception as e:
        return {"t_wall": wall, "latency_ms": (time.perf_counter() - t0) * 1000, "ok": False, "status": "", "error": repr(e)[:300]}


def rtt(version_api):
    wall = time.time(); t0 = time.perf_counter()
    try:
        version_api.get_code()
        return {"t_wall": wall, "latency_ms": (time.perf_counter() - t0) * 1000, "ok": True, "error": ""}
    except Exception as e:
        return {"t_wall": wall, "latency_ms": (time.perf_counter() - t0) * 1000, "ok": False, "error": repr(e)[:200]}


def scrape_metrics(api):
    try:
        data = api.call_api("/metrics", "GET", response_type="str", _return_http_data_only=True, _preload_content=True)
        return "\n".join(l for l in data.splitlines() if "admission" in l and ("webhook" in l or "controller" in l or "policy" in l))
    except Exception as e:
        return f"# unavailable: {e!r}"


def quantity_cpu_m(cpu):
    return float(cpu[:-1]) / 1e6 if cpu.endswith("n") else float(cpu[:-1]) / 1e3 if cpu.endswith("u") else float(cpu[:-1]) if cpu.endswith("m") else float(cpu) * 1000


def quantity_mem_mib(mem):
    for suf, f in (("Ki", 1 / 1024), ("Mi", 1), ("Gi", 1024), ("K", 1000 / 2**20), ("M", 1e6 / 2**20), ("G", 1e9 / 2**20)):
        if mem.endswith(suf): return float(mem[:-len(suf)]) * f
    return float(mem) / 2**20


def sampler(stop, path, interval, targets):
    """targets: [(namespace, label selector)]. Shared with stress_runtime.py."""
    co = client.CustomObjectsApi()
    with open(path, "w", newline="") as f:
        w = csv.writer(f); w.writerow(["t_sampled", "metrics_timestamp", "namespace", "pod", "container", "cpu_millicores", "memory_mib", "note"])
        while not stop.is_set():
            for ns, sel in targets:
                now = time.time()
                try:
                    items = co.list_namespaced_custom_object("metrics.k8s.io", "v1beta1", ns, "pods", label_selector=sel)["items"]
                    if not items: w.writerow([now, "", ns, "", "", "", "", "no pods matched"])
                    for it in items:
                        for c in it["containers"]:
                            w.writerow([now, it["timestamp"], ns, it["metadata"]["name"], c["name"],
                                        round(quantity_cpu_m(c["usage"]["cpu"]), 3), round(quantity_mem_mib(c["usage"]["memory"]), 3), ""])
                except Exception as e:
                    w.writerow([now, "", ns, "", "", "", "", f"unavailable: {type(e).__name__}"])
            f.flush(); stop.wait(interval)


RESOURCE_TARGETS = lambda kre_ns: [("falco", "app.kubernetes.io/name=falco"), (kre_ns, "app=msef-kre-handler")]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True, help="configuration label C0..C5")
    ap.add_argument("--requests", type=int, required=True); ap.add_argument("--warmup", type=int, required=True)
    ap.add_argument("--client-location", required=True, choices=["bench-vm", "in-cluster", "remote"],
                    help="bench-vm = VM in the cluster's VCN (use this for the paper); remote = anything else")
    ap.add_argument("--trial", type=int, required=True); ap.add_argument("--block", type=int, default=None)
    ap.add_argument("--concurrency", type=int, default=1); ap.add_argument("--namespace", default="hardened")
    ap.add_argument("--image", default="registry.k8s.io/pause:3.9",
                    help="use a signed staocube/* image to include Kyverno signature verification in the path")
    ap.add_argument("--service-account", default="hardened-app-sa")
    ap.add_argument("--rtt-every", type=int, default=10, help="measure GET /version before every Nth request")
    ap.add_argument("--sample-interval", type=float, default=5.0); ap.add_argument("--kre-namespace", default="hardened")
    a = ap.parse_args()
    if a.requests < 1 or a.warmup < 0: sys.exit("--requests must be >= 1 and --warmup >= 0")
    config.load_kube_config(); core = client.CoreV1Api(); api = client.ApiClient(); ver = client.VersionApi()
    rid, d = mc.new_run_dir(f"bench-{a.config}")
    try:
        meta = mc.collect_run_metadata("bench", rid, params=vars(a))
    except mc.MetadataError as e:
        sys.exit(f"[!] {e}")
    meta["api_server_host"] = api.configuration.host
    json.dump(meta, open(os.path.join(d, "run.json"), "w"), indent=2)
    open(os.path.join(d, "apiserver_admission_metrics_before.txt"), "w").write(scrape_metrics(api))
    stop = threading.Event()
    th = threading.Thread(target=sampler, args=(stop, os.path.join(d, "resources.csv"), a.sample_interval, RESOURCE_TARGETS(a.kre_namespace)), daemon=True)
    th.start()
    rows, rtts = [], []
    for i in range(a.warmup):
        rows.append({"seq": i, "phase": "warmup", **one(core, a.namespace, a.image, a.service_account)})

    def measured(i):
        if a.concurrency == 1 and a.rtt_every and i % a.rtt_every == 0:
            rtts.append({"before_seq": a.warmup + i, **rtt(ver)})
        return {"seq": a.warmup + i, "phase": "measure", **one(core, a.namespace, a.image, a.service_account)}
    with ThreadPoolExecutor(max_workers=a.concurrency) as ex:
        rows += list(ex.map(measured, range(a.requests)))
    stop.set(); th.join(timeout=a.sample_interval + 5)
    open(os.path.join(d, "apiserver_admission_metrics_after.txt"), "w").write(scrape_metrics(api))
    with open(os.path.join(d, "latencies.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["seq", "phase", "t_wall", "latency_ms", "ok", "status", "error"]); w.writeheader(); w.writerows(rows)
    with open(os.path.join(d, "api_rtt.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["before_seq", "t_wall", "latency_ms", "ok", "error"]); w.writeheader(); w.writerows(rtts)
    m = [r for r in rows if r["phase"] == "measure"]
    meta = mc.finish_run_metadata(os.path.join(d, "run.json"), counts={
        "warmup_recorded": a.warmup, "measured": len(m), "measured_ok": sum(r["ok"] for r in m),
        "measured_failed": sum(not r["ok"] for r in m), "rtt_samples": len(rtts)})
    print(json.dumps({k: meta[k] for k in ("run_id", "counts", "started", "finished")}, indent=2))
    print(f"[+] {d}")
    if meta["counts"]["measured_failed"]:
        sys.exit(f"[!] {meta['counts']['measured_failed']} measured requests failed (see latencies.csv). "
                 "A compliant dry-run pod must be admitted in every configuration; fix the cause and repeat the trial.")


if __name__ == "__main__":
    main()
