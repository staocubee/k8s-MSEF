#!/usr/bin/env python3
"""
Admission-latency and resource-footprint benchmark: one trial of one cluster
configuration per invocation.

Latency: client-observed latency of server-side dry-run Pod CREATE requests
(dry_run="All": the full admission chain runs, nothing is persisted), issued
over one persistent HTTPS connection so process start-up and TLS handshakes
are excluded. EVERY request is written to latencies.csv, including the warm-up
requests (phase=warmup) and failures; the analysis drops warm-up rows, nothing
is dropped here.

Settling (added after the 2026-12-01 OKE rehearsal, where about half of the
first 50 requests after a configuration switch took 90-240 ms inside OKE's own
oke-resource-leak-protection webhook): the trial first waits --settle-seconds,
then sends at least --warmup warm-up requests and keeps sending them until the
rolling median over the last --stable-window (20) requests has stayed within
--stable-tolerance (relative, 0.10) over the last --stable-window positions,
i.e. over the last 2*window-1 requests. If that has not happened after
--warmup-max warm-up requests the trial FAILS: nothing is measured, run.json
records settle.stable=false and analyze_latency.py rejects the run. The settle
time, the number of warm-up requests sent and the rolling medians at the end
are recorded in run.json (settle).

Authentication: the requests carry a short-lived bearer token of the
ServiceAccount in k8s/bench/bench-client-rbac.yaml (TokenRequest API), NOT the
kubeconfig credential. A kubeconfig exec plugin (OKE: "oci ce cluster
generate-token") is run by the Python client for every request and costs
about 0.6 s each, two orders of magnitude more than admission itself. The
admin kubeconfig is used only to apply that manifest, mint the token and
collect run metadata. The number of TCP connections the measurement client
opened is recorded (counts.http_connections_opened; 1 at --concurrency 1).

Network share: the client is not the API server, so every `--rtt-every`-th
measured request is preceded by a GET /version on the same connection
(api_rtt.csv). Run from the benchmark VM in the cluster's VCN and declare it
with --client-location; analyze_latency.py refuses to compare runs taken from
different client locations.

Order effects: the cluster configuration cannot be switched from inside this
script, so interleaving happens across invocations: run the configurations in
the randomised block order printed by scripts/ablation_schedule.py and pass
--block/--trial so the order is recorded with the samples.

Server side: the API server's /metrics is scraped after the warm-up and after
the measured requests over the same connection, i.e. from the API server
replica that served the requests (the warm-up is outside the window). The difference of apiserver_admission_webhook_admission_duration_seconds
(operation CREATE) is written per webhook to apiserver_webhook_latency.json:
call count, mean, and P50/P95/P99 estimated from the histogram buckets. It
includes any other CREATE that replica admitted during the trial. A scrape
that fails aborts the trial: without it the client-side number cannot be
split into network and admission.
Resources: metrics.k8s.io is sampled every --sample-interval seconds for the
Falco and KRE pods; unavailable values are written as empty, never as 0.
"""
import argparse, csv, json, os, re, sys, threading, time, uuid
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


def rolling_medians(lat, window):
    """Medians of the last `window` rolling windows of size `window`; [] if too few samples."""
    import statistics
    if len(lat) < 2 * window - 1: return []
    return [statistics.median(lat[j - window:j]) for j in range(len(lat) - window + 1, len(lat) + 1)]


def is_stable(lat, window, tol):
    """Pure; unit-tested offline. lat = latencies (ms) of the successful warm-up requests so far."""
    import statistics
    m = rolling_medians(lat, window)
    if not m: return False
    mid = statistics.median(m)
    return mid > 0 and (max(m) - min(m)) / mid <= tol


def rtt(version_api):
    wall = time.time(); t0 = time.perf_counter()
    try:
        version_api.get_code()
        return {"t_wall": wall, "latency_ms": (time.perf_counter() - t0) * 1000, "ok": True, "error": ""}
    except Exception as e:
        return {"t_wall": wall, "latency_ms": (time.perf_counter() - t0) * 1000, "ok": False, "error": repr(e)[:200]}


BENCH_SA, BENCH_SA_NS = "msef-bench-client", "default"
RBAC_MANIFEST = os.path.join(mc.ROOT, "k8s", "bench", "bench-client-rbac.yaml")
WEBHOOK_HIST = "apiserver_admission_webhook_admission_duration_seconds"


class ScrapeError(RuntimeError):
    pass


def bench_client_config(namespace, token_seconds=7200):
    """Configuration that authenticates with a ServiceAccount token (no exec plugin)."""
    if namespace != "hardened":
        sys.exit(f"[!] {RBAC_MANIFEST} grants pod create in namespace hardened only; extend it before using --namespace {namespace}")
    p = mc.kubectl("apply", "-f", RBAC_MANIFEST)
    if p.returncode != 0: sys.exit(f"[!] could not apply {RBAC_MANIFEST}: {p.stderr.strip()[:300]}")
    config.load_kube_config(); admin = client.ApiClient()
    tr = client.CoreV1Api(admin).create_namespaced_service_account_token(
        BENCH_SA, BENCH_SA_NS, {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {"expirationSeconds": token_seconds}})
    ac, cfg = admin.configuration, client.Configuration()
    cfg.host, cfg.ssl_ca_cert, cfg.verify_ssl = ac.host, ac.ssl_ca_cert, ac.verify_ssl
    cfg.api_key = {"authorization": tr.status.token}; cfg.api_key_prefix = {"authorization": "Bearer"}
    cfg.refresh_api_key_hook = None
    return cfg


def wait_authorized(api, namespace, timeout=30):
    """RBAC from a first apply takes a moment to reach the authorizer. Not recorded as a sample."""
    authz = client.AuthorizationV1Api(api); end = time.time() + timeout; last = ""
    while time.time() < end:
        try:
            r = authz.create_self_subject_access_review({"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
                "spec": {"resourceAttributes": {"namespace": namespace, "verb": "create", "resource": "pods"}}})
            if r.status.allowed: return
            last = r.status.reason or "not allowed"
        except Exception as e:
            last = repr(e)[:200]
        time.sleep(1)
    sys.exit(f"[!] {BENCH_SA} may not create pods in {namespace} after {timeout}s: {last}")


def scrape_metrics(api):
    """Raw /metrics text over the measurement connection pool. Raises ScrapeError."""
    cfg = api.configuration
    try:
        r = api.rest_client.pool_manager.request("GET", cfg.host.rstrip("/") + "/metrics", timeout=60,
                                                 headers={"Authorization": "Bearer " + cfg.api_key["authorization"], "Accept": "text/plain"})
    except Exception as e:
        raise ScrapeError(f"GET /metrics failed: {e!r}")
    if r.status != 200: raise ScrapeError(f"GET /metrics returned HTTP {r.status}: {r.data[:200]!r}")
    text = r.data.decode("utf-8", "replace")
    if "apiserver_request_total" not in text: raise ScrapeError("GET /metrics answered but is not an apiserver metrics page")
    return text


def admission_lines(text):
    return "\n".join(l for l in text.splitlines() if "admission" in l and ("webhook" in l or "controller" in l or "policy" in l)) + "\n"


def parse_webhook_hist(text, operation="CREATE"):
    """-> {(name, type): {"count", "sum", "rejected", "buckets": {le: cumulative count}}}, summed over `rejected`."""
    out = {}
    for line in text.splitlines():
        m = re.match(r"^" + WEBHOOK_HIST + r"_(bucket|sum|count)\{(.*)\}\s+(\S+)$", line)
        if not m: continue
        kind, labels, val = m.group(1), dict(re.findall(r'(\w+)="([^"]*)"', m.group(2))), float(m.group(3))
        if labels.get("operation") != operation: continue
        e = out.setdefault((labels.get("name", "?"), labels.get("type", "?")), {"count": 0.0, "sum": 0.0, "rejected": 0.0, "buckets": {}})
        if kind == "bucket": e["buckets"][labels["le"]] = e["buckets"].get(labels["le"], 0.0) + val
        elif kind == "sum": e["sum"] += val
        else:
            e["count"] += val
            if labels.get("rejected") == "true": e["rejected"] += val
    return out


def hist_quantile(q, buckets):
    """Prometheus histogram_quantile on cumulative {le: count}; seconds. None when empty or in the +Inf bucket."""
    bs = sorted(((float("inf") if le == "+Inf" else float(le)), c) for le, c in buckets.items())
    if not bs or bs[-1][1] <= 0: return None
    rank, lo, prev = q * bs[-1][1], 0.0, 0.0
    for le, c in bs:
        if c >= rank:
            if le == float("inf"): return None
            return lo + (le - lo) * ((rank - prev) / (c - prev)) if c > prev else le
        lo, prev = le, c
    return None


def webhook_delta(before, after, operation="CREATE"):
    b, a, rows = parse_webhook_hist(before, operation), parse_webhook_hist(after, operation), []
    ms = lambda v: None if v is None else round(v * 1000, 4)
    for key in sorted(a):
        x, y = b.get(key, {"count": 0.0, "sum": 0.0, "rejected": 0.0, "buckets": {}}), a[key]
        n = y["count"] - x["count"]
        if n < 0: raise ScrapeError(f"webhook counter for {key} went backwards: the two scrapes hit different API server replicas, or it restarted")
        buckets = {le: c - x["buckets"].get(le, 0.0) for le, c in y["buckets"].items()}
        rows.append({"webhook": key[0], "type": key[1], "calls": int(n), "calls_rejected": int(y["rejected"] - x["rejected"]),
                     "sum_seconds": round(y["sum"] - x["sum"], 9), "mean_ms": (ms((y["sum"] - x["sum"]) / n) if n else None),
                     "p50_ms_est": ms(hist_quantile(0.50, buckets)) if n else None, "p95_ms_est": ms(hist_quantile(0.95, buckets)) if n else None,
                     "p99_ms_est": ms(hist_quantile(0.99, buckets)) if n else None, "buckets_delta": {le: int(c) for le, c in buckets.items()}})
    return rows


def quantity_cpu_m(cpu):
    return float(cpu[:-1]) / 1e6 if cpu.endswith("n") else float(cpu[:-1]) / 1e3 if cpu.endswith("u") else float(cpu[:-1]) if cpu.endswith("m") else float(cpu) * 1000


def quantity_mem_mib(mem):
    for suf, f in (("Ki", 1 / 1024), ("Mi", 1), ("Gi", 1024), ("K", 1000 / 2**20), ("M", 1e6 / 2**20), ("G", 1e9 / 2**20)):
        if mem.endswith(suf): return float(mem[:-len(suf)]) * f
    return float(mem) / 2**20


def sampler(stop, path, interval, targets, api_client=None):
    """targets: [(namespace, label selector)]. Shared with stress_runtime.py."""
    co = client.CustomObjectsApi(api_client)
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
    ap.add_argument("--settle-seconds", type=float, default=0.0,
                    help="fixed wait before the warm-up; benchmark-ablation.sh passes 120 for the first trial after a switch")
    ap.add_argument("--stable-window", type=int, default=20); ap.add_argument("--stable-tolerance", type=float, default=0.10,
                    help="max relative spread of the rolling warm-up median over the last window positions")
    ap.add_argument("--warmup-max", type=int, default=1000, help="hard cap on warm-up requests; the trial fails if still unstable")
    a = ap.parse_args()
    if a.requests < 1 or a.warmup < 0: sys.exit("--requests must be >= 1 and --warmup >= 0")
    if a.stable_window < 2 or a.warmup_max < max(a.warmup, 2 * a.stable_window - 1):
        sys.exit("--stable-window must be >= 2 and --warmup-max >= max(--warmup, 2*window-1)")
    cfg = bench_client_config(a.namespace); cfg.connection_pool_maxsize = max(1, a.concurrency)
    # One client (one connection pool) for the measured requests, /version and /metrics;
    # the resource sampler runs in another thread and gets its own.
    api = client.ApiClient(cfg); core = client.CoreV1Api(api); ver = client.VersionApi(api)
    wait_authorized(api, a.namespace)
    rid, d = mc.new_run_dir(f"bench-{a.config}")
    try:
        meta = mc.collect_run_metadata("bench", rid, params=vars(a))
    except mc.MetadataError as e:
        sys.exit(f"[!] {e}")
    meta["api_server_host"] = api.configuration.host
    json.dump(meta, open(os.path.join(d, "run.json"), "w"), indent=2)
    meta["auth"] = f"serviceaccount token {BENCH_SA_NS}/{BENCH_SA} (TokenRequest); no exec credential plugin on the measured path"
    json.dump(meta, open(os.path.join(d, "run.json"), "w"), indent=2)
    stop = threading.Event()
    th = threading.Thread(target=sampler, args=(stop, os.path.join(d, "resources.csv"), a.sample_interval, RESOURCE_TARGETS(a.kre_namespace),
                                                client.ApiClient(cfg)), daemon=True)
    th.start()
    rows, rtts = [], []
    t_settle0 = time.time()
    if a.settle_seconds > 0: time.sleep(a.settle_seconds)
    stable = False
    while len(rows) < a.warmup_max:
        rows.append({"seq": len(rows), "phase": "warmup", **one(core, a.namespace, a.image, a.service_account)})
        wl = [r["latency_ms"] for r in rows if r["ok"]]
        if len(rows) >= a.warmup and is_stable(wl, a.stable_window, a.stable_tolerance):
            stable = True; break
    n_warm = len(rows)
    wl = [r["latency_ms"] for r in rows if r["ok"]]
    settle = {"settle_seconds": a.settle_seconds, "warmup_min": a.warmup, "warmup_max": a.warmup_max, "warmup_requests_sent": n_warm,
              "warmup_failed": sum(not r["ok"] for r in rows), "stable": stable, "stable_window": a.stable_window,
              "stable_tolerance": a.stable_tolerance, "rolling_medians_ms_at_end": [round(x, 4) for x in rolling_medians(wl, a.stable_window)],
              "time_to_stable_seconds": round(time.time() - t_settle0, 3)}
    if not stable:
        stop.set(); th.join(timeout=a.sample_interval + 5)
        with open(os.path.join(d, "latencies.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["seq", "phase", "t_wall", "latency_ms", "ok", "status", "error"]); w.writeheader(); w.writerows(rows)
        mc.finish_run_metadata(os.path.join(d, "run.json"), settle=settle, invalid="latency never stabilised during warm-up")
        sys.exit(f"[!] {rid}: warm-up latency did not stabilise within {a.warmup_max} requests "
                 f"(last rolling medians {settle['rolling_medians_ms_at_end'][-5:]} ms); nothing was measured.")
    try:
        before = scrape_metrics(api)
    except ScrapeError as e:
        sys.exit(f"[!] {e}. The trial was not started (run {rid} has no finish time and is invalid).")
    open(os.path.join(d, "apiserver_admission_metrics_before.txt"), "w").write(admission_lines(before))

    def measured(i):
        if a.concurrency == 1 and a.rtt_every and i % a.rtt_every == 0:
            rtts.append({"before_seq": n_warm + i, **rtt(ver)})
        return {"seq": n_warm + i, "phase": "measure", **one(core, a.namespace, a.image, a.service_account)}
    with ThreadPoolExecutor(max_workers=a.concurrency) as ex:
        rows += list(ex.map(measured, range(a.requests)))
    stop.set(); th.join(timeout=a.sample_interval + 5)
    scrape_error = None
    try:
        after = scrape_metrics(api)
        open(os.path.join(d, "apiserver_admission_metrics_after.txt"), "w").write(admission_lines(after))
        json.dump({"metric": WEBHOOK_HIST, "operation": "CREATE", "client_requests_in_window": a.requests,
                   "note": "difference of two scrapes (after warm-up, after the measured requests) of the API server replica that "
                           "served the trial; includes every CREATE it admitted in the window (the measured requests and unrelated "
                           "cluster activity, not the warm-up), quantiles are bucket estimates",
                   "webhooks": webhook_delta(before, after)}, open(os.path.join(d, "apiserver_webhook_latency.json"), "w"), indent=2)
    except ScrapeError as e:
        scrape_error = str(e)
    conns = api.rest_client.pool_manager.connection_from_url(cfg.host).num_connections
    with open(os.path.join(d, "latencies.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["seq", "phase", "t_wall", "latency_ms", "ok", "status", "error"]); w.writeheader(); w.writerows(rows)
    with open(os.path.join(d, "api_rtt.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["before_seq", "t_wall", "latency_ms", "ok", "error"]); w.writeheader(); w.writerows(rtts)
    m = [r for r in rows if r["phase"] == "measure"]
    meta = mc.finish_run_metadata(os.path.join(d, "run.json"), counts={
        "warmup_recorded": n_warm, "measured": len(m), "measured_ok": sum(r["ok"] for r in m),
        "measured_failed": sum(not r["ok"] for r in m), "rtt_samples": len(rtts), "http_connections_opened": conns},
        apiserver_scrape_error=scrape_error, settle=settle)
    print(json.dumps({k: meta[k] for k in ("run_id", "counts", "settle", "started", "finished")}, indent=2))
    print(f"[+] {d}")
    if scrape_error:
        sys.exit(f"[!] apiserver metrics scrape after the trial failed: {scrape_error}. Trial {rid} is incomplete; repeat it.")
    if meta["counts"]["measured_failed"]:
        sys.exit(f"[!] {meta['counts']['measured_failed']} measured requests failed (see latencies.csv). "
                 "A compliant dry-run pod must be admitted in every configuration; fix the cause and repeat the trial.")


if __name__ == "__main__":
    main()
