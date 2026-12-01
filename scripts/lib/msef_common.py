#!/usr/bin/env python3
"""
Shared helpers for the MSEFv2 harnesses: kubectl wrapper, run directories,
run metadata, and the small statistics used for proportions and intervals.

Design rules (see READINESS.md):
  * nothing here invents a value: a field that cannot be read from the live
    cluster raises MetadataError instead of being defaulted;
  * every harness writes into  <results_root>/runs/<run_id>/ ;
  * a run is a REHEARSAL (not_for_publication: true) unless the operator
    opted in with MSEF_PUBLICATION=1 AND the results root has no path
    component named "rehearsal". Without MSEF_RESULTS_ROOT the root is
    <repo>/results/rehearsal (gitignored), or <repo>/results when
    MSEF_PUBLICATION=1. Readers additionally treat every run stored under a
    "rehearsal" directory as a rehearsal whatever its flag says
    (run_is_rehearsal), so moving a run cannot make it publishable.

CLI (used by the shell harnesses):
  msef_common.py runmeta --kind runtime --out run.json [--param k=v ...] [--seed N]
  msef_common.py wilson K N
"""
import argparse, json, math, os, platform, re, shlex, socket, subprocess, sys, time
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCHEMA_VERSION = 2

# Namespaces whose pod images/digests are recorded in every run. A namespace
# that does not exist is recorded as absent (legitimate in ablation configs).
COMPONENT_NAMESPACES = ("gatekeeper-system", "kyverno", "falco", "hardened", "argocd",
                        "calico-system", "tigera-operator", "kube-system")


class MetadataError(RuntimeError):
    pass


def publication_requested():
    return os.environ.get("MSEF_PUBLICATION") == "1"


def results_root():
    default = os.path.join(ROOT, "results") if publication_requested() else os.path.join(ROOT, "results", "rehearsal")
    return os.path.abspath(os.environ.get("MSEF_RESULTS_ROOT") or default)


def under_rehearsal(path):
    return "rehearsal" in [c.lower() for c in re.split(r"[\/]+", os.path.abspath(path))]


def is_rehearsal():
    """True unless publication was requested explicitly and the root is not a rehearsal tree."""
    return (not publication_requested()) or under_rehearsal(results_root())


def run_is_rehearsal(run_dir, doc=None):
    """A stored run is a rehearsal if its flag says so OR it lives under a rehearsal directory."""
    return under_rehearsal(run_dir) or bool((doc or {}).get("not_for_publication", True))


def utcnow():
    return datetime.now(timezone.utc)


def new_run_dir(prefix):
    rid = f"{prefix}-{utcnow().strftime('%Y%m%dT%H%M%SZ')}"
    d = os.path.join(results_root(), "runs", rid)
    os.makedirs(d)  # raises if the id already exists: runs are never overwritten
    return rid, d


def latest_dir():
    d = os.path.join(results_root(), "json")
    os.makedirs(d, exist_ok=True)
    return d


def run_commit(doc):
    """git commit recorded by a run (cluster harness, Layer 1, analysis or index), or None."""
    g = doc.get("git")
    return (g.get("commit") if isinstance(g, dict) else None) or doc.get("git_commit")


def run_dirty(doc):
    g = doc.get("git") if isinstance(doc.get("git"), dict) else {}
    return bool(g.get("uncommitted_files") or g.get("dirty") or g.get("dirty_paths"))


def batch_members(batch_dir):
    """-> (batch.json, [(run dir, run.json)]) for every run that records this batch id."""
    batch_dir = os.path.abspath(batch_dir.rstrip("/\\"))
    b = json.load(open(os.path.join(batch_dir, "batch.json")))
    runs_dir, out = os.path.dirname(batch_dir), []
    for d in sorted(os.listdir(runs_dir)):
        rj = os.path.join(runs_dir, d, "run.json")
        if d == os.path.basename(batch_dir) or not os.path.exists(rj): continue
        m = json.load(open(rj))
        if m.get("batch") == b["batch_id"]: out.append((os.path.join(runs_dir, d), m))
    return b, out


def all_members(runs_dir):
    """Every run under runs_dir, for tables built without a batch (offline rehearsal only)."""
    out = []
    for d in sorted(os.listdir(runs_dir)):
        rj = os.path.join(runs_dir, d, "run.json")
        if os.path.exists(rj): out.append((os.path.join(runs_dir, d), json.load(open(rj))))
    return out


def member_results(members, prefix, fname):
    """{config: [(run dir, result doc)]} for runs named <prefix>-<config>-<ts> that wrote <fname>."""
    out = {}
    for d, m in members:
        name = os.path.basename(d)
        if not name.startswith(prefix + "-"): continue
        fp = os.path.join(d, fname)
        if not os.path.exists(fp): continue
        doc = json.load(open(fp))
        cfg = doc.get("config") or (m.get("params") or {}).get("config") or name.split("-")[1]
        out.setdefault(cfg, []).append((d, doc))
    return out


def kubectl_cmd():
    return shlex.split(os.environ.get("MSEF_KUBECTL", "kubectl"))


def kubectl(*args, check=False, timeout=120, stdin=None):
    """Run kubectl. Returns CompletedProcess (text). check=True raises on rc != 0."""
    p = subprocess.run(kubectl_cmd() + list(args), capture_output=True, text=True, timeout=timeout, input=stdin)
    if check and p.returncode != 0:
        raise MetadataError(f"kubectl {' '.join(args)} failed rc={p.returncode}: {(p.stderr or p.stdout).strip()[:500]}")
    return p


def kubectl_json(*args):
    return json.loads(kubectl(*args, "-o", "json", check=True).stdout)


def git_info():
    def g(*a):
        p = subprocess.run(["git", "-C", ROOT, *a], capture_output=True, text=True)
        if p.returncode != 0:
            raise MetadataError(f"git {' '.join(a)} failed: {p.stderr.strip()}")
        return p.stdout.strip()
    # results/ holds harness output (results/rehearsal is gitignored, publication
    # runs are committed afterwards); it never changes what is measured, so it
    # is not counted as a dirty tree. Everything else is.
    dirty = [l for l in g("status", "--porcelain", "--", ".", ":(exclude)results").splitlines() if l.strip()]
    return {"commit": g("rev-parse", "HEAD"), "branch": g("rev-parse", "--abbrev-ref", "HEAD"),
            "uncommitted_files": len(dirty), "uncommitted_sample": dirty[:20],
            "dirty_scope": "working tree excluding results/"}


def _provider(nodes):
    pid = [(n["spec"].get("providerID") or "") for n in nodes]
    labels = set().union(*[set(n["metadata"].get("labels", {})) for n in nodes]) if nodes else set()
    if any(p.startswith("gce://") for p in pid): return "gke"
    if any(p.startswith("kind://") for p in pid): return "kind"
    if any(p.startswith("k3s://") for p in pid): return "k3s"
    if any(p.startswith("ocid1.") or p.startswith("oci://") for p in pid) or any("oraclecloud.com" in l or l.startswith("oke.") for l in labels):
        return "oke"
    if any(p.startswith("aws://") for p in pid): return "eks"
    if any(p.startswith("azure://") for p in pid): return "aks"
    return "unknown"


def _cgroup_from_kubelet_metrics(node):
    p = kubectl("get", "--raw", f"/api/v1/nodes/{node}/proxy/metrics", timeout=60)
    if p.returncode != 0:
        return None
    for line in p.stdout.splitlines():
        if line.startswith("kubelet_cgroup_version"):
            try:
                return int(float(line.split()[-1]))
            except ValueError:
                return None
    return None


_PROBE_POD = """apiVersion: v1
kind: Pod
metadata:
  name: {name}
  namespace: {ns}
  labels: {{app: msef-node-probe}}
spec:
  nodeName: {node}
  restartPolicy: Never
  automountServiceAccountToken: false
  serviceAccountName: {sa}
  tolerations: [{{operator: Exists}}]
  securityContext: {{runAsNonRoot: true, runAsUser: 10001, seccompProfile: {{type: RuntimeDefault}}}}
  containers:
  - name: probe
    image: {image}
    command: ["sh", "-c", "stat -fc %T /sys/fs/cgroup"]
    securityContext: {{allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, runAsNonRoot: true, runAsUser: 10001, capabilities: {{drop: ["ALL"]}}}}
    resources: {{requests: {{cpu: 10m, memory: 16Mi}}, limits: {{cpu: 50m, memory: 32Mi}}}}
"""


def _cgroup_from_probe_pod(node, ns, sa, image):
    name = f"msef-node-probe-{abs(hash((node, time.time()))) % 10**8:08d}"
    manifest = _PROBE_POD.format(name=name, ns=ns, node=node, sa=sa, image=image)
    try:
        kubectl("apply", "-f", "-", stdin=manifest, check=True)
        deadline = time.time() + 90
        phase = ""
        while time.time() < deadline:
            phase = kubectl("get", "pod", "-n", ns, name, "-o", "jsonpath={.status.phase}").stdout.strip()
            if phase in ("Succeeded", "Failed"): break
            time.sleep(1)
        out = kubectl("logs", "-n", ns, name).stdout.strip()
        if phase != "Succeeded":
            raise MetadataError(f"cgroup probe pod on {node} ended in phase {phase!r}: {out[:200]}")
        if out == "cgroup2fs": return 2
        if out == "tmpfs": return 1
        raise MetadataError(f"cgroup probe on {node} returned unexpected filesystem type {out!r}")
    finally:
        kubectl("delete", "pod", "-n", ns, name, "--ignore-not-found", "--wait=false")


def node_inventory(probe_ns="hardened", probe_sa="hardened-app-sa", probe_image="busybox:1.36"):
    nodes = kubectl_json("get", "nodes")["items"]
    if not nodes:
        raise MetadataError("cluster reports zero nodes")
    out = []
    for n in nodes:
        name = n["metadata"]["name"]; lab = n["metadata"].get("labels", {}); info = n["status"]["nodeInfo"]
        cg = _cgroup_from_kubelet_metrics(name)
        cg_source = "kubelet_metric" if cg else None
        if cg is None:
            cg = _cgroup_from_probe_pod(name, probe_ns, probe_sa, probe_image); cg_source = "probe_pod"
        out.append({
            "name": name,
            "instance_type": lab.get("node.kubernetes.io/instance-type") or lab.get("beta.kubernetes.io/instance-type"),
            "arch": info["architecture"], "os_image": info["osImage"], "kernel": info["kernelVersion"],
            "container_runtime": info["containerRuntimeVersion"], "kubelet": info["kubeletVersion"],
            "capacity_cpu": n["status"]["capacity"]["cpu"], "capacity_memory": n["status"]["capacity"]["memory"],
            "zone": lab.get("topology.kubernetes.io/zone"), "provider_id": n["spec"].get("providerID"),
            "control_plane": any(k.startswith("node-role.kubernetes.io/control-plane") for k in lab),
            "cgroup_version": cg, "cgroup_source": cg_source,
        })
    return nodes, out


def component_images():
    existing = {n["metadata"]["name"] for n in kubectl_json("get", "namespaces")["items"]}
    comp = {}
    for ns in COMPONENT_NAMESPACES:
        if ns not in existing:
            comp[ns] = {"namespace_present": False, "containers": []}
            continue
        rows = []
        for p in kubectl_json("get", "pods", "-n", ns)["items"]:
            statuses = {s["name"]: s for s in (p.get("status", {}).get("containerStatuses") or [])}
            for c in p["spec"]["containers"]:
                s = statuses.get(c["name"], {})
                rows.append({"pod": p["metadata"]["name"], "container": c["name"], "image": c["image"],
                             "image_id": s.get("imageID") or None, "ready": s.get("ready"),
                             "restarts": s.get("restartCount")})
        comp[ns] = {"namespace_present": True, "containers": rows}
    return comp


def load_infra(provider):
    path = os.environ.get("MSEF_INFRA_JSON")
    if not path:
        if provider == "oke":
            raise MetadataError(
                "MSEF_INFRA_JSON is not set. On OKE the cluster type (basic/enhanced), node shape and node image "
                "are not visible through the Kubernetes API; export them with\n"
                "  terraform -chdir=terraform/oke output -json msef_infra > infra.json\n"
                "and set MSEF_INFRA_JSON=/path/to/infra.json")
        return None
    with open(path) as f:
        infra = json.load(f)
    if provider == "oke":
        missing = [k for k in ("cluster_type", "kubernetes_version", "node_shape", "node_image_id", "node_image_name") if not infra.get(k)]
        if missing:
            raise MetadataError(f"{path} lacks required OKE fields: {missing}")
    return infra


def collect_run_metadata(kind, run_id, params=None, seed=None, probe_ns="hardened"):
    ver = kubectl_json("version")
    if "serverVersion" not in ver:
        raise MetadataError("kubectl version returned no serverVersion (cluster unreachable?)")
    nodes_raw, nodes = node_inventory(probe_ns=probe_ns)
    provider = _provider(nodes_raw)
    workers = [n for n in nodes if not n["control_plane"]]
    psa = kubectl("get", "ns", "hardened", "-o", r"jsonpath={.metadata.labels.pod-security\.kubernetes\.io/enforce}")
    meta = {
        "schema_version": SCHEMA_VERSION, "kind": kind, "run_id": run_id,
        "started": utcnow().isoformat(), "finished": None,
        "not_for_publication": is_rehearsal(),
        "results_root": results_root(),
        "git": git_info(),
        "client": {"hostname": socket.gethostname(), "platform": platform.platform(), "python": platform.python_version(),
                   "kubectl_client_version": ver.get("clientVersion", {}).get("gitVersion")},
        "cluster": {
            "kube_context": kubectl("config", "current-context", check=True).stdout.strip(),
            "server_version": ver["serverVersion"]["gitVersion"], "provider": provider,
            "node_count": len(nodes), "worker_node_count": len(workers),
            "instance_types": sorted({str(n["instance_type"]) for n in workers}),
            "kernels": sorted({n["kernel"] for n in nodes}), "os_images": sorted({n["os_image"] for n in nodes}),
            "cgroup_versions": sorted({n["cgroup_version"] for n in nodes}),
            "nodes": nodes,
            "hardened_psa_enforce": psa.stdout.strip() or None if psa.returncode == 0 else "namespace_missing",
        },
        "infra": load_infra(provider),
        # Set by benchmark-ablation.sh after it verified the live state; null when a
        # harness was started directly (then the cluster state is unverified).
        "ablation": json.loads(os.environ["MSEF_ABLATION_JSON"]) if os.environ.get("MSEF_ABLATION_JSON") else None,
        # Set by run-ablation-batch.sh: every run of one batch carries the same id.
        "batch": os.environ.get("MSEF_BATCH_ID") or None,
        "components": component_images(),
        "seed": seed, "params": params or {},
    }
    return meta


def finish_run_metadata(path, **extra):
    with open(path) as f:
        meta = json.load(f)
    meta["finished"] = utcnow().isoformat(); meta.update(extra)
    with open(path, "w") as f:
        json.dump(meta, f, indent=2)
    return meta


# ---------------------------------------------------------------- statistics
def wilson(k, n, z=1.959963984540054):
    """Wilson score 95% interval for a binomial proportion. n == 0 -> [None, None]."""
    if n == 0:
        return [None, None]
    if not (0 <= k <= n):
        raise ValueError(f"wilson: k={k} outside [0, n={n}]")
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 6), round(min(1.0, c + h), 6)]


def n_for_halfwidth(p, h=0.10, z=1.959963984540054, n_max=100000):
    """Smallest n whose Wilson 95% interval has half-width <= h if the observed proportion stays p."""
    if p is None: return None
    for n in range(1, n_max + 1):
        d = 1 + z * z / n
        lo = max(0.0, ((p + z * z / (2 * n)) - z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / d)
        hi = min(1.0, ((p + z * z / (2 * n)) + z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / d)
        if (hi - lo) / 2 <= h: return n
    return None


def proportion(k, n, label_k="successes", label_n="n"):
    return {label_k: k, label_n: n, "score": (round(k / n, 6) if n else None),
            "ci95_wilson": wilson(k, n), "ci_method": "wilson"}


def bootstrap_ci(xs, fn, B, seed):
    """Percentile bootstrap 95% CI of statistic fn over the 1-D sample xs."""
    import numpy as np
    xs = np.asarray(xs, dtype=float)
    if len(xs) < 2:
        return [None, None]
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(xs), size=(B, len(xs)))
    stats_ = np.array([fn(xs[i]) for i in idx])
    return [round(float(np.percentile(stats_, 2.5)), 6), round(float(np.percentile(stats_, 97.5)), 6)]


def describe(xs, B, seed, unit="s"):
    """n, mean, median, sd, min, max and percentile-bootstrap 95% CIs. Empty -> n=0, values None."""
    import numpy as np
    xs = [float(x) for x in xs if x is not None]
    base = {"n": len(xs), "unit": unit, "bootstrap_B": B, "bootstrap_seed": seed, "ci_method": "percentile bootstrap"}
    if not xs:
        return {**base, "mean": None, "median": None, "sd": None, "min": None, "max": None,
                "mean_ci95": [None, None], "median_ci95": [None, None], "samples": []}
    a = np.asarray(xs)
    r = lambda v: round(float(v), 6)
    return {**base, "mean": r(a.mean()), "median": r(np.median(a)), "sd": (r(a.std(ddof=1)) if len(a) > 1 else None),
            "min": r(a.min()), "max": r(a.max()),
            "mean_ci95": bootstrap_ci(a, np.mean, B, seed), "median_ci95": bootstrap_ci(a, np.median, B, seed),
            "samples": [r(x) for x in xs]}


def parse_ts(s):
    """RFC3339 (any fractional precision, Z or offset) or epoch number -> epoch seconds."""
    if s is None: return None
    if isinstance(s, (int, float)): return float(s)
    s = s.strip().replace("Z", "+00:00")
    if "." in s:
        head, frac = s.split(".", 1); tz = ""
        for sep in ("+", "-"):
            if sep in frac:
                frac, tz = frac.split(sep, 1); tz = sep + tz; break
        s = f"{head}.{frac[:6].ljust(6, '0')}{tz}"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        raise ValueError(f"timestamp without timezone: {s!r}")
    return dt.timestamp()


def _main():
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("runmeta"); r.add_argument("--kind", required=True); r.add_argument("--run-id", required=True)
    r.add_argument("--out", required=True); r.add_argument("--param", action="append", default=[]); r.add_argument("--seed", type=int)
    f = sub.add_parser("finish"); f.add_argument("path"); f.add_argument("--param", action="append", default=[])
    w = sub.add_parser("wilson"); w.add_argument("k", type=int); w.add_argument("n", type=int)
    sub.add_parser("results-root"); sub.add_parser("is-rehearsal")
    a = ap.parse_args()
    if a.cmd == "results-root": print(results_root()); return
    if a.cmd == "is-rehearsal": print("true" if is_rehearsal() else "false"); return

    def kv(items):
        out = {}
        for it in items:
            k, _, v = it.partition("=")
            try: out[k] = json.loads(v)
            except json.JSONDecodeError: out[k] = v
        return out
    try:
        if a.cmd == "runmeta":
            meta = collect_run_metadata(a.kind, a.run_id, kv(a.param), a.seed)
            with open(a.out, "w") as fh: json.dump(meta, fh, indent=2)
        elif a.cmd == "finish":
            finish_run_metadata(a.path, **kv(a.param))
        else:
            print(json.dumps(wilson(a.k, a.n)))
    except MetadataError as e:
        sys.exit(f"[!] run metadata: {e}")


if __name__ == "__main__":
    _main()
