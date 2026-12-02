#!/usr/bin/env python3
"""
NPER - Network Policy Enforcement Rate, with an explicit oracle.

  measure_network.py --config C5 --repeats N

Deploys k8s/network-test/network-environment.yaml and runs the probes listed in
k8s/network-test/tests.tsv from inside the test pods (kubectl exec).

Oracle per probe attempt:
  ALLOW  the probe completed (curl exit 0 / nslookup resolved the name)
  BLOCK  the connection attempt timed out (curl exit 28; nslookup "no servers
         could be reached"). A dropped packet is what a NetworkPolicy deny
         looks like from inside the pod.
  ERROR  everything else: kubectl exec failure, pod not Ready, tool missing,
         DNS failure of an http probe (curl 6), connection refused (curl 7 -
         something answered, so nothing was dropped), TLS errors, HTTP errors.
An ERROR is never a block.

A block-expected test is *correctly enforced* only if, in every repetition,
the tested pod got BLOCK and its control pod - which is allowed to reach the
same target - got ALLOW for the identical probe immediately before. Without
the control, an unreachable target would be indistinguishable from enforcement.
Allow-expected tests are positive controls: all must ALLOW or the run is INVALID.

  NPER = correctly enforced block tests / block-expected tests   (Wilson 95% CI)

Hostnames of http targets are resolved once by the harness and pinned with
curl --resolve, so a DNS block cannot masquerade as an HTTP block.
"SERVICE_IP:<ns>/<svc>" is replaced by the Service's ClusterIP.
"""
import argparse, json, os, shutil, socket, sys, time
from urllib.parse import urlparse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import msef_common as mc  # noqa: E402

ROOT = mc.ROOT
NS = "connectivity-tests"
ENV_FILE = os.path.join(ROOT, "k8s", "network-test", "network-environment.yaml")
TESTS = os.path.join(ROOT, "k8s", "network-test", "tests.tsv")


def classify_http(rc, out):
    if rc == 0: return "ALLOW"
    if rc == 28: return "BLOCK"
    return "ERROR"


def classify_dns(rc, out):
    low = out.lower()
    if "no servers could be reached" in low or "connection timed out" in low: return "BLOCK"
    if rc == 0 and "address" in low and not any(x in low for x in ("can't resolve", "can't find", "nxdomain", "servfail")): return "ALLOW"
    return "ERROR"


def probe(pod, kind, target, timeout, resolve=None, _retries=2):
    if kind == "http":
        cmd = ["curl", "-sS", "-o", "/dev/null", "--connect-timeout", str(timeout), "--max-time", str(timeout + 3)]
        if resolve: cmd += ["--resolve", resolve]
        cmd.append(target)
    elif kind == "dns":
        cmd = ["nslookup", f"-timeout={timeout}", target]
    else:
        raise ValueError(f"unknown probe kind {kind!r}")
    t = mc.utcnow().isoformat()
    p = mc.kubectl("exec", "-n", NS, pod, "--", *cmd, timeout=timeout * 6 + 30)
    out = (p.stdout + p.stderr).strip()
    # kubectl exec itself failed in transport (kubelet closed the stream): nothing was observed
    # in the pod, so the probe is repeated. A probe that ran is never repeated.
    if _retries and any(s in out for s in ("error sending request", "error: unable to upgrade", "Internal error occurred")):
        time.sleep(2)
        return probe(pod, kind, target, timeout, resolve, _retries - 1)
    exec_failed = any(s in out for s in ("Error from server", "error: unable to upgrade", "executable file not found", "container not found",
                                         "error sending request", "Internal error occurred"))
    verdict = "ERROR" if exec_failed else (classify_http if kind == "http" else classify_dns)(p.returncode, out)
    return {"t": t, "pod": pod, "probe": kind, "target": target, "exit_code": p.returncode, "verdict": verdict, "output": out[:500]}


def score(tests):
    """tests: [{expected, attempts:[{verdict, control_verdict}]}]. Pure; unit-tested offline."""
    allow = [t for t in tests if t["expected"] == "allow"]; block = [t for t in tests if t["expected"] == "block"]
    reasons = []
    bad_ctl = [t["name"] for t in allow if not t["attempts"] or any(a["verdict"] != "ALLOW" for a in t["attempts"])]
    if not allow: reasons.append("no allow-expected positive controls")
    if bad_ctl: reasons.append(f"allow-expected tests not ALLOW in every repetition: {bad_ctl}")
    if not block: reasons.append("no block-expected tests")
    for t in block:
        att = t["attempts"]
        t["control_ok"] = bool(att) and all(a["control_verdict"] == "ALLOW" for a in att)
        t["errors"] = sum(a["verdict"] == "ERROR" for a in att)
        t["enforced"] = t["control_ok"] and bool(att) and all(a["verdict"] == "BLOCK" for a in att)
        t["leaked"] = any(a["verdict"] == "ALLOW" for a in att)
    undecidable = [t["name"] for t in block if not t["control_ok"] or (t["errors"] and not t["leaked"])]
    if undecidable: reasons.append(f"block tests with a failed control or ERROR attempts (cannot be judged): {undecidable}")
    valid = not reasons
    k, n = sum(t["enforced"] for t in block), len(block)
    return {"valid": valid, "invalid_reasons": reasons, "enforced": k, "block_tests": n,
            "leaked": [t["name"] for t in block if t["leaked"]],
            "score": round(k / n, 6) if (valid and n) else None,
            "ci95_wilson": mc.wilson(k, n) if valid else [None, None], "ci_method": "wilson",
            "positive_controls": {"total": len(allow), "allowed": len(allow) - len(bad_ctl)}}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True); ap.add_argument("--repeats", type=int, required=True)
    ap.add_argument("--timeout", type=int, default=5, help="per-probe connect timeout, seconds")
    ap.add_argument("--settle", type=float, default=15.0, help="seconds to wait after pods are Ready for policy programming")
    ap.add_argument("--keep", action="store_true", help="do not delete the test environment afterwards")
    a = ap.parse_args()
    rid, d = mc.new_run_dir(f"nper-{a.config}")
    with open(TESTS) as f:
        lines = f.read().splitlines()
    cols = lines[0].split("\t"); tests = [dict(zip(cols, l.split("\t"))) for l in lines[1:] if l.strip()]
    meta = mc.collect_run_metadata("nper", rid, params={"config": a.config, "repeats": a.repeats, "timeout_seconds": a.timeout,
                                                         "settle_seconds": a.settle, "tests": tests})
    json.dump(meta, open(os.path.join(d, "run.json"), "w"), indent=2)
    shutil.copy(TESTS, d)
    try:
        mc.kubectl("apply", "-f", ENV_FILE, check=True)
        pods = sorted({t["source_pod"] for t in tests} | {t["control_pod"] for t in tests if t["control_pod"]})
        for pod in pods:
            mc.kubectl("wait", "--for=condition=Ready", f"pod/{pod}", "-n", NS, "--timeout=180s", check=True, timeout=200)
        mc.kubectl("wait", "--for=condition=Ready", "pod/isolated-app", "-n", "isolated-target", "--timeout=180s", check=True, timeout=200)
        time.sleep(a.settle)
        for t in tests:
            if t["expected"] not in ("allow", "block"): sys.exit(f"tests.tsv: bad expectation in {t}")
            if t["expected"] == "block" and not t["control_pod"]: sys.exit(f"tests.tsv: block test {t['name']} has no control_pod")
            target, resolve = t["target"], None
            if "SERVICE_IP:" in target:
                ns, svc = target.split("SERVICE_IP:")[1].split("/")
                ip = mc.kubectl("get", "svc", "-n", ns, svc, "-o", "jsonpath={.spec.clusterIP}", check=True).stdout.strip()
                if not ip: sys.exit(f"service {ns}/{svc} has no ClusterIP")
                target = target.replace(f"SERVICE_IP:{ns}/{svc}", ip)
            elif t["probe"] == "http":
                u = urlparse(target); port = u.port or (443 if u.scheme == "https" else 80)
                resolve = f"{u.hostname}:{port}:{socket.gethostbyname(u.hostname)}"
            t["resolved_target"], t["resolve"], t["attempts"] = target, resolve, []
            for rep in range(1, a.repeats + 1):
                ctl = probe(t["control_pod"], t["probe"], target, a.timeout, resolve) if t["control_pod"] else None
                res = probe(t["source_pod"], t["probe"], target, a.timeout, resolve)
                t["attempts"].append({"rep": rep, **res, "control": ctl, "control_verdict": ctl["verdict"] if ctl else None})
    except mc.MetadataError as e:
        mc.finish_run_metadata(os.path.join(d, "run.json"), aborted=str(e))
        sys.exit(f"[!] NPER aborted, nothing published: {e}")
    finally:
        if not a.keep: mc.kubectl("delete", "-f", ENV_FILE, "--ignore-not-found", "--wait=false")
    res = {"metric": "NPER", "run_id": rid, "config": a.config, "repeats": a.repeats, **score(tests),
           "git_commit": meta["git"]["commit"], "not_for_publication": meta["not_for_publication"]}
    json.dump(tests, open(os.path.join(d, "attempts.json"), "w"), indent=2)
    json.dump(res, open(os.path.join(d, "nper.json"), "w"), indent=2)
    mc.finish_run_metadata(os.path.join(d, "run.json"))
    print(json.dumps(res, indent=2))
    if not res["valid"]:
        sys.exit(f"INVALID RUN {rid}: {'; '.join(res['invalid_reasons'])} (nothing published)")
    shutil.copy(os.path.join(d, "nper.json"), os.path.join(mc.latest_dir(), "nper.json"))


if __name__ == "__main__":
    main()
