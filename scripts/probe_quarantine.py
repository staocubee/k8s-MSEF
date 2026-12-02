#!/usr/bin/env python3
"""
Standalone proof that a quarantine NetworkPolicy isolates a pod on this cluster.

It does not involve Falco or KRE: it applies, by hand, a policy of exactly the
shape KRE creates (label the pod with msef.security/quarantine-id, then a
NetworkPolicy selecting that label with policyTypes Ingress+Egress and no
rules) and observes connectivity from inside the pod and towards it.

  phase before   prober -> target must CONNECT      (positive control)
                 peer   -> prober must CONNECT      (ingress control)
  phase during   prober -> target must TIME OUT     (egress isolated)
                 prober -> DNS    must TIME OUT
                 peer   -> prober must TIME OUT     (ingress isolated)
  phase after    policy removed: both directions must CONNECT again
                 (shows the block was caused by the policy, not by an outage)

Verdict "isolated" requires every line above. Anything else is "not_isolated"
(e.g. no NetworkPolicy engine: flannel alone does not enforce policies) or
"inconclusive" (a control failed). Exit 0 only for "isolated".
The KRE-driven version of this check is run-runtime-suite.sh --isolation-probe.

  probe_quarantine.py --config C5 --attempts N [--settle SEC]

--config is the ablation configuration the cluster is in (recorded with the
git commit, so the table exporter can tie the verdict to both). The CNI, not
an MSEF component, enforces NetworkPolicies, so the probe can run in any
configuration.
"""
import re
import argparse, json, os, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import msef_common as mc  # noqa: E402

NS = "hardened"
POD = """apiVersion: v1
kind: Pod
metadata: {{name: {name}, namespace: hardened, labels: {{app: {name}}}}}
spec:
  serviceAccountName: hardened-app-sa
  automountServiceAccountToken: false
  restartPolicy: Never
  terminationGracePeriodSeconds: 0
  securityContext: {{runAsNonRoot: true, seccompProfile: {{type: RuntimeDefault}}}}
  containers:
  - name: c
    image: busybox:1.36
    command: ["httpd", "-f", "-p", "8080", "-h", "/www"]
    securityContext: {{allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, runAsNonRoot: true, runAsUser: 1000, capabilities: {{drop: ["ALL"]}}}}
    resources: {{requests: {{cpu: 20m, memory: 16Mi}}, limits: {{cpu: 100m, memory: 64Mi}}}}
    volumeMounts: [{{name: www, mountPath: /www}}]
  volumes: [{{name: www, emptyDir: {{}}}}]
"""
POLICY = """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: msef-quarantine-probe, namespace: hardened, labels: {msef.security/quarantine: "true", msef.security/probe: "true"}}
spec:
  podSelector: {matchLabels: {msef.security/quarantine-id: probe}}
  policyTypes: ["Ingress", "Egress"]
  ingress: []
  egress: []
"""
PODS = ("msef-qprobe-prober", "msef-qprobe-target", "msef-qprobe-peer")


def connect(src, ip, port, timeout, _retry=True):
    """-> 'connect' | 'timeout' | 'refused' | 'error:<text>' using busybox nc from inside pod src."""
    # busybox nc exits 1 without any message when -w expires, so a timeout is
    # recognised by the time the attempt took, not by its output.
    p = mc.kubectl("exec", "-n", NS, src, "--", "sh", "-c",
                   f"s=$(date +%s); nc -z -w {timeout} {ip} {port}; rc=$?; echo rc=$rc elapsed=$(( $(date +%s) - s ))",
                   timeout=timeout * 4 + 30)
    out = (p.stdout + p.stderr).strip()
    m = re.search(r"rc=(\d+) elapsed=(\d+)\s*$", out)
    if (p.returncode != 0 or not m) and _retry:
        # kubectl exec itself failed (kubelet transport error): nothing was observed, so observe again once
        time.sleep(2); return connect(src, ip, port, timeout, _retry=False)
    if p.returncode != 0 or not m: return f"error:{out[:200]}"
    rc, elapsed = int(m.group(1)), int(m.group(2))
    if rc == 0: return "connect"
    if "refused" in out.lower(): return "refused"
    if "timed out" in out.lower() or elapsed >= timeout - 1: return "timeout"
    return f"error:{out[:200]}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--attempts", type=int, required=True); ap.add_argument("--timeout", type=int, default=3)
    ap.add_argument("--config", required=True, help="ablation configuration label the cluster is in, e.g. C5")
    ap.add_argument("--settle", type=float, default=10.0, help="seconds to wait after changing the policy")
    a = ap.parse_args()
    rid, d = mc.new_run_dir("quarantine-probe")
    obs = []; meta = {}
    try:
        meta = mc.collect_run_metadata("quarantine-probe", rid, params=vars(a))
        json.dump(meta, open(os.path.join(d, "run.json"), "w"), indent=2)
        for n in PODS: mc.kubectl("apply", "-f", "-", stdin=POD.format(name=n), check=True)
        for n in PODS: mc.kubectl("wait", "--for=condition=Ready", f"pod/{n}", "-n", NS, "--timeout=180s", check=True, timeout=200)
        ip = {n: mc.kubectl("get", "pod", "-n", NS, n, "-o", "jsonpath={.status.podIP}", check=True).stdout.strip() for n in PODS}
        dns = mc.kubectl("get", "svc", "-n", "kube-system", "kube-dns", "-o", "jsonpath={.spec.clusterIP}", check=True).stdout.strip()
        prober, target, peer = PODS

        def phase(name):
            for i in range(a.attempts):
                obs.append({"phase": name, "attempt": i + 1, "t": mc.utcnow().isoformat(),
                            "egress_to_target": connect(prober, ip[target], 8080, a.timeout),
                            "egress_to_dns_tcp53": connect(prober, dns, 53, a.timeout),
                            "ingress_from_peer": connect(peer, ip[prober], 8080, a.timeout)})
        phase("before")
        mc.kubectl("label", "pod", "-n", NS, prober, "msef.security/quarantine-id=probe", "--overwrite", check=True)
        mc.kubectl("apply", "-f", "-", stdin=POLICY, check=True); time.sleep(a.settle)
        phase("during")
        mc.kubectl("delete", "networkpolicy", "-n", NS, "msef-quarantine-probe", check=True); time.sleep(a.settle)
        phase("after")
    except mc.MetadataError as e:
        print(f"[!] probe aborted: {e}", file=sys.stderr); obs.append({"phase": "aborted", "error": str(e)})
    finally:
        mc.kubectl("delete", "networkpolicy", "-n", NS, "msef-quarantine-probe", "--ignore-not-found")
        mc.kubectl("delete", "pod", "-n", NS, *PODS, "--ignore-not-found", "--wait=false")
    keys = ("egress_to_target", "egress_to_dns_tcp53", "ingress_from_peer")
    ph = lambda name: [o for o in obs if o["phase"] == name]
    all_is = lambda name, want: bool(ph(name)) and all(o[k] == want for o in ph(name) for k in keys)
    controls_ok = all_is("before", "connect") and all_is("after", "connect")
    if any(o["phase"] == "aborted" for o in obs) or not controls_ok: verdict = "inconclusive"
    else: verdict = "isolated" if all_is("during", "timeout") else "not_isolated"
    during = [o[k] for o in ph("during") for k in keys]
    res = {"kind": "quarantine-probe", "run_id": rid, "config": a.config, "git_commit": (meta.get("git") or {}).get("commit"),
           "batch": meta.get("batch"), "verdict": verdict, "controls_ok": controls_ok, "attempts_per_phase": a.attempts,
           "during_observations": len(during), "during_observations_blocked": sum(v == "timeout" for v in during),
           "during_summary": {k: sorted({o[k] for o in ph("during")}) for k in keys}, "observations": obs,
           "not_for_publication": mc.is_rehearsal()}
    json.dump(res, open(os.path.join(d, "probe.json"), "w"), indent=2)
    if os.path.exists(os.path.join(d, "run.json")): mc.finish_run_metadata(os.path.join(d, "run.json"))
    print(json.dumps({k: v for k, v in res.items() if k != "observations"}, indent=2)); print(f"[+] {d}")
    sys.exit(0 if verdict == "isolated" else 1)


if __name__ == "__main__":
    main()
