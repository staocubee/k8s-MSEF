#!/usr/bin/env python3
"""
Scripted stand-in for kubectl, used ONLY by tests/rehearse_offline.sh.

It lets the harness plumbing (argument handling, jq filters, file layout,
metric calculators, validity gates) run end to end on a machine without a
cluster. It is NOT a Kubernetes or Falco simulator: every "observation" it
returns is fabricated from tests/fake_behaviour.json, so numbers produced with
it mean nothing. The rehearsal script forces MSEF_RESULTS_ROOT=results/rehearsal
(gitignored) and every file written there carries not_for_publication=true.

State lives in $MSEF_FAKE_STATE/state.json. Use: MSEF_KUBECTL="python tests/fake_kubectl.py"
"""
import json, os, sys, time, uuid
from datetime import datetime, timezone

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SD = os.environ["MSEF_FAKE_STATE"]
SP = os.path.join(SD, "state.json")
BEH = json.load(open(os.environ.get("MSEF_FAKE_BEHAVIOUR", os.path.join(ROOT, "tests", "fake_behaviour.json"))))
CFG = BEH.get("config", "C5")
HAS_ADM, HAS_FALCO, HAS_KRE = CFG in ("C2", "C4", "C5"), CFG in ("C3", "C4", "C5"), CFG in ("C4", "C5")
HOLD = float(BEH.get("kre_hold", 0))


def load():
    if os.path.exists(SP): return json.load(open(SP))
    return {"pods": {}, "netpols": {}, "rb": False, "falco": [], "kre": [], "svc": {}}


def save(s): json.dump(s, open(SP, "w"))
def iso(t): return datetime.fromtimestamp(t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "000Z"
def out(s, rc=0): sys.stdout.write(s if s.endswith("\n") or not s else s + "\n"); sys.exit(rc)
def err(s, rc=1): sys.stderr.write(s + "\n"); sys.exit(rc)
def opt(args, name, default=None): return args[args.index(name) + 1] if name in args else default


def scenarios():
    rows = [l.split("\t") for l in open(os.path.join(ROOT, "k8s", "runtime-tests", "scenarios.tsv")).read().splitlines()[1:]]
    return {r[2]: {"scenario": r[0], "rule": r[3], "plan": r[4]} for r in rows}


def falco_event(t, rule, pod):
    return {"time": iso(t), "rule": rule, "priority": "Warning", "output": f"synthetic {rule} pod={pod}",
            "output_fields": {"k8s.pod.name": pod, "k8s.ns.name": "hardened", "evt.time": int(t * 1e9)}}


def register_pod(s, doc, now):
    md = doc["metadata"]; ns = md.get("namespace", "default"); name = md["name"]; key = f"{ns}/{name}"
    p = {"ns": ns, "name": name, "uid": uuid.uuid4().hex, "labels": md.get("labels", {}), "t": now, "gone_at": None, "log": []}
    b = BEH.get("pods", {}).get(name, {})
    sc = scenarios().get(name)
    if sc and md.get("labels", {}).get("security") == "runtime-test":
        t_att = now + 0.30
        p["log"] = [(now + 0.05, "MSEF_READY"), (now + 0.25, "MSEF_PROBE_PRE ok" if not b.get("no_pre_probe") else "MSEF_PROBE_PRE fail"),
                    (t_att, f"MSEF_ATTACK_START scenario={sc['scenario']}"), (t_att + 0.02, "MSEF_ATTACK_DONE")]
        if b.get("premature") and HAS_FALCO: s["falco"].append(falco_event(now + 0.10, sc["rule"], name))
        if b.get("never_starts"): p["log"] = p["log"][:2]
        detect = HAS_FALCO and b.get("detect", True) and not b.get("never_starts")
        if detect:
            t_det = t_att + float(b.get("detect_delay", 0.15)); s["falco"].append(falco_event(t_det, sc["rule"], name))
            if HAS_KRE and b.get("kre", True):
                t_rx = t_det + 0.05; t_q = t_rx + 0.02; ok = b.get("contain", True)
                t_conf = t_q + HOLD + 0.03
                actions = []
                if "QUARANTINE" in sc["plan"]:
                    pol = f"msef-quarantine-{p['uid'][:12]}"; actions.append({"action": "quarantine", "ok": True, "policy": pol, "t_done": t_q})
                    s["netpols"][pol] = {"created": iso(t_q), "labels": {"msef.security/quarantine": "true"}, "blocks": name if b.get("enforced", True) else None, "from": t_q}
                if "REVOKE" in sc["plan"]: actions.append({"action": "revoke_sa", "ok": True, "removed_rolebindings": [{"name": "msef-attack-sa-probe"}]}); s["rb_gone_at"] = t_q
                actions.append({"action": "terminate", "ok": ok})
                s["kre"].append({"status": "processed", "falco_rule": sc["rule"], "target_namespace": "hardened", "target_pod": name,
                                 "target_pod_uid": p["uid"], "t_received": t_rx, "t_dequeued": t_rx + 0.001, "queue_wait_seconds": 0.001,
                                 "action_taken": sc["plan"], "actions": actions, "t_quarantined": t_q if "QUARANTINE" in sc["plan"] else None,
                                 "t_actions_done": t_conf, "t_confirmed": t_conf if ok else None, "quarantine_hold_seconds": HOLD,
                                 "network_enforcement_verified": False, "success": bool(ok),
                                 "mttc_seconds": round(t_conf - t_rx, 6) if ok else None, "kre_mode": "async"})
                if ok: p["gone_at"] = t_conf
                p["quarantined_at"] = t_q if ("QUARANTINE" in sc["plan"] and b.get("enforced", True)) else None
    elif name.startswith("benign-") and b.get("alert") and HAS_FALCO:
        s["falco"].append(falco_event(now + 0.4, b["alert"], name))
    s["pods"][key] = p


def pod_json(p):
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": p["name"], "namespace": p["ns"], "uid": p["uid"], "labels": p["labels"], "creationTimestamp": iso(p["t"])[:19] + "Z"},
            "spec": {"nodeName": "fake-node-1", "containers": [{"name": "c", "image": "busybox:1.36"}]},
            "status": {"phase": "Running", "podIP": "10.244.0.9",
                       "containerStatuses": [{"name": "c", "ready": True, "restartCount": 0, "imageID": "docker.io/library/busybox@sha256:" + "0" * 64,
                                              "state": {"running": {"startedAt": iso(p["t"] + 0.04)[:19] + "Z"}}}]}}


def alive(s, now, ns=None):
    return [p for p in s["pods"].values() if (p["gone_at"] is None or now < p["gone_at"]) and (ns is None or p["ns"] == ns)]


def match(p, sel):
    return all(p["labels"].get(k) == v for k, v in (x.split("=") for x in sel.split(","))) if sel else True


STATIC_PODS = {
    "falco": [("falco-fake1", {"app.kubernetes.io/name": "falco"}, "docker.io/falcosecurity/falco:FAKE"),
              ("falco-falcosidekick-fake", {"app.kubernetes.io/name": "falcosidekick", "app.kubernetes.io/component": "core"}, "docker.io/falcosecurity/falcosidekick:FAKE")] if HAS_FALCO else [],
    "gatekeeper-system": [("gatekeeper-controller-fake", {"control-plane": "controller-manager"}, "openpolicyagent/gatekeeper:FAKE")] if HAS_ADM else [],
    "kyverno": [("kyverno-admission-fake", {"app.kubernetes.io/component": "admission-controller"}, "ghcr.io/kyverno/kyverno:FAKE")] if HAS_ADM else [],
    "kube-system": [("calico-node-fake", {"k8s-app": "calico-node"}, "docker.io/calico/node:FAKE")],
}
if HAS_KRE: STATIC_PODS["hardened"] = [("msef-kre-handler-fake", {"app": "msef-kre-handler"}, "staocube/msef-kre-handler:FAKE")]


def static_pod(ns, name, labels, image):
    return {"metadata": {"name": name, "namespace": ns, "uid": "static-" + name, "labels": labels},
            "spec": {"containers": [{"name": "main" if "falco-fake" not in name else "falco", "image": image}]},
            "status": {"phase": "Running", "containerStatuses": [{"name": "main" if "falco-fake" not in name else "falco", "ready": True, "restartCount": 0,
                                                                   "imageID": image + "@sha256:" + "f" * 64}]}}


def admission(doc):
    """Fabricated admission decisions that exercise every oracle branch. Returns (rc, message)."""
    kind, name = doc["kind"], doc["metadata"]["name"]
    inj = BEH.get("admission_errors", {})
    for needle, msg in inj.items():
        if needle in name: return 1, msg
    if not HAS_ADM: return 0, f"{kind.lower()}/{name} created (server dry run)"
    deny = lambda hook, body: (1, f'Error from server (Forbidden): error when creating "x": admission webhook "{hook}" denied the request: {body}')
    if kind == "Pod":
        sp = doc["spec"]; c = sp["containers"][0]; sc = c.get("securityContext", {})
        img = c["image"]
        if "staocube/" in img and "k8-web-app" not in img:
            return deny("mutate.kyverno.svc-fail", f"\n\npolicy Pod/hardened/{name} for resource violation: \n\nverify-signed-images:\n  verify-staocube-cosign-signature: 'failed to verify image {img}: no matching signatures'")
        if sc.get("privileged") or sp.get("hostNetwork") or sp.get("hostPID") or sc.get("allowPrivilegeEscalation") is True:
            return 1, f'Error from server (Forbidden): pods "{name}" is forbidden: violates PodSecurity "restricted:latest": privileged (container "app" must not set securityContext.privileged=true)'
        if sc.get("readOnlyRootFilesystem") is False: return deny("validation.gatekeeper.sh", "[enforce-strict-pod-security] readOnlyRootFilesystem must be true")
        if sp.get("serviceAccountName") == "default": return deny("validation.gatekeeper.sh", "[require-container-resources] synthetic unintended denial")
        if not c.get("resources", {}).get("limits"): return deny("validation.gatekeeper.sh", "[require-container-resources] container <app> has no resource limits")
        for e in c.get("env", []) or []:
            if "secretKeyRef" in (e.get("valueFrom") or {}): return deny("validate.kyverno.svc-fail", f"\n\nresource Pod/hardened/{name} was blocked due to the following policies \n\ndisallow-secret-env:\n  check-env: Secret environment variables are not permitted.")
        for v in sp.get("volumes", []) or []:
            if (v.get("secret") or {}).get("optional"): return deny("validate.kyverno.svc-fail", f"\n\nresource Pod/hardened/{name} was blocked due to the following policies \n\nrestrict-secret-volume:\n  r: Secret volumes must not be optional.")
    if kind in ("Role", "ClusterRole"):
        for r in doc.get("rules", []):
            if "*" in r.get("verbs", []) + r.get("resources", []) + r.get("apiGroups", []): return deny("validation.gatekeeper.sh", "[restrict-wildcard-rbac] wildcard not allowed")
            if "secrets" in r.get("resources", []): return deny("validation.gatekeeper.sh", "[restrict-secret-access-rbac] secrets access not allowed")
    if kind == "Secret": return deny("validate.kyverno.svc-fail", f"\n\nresource Secret/hardened/{name} was blocked due to the following policies \n\ndisallow-plain-secret:\n  r: Manual Secret resources are not allowed")
    if kind == "ConfigMap" and "plaintext" in name: return deny("validate.kyverno.svc-fail", f"\n\nresource ConfigMap/hardened/{name} was blocked due to the following policies \n\ndisallow-sensitive-configmaps:\n  r: Sensitive data must not be stored inside ConfigMaps.")
    return 0, f"{kind.lower()}/{name} created (server dry run)"


def main():
    a = sys.argv[1:]; now = time.time(); s = load(); verb = a[0]
    ns = opt(a, "-n"); sel = opt(a, "-l"); o = opt(a, "-o", "")
    if verb == "version":
        out(json.dumps({"clientVersion": {"gitVersion": "v0.0.0-fake"}, "serverVersion": {"gitVersion": "v0.0.0-FAKE-not-a-cluster"}}))
    if verb == "config": out("fake-rehearsal-context")
    if verb == "create": out("created")
    if verb == "label": save(s); out("labeled")
    if verb == "rollout": out("rolled out")

    if verb == "apply":
        f = opt(a, "-f"); text = sys.stdin.read() if f == "-" else open(f).read()
        docs = [d for d in yaml.safe_load_all(text) if d]
        if "--dry-run=server" in a:
            rc, msgs = 0, []
            for d in docs:
                r, m = admission(d); rc = rc or r; msgs.append(m)
            (out if rc == 0 else err)("\n".join(msgs), rc)
        for d in docs:
            k = d["kind"]
            if k == "Pod":
                b = BEH.get("pods", {}).get(d["metadata"]["name"], {})
                if b.get("apply_fails"): err(f'Error from server (Forbidden): admission webhook "validation.gatekeeper.sh" denied the request: [synthetic] {d["metadata"]["name"]}')
                register_pod(s, d, now)
            elif k == "NetworkPolicy":
                s["netpols"][d["metadata"]["name"]] = {"created": iso(now), "labels": d["metadata"].get("labels", {}), "blocks": "msef-qprobe-prober" if (d["metadata"]["name"] == "msef-quarantine-probe" and BEH.get("probe_enforced", True)) else None, "from": now}
            elif k == "RoleBinding": s["rb"] = True; s["rb_gone_at"] = None
            elif k == "Service": s["svc"][d["metadata"]["name"]] = "10.96.7.7"
            elif k == "Namespace": s.setdefault("nss", {})[d["metadata"]["name"]] = d["metadata"].get("labels", {})
        save(s); out("applied")

    if verb == "delete":
        if "networkpolicy" in a:
            name = next((x for x in a[a.index("networkpolicy") + 1:] if not x.startswith("-") and x not in (ns, sel)), None)
            for n in list(s["netpols"]):
                if (name and n == name) or (sel and all(s["netpols"][n]["labels"].get(k) == v for k, v in (x.split("=") for x in sel.split(",")))): del s["netpols"][n]
        elif "pod" in a:
            for n in [x for x in a[a.index("pod") + 1:] if not x.startswith("-") and x != ns]: s["pods"].pop(f"{ns}/{n}", None)
        elif "-f" in a:
            for d in yaml.safe_load_all(open(opt(a, "-f"))):
                if d and d["kind"] == "Pod": s["pods"].pop(f"{d['metadata'].get('namespace', 'default')}/{d['metadata']['name']}", None)
                if d and d["kind"] == "NetworkPolicy": s["netpols"].pop(d["metadata"]["name"], None)
                if d and d["kind"] == "Namespace": s.get("nss", {}).pop(d["metadata"]["name"], None)
        save(s); out("deleted")

    if verb == "wait":
        if "--for=delete" in a: out("")
        tgt = [x for x in a if x.startswith("pod/")]
        names = [t[4:] for t in tgt] or [p["name"] for p in alive(s, now, ns) if match(p, sel)]
        if not names: err("error: no matching resources found")
        if any(BEH.get("pods", {}).get(n, {}).get("not_ready") for n in names): err("error: timed out waiting for the condition")
        out("condition met")

    if verb == "logs":
        if ns == "falco": out("Loading rules from file /etc/falco/rules.d/msef-runtime-rules.yaml\n" + "\n".join(json.dumps(e) for e in s["falco"]))
        name = next(x for x in a[1:] if not x.startswith("-") and x not in (ns,))
        p = s["pods"].get(f"{ns}/{name}")
        if not p: err(f'Error from server (NotFound): pods "{name}" not found')
        lines = list(p["log"])
        if p.get("quarantined_at") is not None and HOLD > 0:
            lines += [(p["quarantined_at"] + 1 + i, "MSEF_PROBE fail") for i in range(int(HOLD) - 1)]
        elif HOLD > 0 and p["log"]:
            lines += [(p["t"] + 1 + i, "MSEF_PROBE ok") for i in range(int(HOLD))]
        if "-f" in a and p["gone_at"]: time.sleep(max(0, min(p["gone_at"] - time.time(), 3)))
        out("\n".join(f"{iso(t)} {m}" for t, m in lines if t <= time.time() + 60))

    if verb == "exec":
        cmd = a[a.index("--") + 1:]; target = next(x for x in a[1:a.index("--")] if not x.startswith("-") and x != ns)
        if "msef-kre-handler" in target:
            if not HAS_KRE: err("Error from server (NotFound): deployments.apps not found")
            if cmd[0] == "python": out(json.dumps({"status": "ok", "mode": "async", "queue_depth": 0, "rule_plans": 10, "quarantine_hold_seconds": HOLD, "workers": 4}))
            if cmd[0] == "cat": out("\n".join(json.dumps(r) for r in s["kre"]))
            out("")
        if cmd[0] == "curl":
            if target == "test-default-deny": err("curl: (28) Connection timed out after 5001 milliseconds", 28)
            out("")
        if cmd[0] == "nslookup":
            if target == "test-default-deny": err(";; connection timed out; no servers could be reached", 1)
            out("Server:\t\t10.96.0.10\nAddress:\t10.96.0.10:53\n\nName:\tkubernetes.default.svc.cluster.local\nAddress: 10.96.0.1")
        if cmd[0] == "sh":
            blocked = any(n.get("blocks") == "msef-qprobe-prober" for n in s["netpols"].values()) and ("10.244.0.9" in cmd[-1] or target == "msef-qprobe-prober")
            out("nc: 10.244.0.9 (10.244.0.9:8080): Connection timed out\nrc=1 elapsed=3" if blocked else "rc=0 elapsed=0")
        err("fake kubectl: unsupported exec " + " ".join(cmd), 64)

    if verb == "get":
        kind = a[1]
        if kind == "--raw":
            if "proxy/metrics" in a[2]: out("# TYPE kubelet_cgroup_version gauge\nkubelet_cgroup_version 2")
            if "metrics.k8s.io" in a[2]: out("{}")
            err("not found")
        if kind == "nodes":
            out(json.dumps({"items": [{"metadata": {"name": f"fake-node-{i}", "labels": {"node.kubernetes.io/instance-type": "FAKE.Shape", "topology.kubernetes.io/zone": "fake-ad-1"}},
                                       "spec": {"providerID": "kind://fake/fake-node"},
                                       "status": {"capacity": {"cpu": "4", "memory": "16000000Ki"},
                                                  "conditions": [{"type": "Ready", "status": "True"}],
                                                  "nodeInfo": {"architecture": "amd64", "osImage": "FAKE OS (rehearsal)", "kernelVersion": "5.15.0-fake",
                                                               "containerRuntimeVersion": "containerd://0.0.0-fake", "kubeletVersion": "v0.0.0-fake"}}} for i in (1, 2, 3)]}))
        if kind == "namespaces":
            out(json.dumps({"items": [{"metadata": {"name": n}} for n in ["kube-system", "hardened"] + [k for k in STATIC_PODS if STATIC_PODS[k]]]}))
        if kind in ("ns", "namespace"):
            nsname = next((x for x in a[2:] if not x.startswith("-") and x != o), None)
            if nsname and nsname != "hardened":   # namespaces the harness created itself
                if nsname not in s.get("nss", {}): err(f'Error from server (NotFound): namespaces "{nsname}" not found')
                out(json.dumps({"metadata": {"name": nsname, "labels": s["nss"][nsname]}}))
            if "jsonpath" in o: out(BEH.get("psa", "restricted") if BEH.get("psa", "restricted") != "none" else "")
            out("hardened Active")
        if kind in ("pods", "pod"):
            name = next((x for x in a[2:] if not x.startswith("-") and x not in (ns, sel, o)), None)
            if name:
                p = s["pods"].get(f"{ns}/{name}")
                if not p or (p["gone_at"] and now >= p["gone_at"]): err(f'Error from server (NotFound): pods "{name}" not found')
                if "jsonpath" in o: out("Running" if "phase" in o else p["uid"] if "uid" in o else "10.244.0.9")
                out(json.dumps(pod_json(p)))
            items = [static_pod(ns, *x) for x in STATIC_PODS.get(ns, []) if all(x[1].get(k) == v for k, v in (y.split("=") for y in (sel or "").split(",") if y))]
            items += [pod_json(p) for p in alive(s, now, ns) if match(p, sel)]
            if "jsonpath" in o: out(" ".join(i["metadata"]["name"] for i in items))
            out(json.dumps({"items": items}))
        if kind == "networkpolicy":
            out(json.dumps({"items": [{"metadata": {"name": n, "creationTimestamp": v["created"]}, "spec": {"podSelector": {}}} for n, v in s["netpols"].items()
                                      if v["labels"].get("msef.security/quarantine") == "true"]}))
        if kind == "rolebinding":
            gone = s.get("rb_gone_at"); present = s["rb"] and not (gone and now >= gone)
            (out if present else err)("msef-attack-sa-probe" if present else "Error from server (NotFound)", 0 if present else 1)
        if kind == "svc": out("10.96.7.7")
        if kind == "pvc": out("Bound")
        if kind in ("validatingwebhookconfigurations", "mutatingwebhookconfigurations"):
            out(json.dumps({"items": ([{"metadata": {"name": "gatekeeper-validating-webhook-configuration"}}] if kind.startswith("validating") else []) +
                            [{"metadata": {"name": "kyverno-resource-webhook-cfg"}}] if HAS_ADM else []}))
        if kind == "clusterpolicy":
            if not HAS_ADM: err("Error from server (NotFound): clusterpolicies not found")
            out(json.dumps({"metadata": {"name": "verify-signed-images"}, "spec": {"validationFailureAction": "Enforce"}, "status": {"conditions": [{"type": "Ready", "status": "True"}]}}))
        if kind.startswith("k8s"):
            if not HAS_ADM: err(f"error: the server doesn't have a resource type \"{kind}\"")
            out(json.dumps({"metadata": {"name": a[2]}, "spec": {"enforcementAction": "deny"}}))
        if kind == "ds":
            if ns == "falco": out(json.dumps({"items": [{"metadata": {"name": "falco"}, "status": {"desiredNumberScheduled": 3, "numberReady": 3}}] if HAS_FALCO else []}))
            out(json.dumps({"items": [{"metadata": {"name": "calico-node"}, "status": {"desiredNumberScheduled": 3, "numberReady": 3}}] if ns == "kube-system" else []}))
        if kind == "configmap" or kind == "cm":
            v = yaml.safe_load(open(os.path.join(ROOT, "gitops", "platform", "dev", "falco", "values.yaml")))
            out(json.dumps({"items": [{"metadata": {"name": "falco-rules"}, "data": {**v["customRules"], "falco.yaml": "json_output: true"}}] if HAS_FALCO else []}))
        if kind == "deploy":
            if "-A" in a: out("")
            if not HAS_KRE: err('Error from server (NotFound): deployments.apps "msef-kre-handler" not found')
            out(json.dumps({"metadata": {"name": "msef-kre-handler"}, "status": {"readyReplicas": 1},
                            "spec": {"template": {"spec": {"containers": [{"image": "staocube/msef-kre-handler:FAKE"}]}}}}))
        if kind in ("applications.argoproj.io",): out(json.dumps({"items": []}))
    err("fake kubectl: unsupported command: " + " ".join(a), 64)


if __name__ == "__main__":
    main()
