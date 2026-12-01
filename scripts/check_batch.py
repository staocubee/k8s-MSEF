#!/usr/bin/env python3
"""
Preflight and audit for a batch of runs (one git commit, one clean tree).

  check_batch.py preflight [--publication] [--allow-dirty] [--skip-cluster]
      Run BEFORE the first measurement. Fails unless
        * the working tree is clean (results/ excluded: harness output);
          --allow-dirty is accepted for rehearsals only and is recorded
        * HEAD equals the upstream branch head (Argo CD deploys the policies,
          Falco rules and KRE from the remote branch: an unpushed commit would
          be recorded with results the cluster did not run)
        * the Argo CD root application is synced to that same commit
          (--skip-cluster omits this; offline rehearsal only)
        * with --publication: MSEF_PUBLICATION=1 and the results root is not a
          rehearsal tree. Without it: the results root must be a rehearsal tree.
      Prints one JSON document (commit, branch, checks).

  check_batch.py audit <batch dir> [--require C0 C1 ...]
      Run AFTER the last measurement and before the tables are exported.
      Checks every run that records the batch id:
        * same git commit as batch.json, and a clean tree in every run
        * publication status consistent, and no run under a "rehearsal"
          directory flagged publishable
        * no ablation run was forced or has failed steps, every run finished
        * every required configuration has an ablation index run
        * no result file in the batch is INVALID
      Writes <batch dir>/audit.json and exits non-zero if any check failed.
      export_results_tables.py refuses a batch whose audit is missing or failed.
"""
import argparse, glob, json, os, subprocess, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import msef_common as mc  # noqa: E402

RESULT_FILES = ("mbr.json", "spr.json", "smer.json", "nper.json", "metrics.json", "probe.json")


def git(*a):
    p = subprocess.run(["git", "-C", mc.ROOT, *a], capture_output=True, text=True)
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def preflight(a):
    checks, ok = [], True

    def chk(name, passed, detail=""):
        nonlocal ok
        checks.append({"check": name, "passed": bool(passed), "detail": detail}); ok = ok and bool(passed)
    info = mc.git_info()
    clean = info["uncommitted_files"] == 0
    if a.allow_dirty and a.publication:
        chk("clean working tree", False, "--allow-dirty is not accepted for a publication batch")
    else:
        chk("clean working tree", clean or a.allow_dirty,
            "clean" if clean else f"{info['uncommitted_files']} uncommitted path(s): {info['uncommitted_sample'][:5]}" + (" (allowed: rehearsal)" if a.allow_dirty else ""))
    rc, up, err = git("rev-parse", "@{upstream}")
    if rc != 0: chk("HEAD equals upstream", False, f"no upstream branch: {err}")
    else:
        git("fetch", "--quiet")
        _, up, _ = git("rev-parse", "@{upstream}")
        chk("HEAD equals upstream", up == info["commit"], f"HEAD {info['commit'][:12]} upstream {up[:12]}")
    if not a.skip_cluster:
        p = mc.kubectl("get", "app", "-n", "argocd", "dev-root-app", "-o", "jsonpath={.status.sync.revision}")
        rev = p.stdout.strip()
        chk("Argo CD root application synced to HEAD", p.returncode == 0 and rev == info["commit"],
            f"dev-root-app revision {rev[:12] or p.stderr.strip()[:80]} HEAD {info['commit'][:12]}")
    if a.publication:
        chk("publication requested and results root is not a rehearsal tree", not mc.is_rehearsal(),
            f"MSEF_PUBLICATION={os.environ.get('MSEF_PUBLICATION')!r} results_root={mc.results_root()}")
    else:
        chk("rehearsal results root", mc.is_rehearsal(), f"results_root={mc.results_root()}")
    print(json.dumps({"kind": "batch-preflight", "passed": ok, "publication": a.publication, "allow_dirty": a.allow_dirty,
                      "git_commit": info["commit"], "branch": info["branch"], "checks": checks, "checked_at": mc.utcnow().isoformat()}, indent=2))
    sys.exit(0 if ok else 1)


def audit(a):
    b, members = mc.batch_members(a.batch_dir)
    problems, rows = [], []
    commit, publication = b["git_commit"], bool(b.get("publication"))
    if not members: problems.append("no run records this batch id")
    for d, m in members:
        name = os.path.basename(d); c = mc.run_commit(m)
        rehearsal_flag = bool(m.get("not_for_publication", True)) if "not_for_publication" in m else None
        row = {"run": name, "kind": m.get("kind") or m.get("layer") and "layer1" or "?", "git_commit": c, "dirty": mc.run_dirty(m),
               "not_for_publication": rehearsal_flag}
        rows.append(row)
        if c != commit: problems.append(f"{name}: recorded commit {str(c)[:12]} differs from the batch commit {commit[:12]}")
        if mc.run_dirty(m) and not b.get("allow_dirty"): problems.append(f"{name}: recorded from a dirty working tree")
        if mc.under_rehearsal(d) and rehearsal_flag is False:
            problems.append(f"{name}: stored under a rehearsal directory but flagged not_for_publication=false")
        if publication and (mc.under_rehearsal(d) or rehearsal_flag):
            problems.append(f"{name}: rehearsal run inside a publication batch")
        if m.get("kind") == "ablation-index":
            if (m.get("ablation") or {}).get("forced"): problems.append(f"{name}: taken with --force (cluster state did not match)")
            if m.get("failed_steps"): problems.append(f"{name}: failed steps {m['failed_steps']}")
        elif "finished" in m and not m.get("finished"): problems.append(f"{name}: did not finish")
        if m.get("invalid"): problems.append(f"{name}: {m['invalid']}")
        for f in RESULT_FILES:
            fp = os.path.join(d, f)
            if os.path.exists(fp):
                r = json.load(open(fp))
                if r.get("valid") is False: problems.append(f"{name}/{f}: INVALID ({'; '.join(r.get('invalid_reasons', []))[:200]})")
                if f == "probe.json" and r.get("verdict") == "inconclusive": problems.append(f"{name}: quarantine probe inconclusive")
    have = {m["config"] for _, m in members if m.get("kind") == "ablation-index"}
    missing = [c for c in (a.require or b.get("configs") or []) if c not in have]
    if missing: problems.append(f"no ablation run for configuration(s) {missing}")
    for f in glob.glob(os.path.join(os.path.dirname(os.path.abspath(a.batch_dir.rstrip('/\\'))), "latency-analysis-*", "analysis.json")):
        an = json.load(open(f))
        if an.get("batch") == b["batch_id"] and an.get("mixed_commits"): problems.append(f"{an['run_id']}: latency analysis mixes git commits")
    out = {"kind": "batch-audit", "batch_id": b["batch_id"], "git_commit": commit, "publication": publication, "passed": not problems,
           "problems": problems, "runs": rows, "commits_seen": sorted({str(r["git_commit"]) for r in rows}),
           "audited_at": mc.utcnow().isoformat()}
    json.dump(out, open(os.path.join(a.batch_dir, "audit.json"), "w"), indent=2)
    print(json.dumps({k: v for k, v in out.items() if k != "runs"}, indent=2)); print(f"[{'+' if not problems else '!'}] {len(rows)} runs audited")
    sys.exit(0 if not problems else 1)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("preflight"); p.add_argument("--publication", action="store_true"); p.add_argument("--allow-dirty", action="store_true")
    p.add_argument("--skip-cluster", action="store_true")
    q = sub.add_parser("audit"); q.add_argument("batch_dir"); q.add_argument("--require", nargs="*")
    a = ap.parse_args()
    try:
        {"preflight": preflight, "audit": audit}[a.cmd](a)
    except mc.MetadataError as e:
        sys.exit(f"[!] {e}")
