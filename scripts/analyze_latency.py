#!/usr/bin/env python3
"""
Statistics for admission-latency trials written by bench_admission.py.
Raw samples in, statistics out; this script never measures anything.

  analyze_latency.py --baseline-config C0 --bootstrap-B 10000 --bootstrap-seed 7 --batch results/runs/batch-<ts>
  analyze_latency.py --baseline-config C0 ... --ablation-runs results/runs/ablation-C0-<ts> results/runs/ablation-C5-<ts>
  analyze_latency.py --baseline-config C0 ... results/runs/bench-C0-<ts> results/runs/bench-C5-<ts>

Inputs are always explicit: the trials of one batch (--batch: every bench run
that records that batch id), the child trials of the named ablation index runs
(--ablation-runs), or the listed trial directories. There is no "latest run"
selection and no glob over the results tree inside this script; the output
lists every input with its run id, configuration, block, trial, ablation index
and git commit (2026-12-01: an analysis silently used two superseded trials).

Trials are grouped by their recorded config. Only phase=measure rows are used
(warm-up rows stay in the CSV but are excluded here); failed requests are
counted and excluded from latency statistics.

Per config (pooled over its trials) and per trial:
  n, failed, mean, sample SD, P50/P90/P95/P99 (linear interpolation), each
  percentile and the mean with a percentile-bootstrap 95% CI.
Per config vs. the baseline config:
  Welch's t (t, df, two-sided p), Mann-Whitney U (two-sided p),
  Cohen's d (pooled SD), Hedges' g, Cliff's delta (= 2U/(n1*n2) - 1),
  and bootstrap 95% CIs for the differences in mean, median, P95 and P99.
Server side, per config: the apiserver's own webhook latency histogram
(apiserver_admission_webhook_admission_duration_seconds, CREATE), summed over
the trials' before/after scrapes: calls, mean, bucket-estimated P50/P95/P99 per
webhook. It is the admission share of the client-side number; a trial without
it (apiserver_webhook_latency.json) is rejected.
Primary comparison (per_trial_vs_baseline): the unit is the TRIAL, not the
request. Each configuration's per-trial medians are compared with the
baseline's, paired by block when both were measured in the same blocks
(randomised complete blocks from ablation_schedule.py): per-block differences,
their mean with a t interval, median, range, and the exact Wilcoxon signed-rank
p (with B blocks it cannot go below 2/2^B: 0.0625 for five). Requests inside
one trial are sequential and autocorrelated, so the pooled-sample tests above
overstate the evidence and are secondary.
Platform webhooks: admission webhooks that do not belong to Gatekeeper or
Kyverno (on OKE: oke-resource-leak-protection.oke.com) are called in every
configuration, C0 included. They are reported separately per configuration
(platform_webhooks) so their share is not attributed to MSEF.
Refuses to run when trials come from different client locations or request
shapes, when a trial is unfinished or never reached a stable warm-up
(run.json settle.stable), and when trials come from different git commits
unless --allow-mixed-commits is given; the output then carries
mixed_commits=true and the table exporter prints a warning.
"""
import argparse, csv, json, math, os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import msef_common as mc  # noqa: E402
import numpy as np  # noqa: E402
from scipy import stats  # noqa: E402

PCTS = (50, 90, 95, 99)


def load(run):
    meta = json.load(open(os.path.join(run, "run.json")))
    if meta.get("kind") != "bench": sys.exit(f"{run}: not a bench run")
    if not meta.get("finished"): sys.exit(f"{run}: trial did not finish; exclude it explicitly or repeat it")
    rows = [r for r in csv.DictReader(open(os.path.join(run, "latencies.csv"))) if r["phase"] == "measure"]
    if not rows: sys.exit(f"{run}: no measured samples")
    ok = np.array([float(r["latency_ms"]) for r in rows if r["ok"] == "True"])
    rtt = [float(r["latency_ms"]) for r in csv.DictReader(open(os.path.join(run, "api_rtt.csv"))) if r["ok"] == "True"]
    wp = os.path.join(run, "apiserver_webhook_latency.json")
    if not os.path.exists(wp) or meta.get("apiserver_scrape_error"):
        sys.exit(f"{run}: no apiserver webhook latency (scrape failed or trial predates it); repeat the trial")
    settle = meta.get("settle")
    if not settle or settle.get("stable") is not True:
        sys.exit(f"{run}: no stable warm-up recorded (run.json settle); the trial predates the settle step or never stabilised")
    return {"dir": run, "meta": meta, "ok": ok, "failed": sum(r["ok"] != "True" for r in rows), "rtt": np.array(rtt),
            "webhooks": json.load(open(wp))["webhooks"], "index": None}


MSEF_WEBHOOK = ("gatekeeper", "kyverno")


def select(a):
    """-> [(trial dir, ablation index run id or None)] from exactly one explicit source."""
    given = [bool(a.batch), bool(a.ablation_runs), bool(a.runs)]
    if sum(given) != 1: sys.exit("give exactly one of --batch DIR, --ablation-runs DIR..., or trial directories")
    if a.runs: return [(r.rstrip("/\\"), None) for r in a.runs], None
    out, batch_id = [], None
    if a.batch:
        b = json.load(open(os.path.join(a.batch, "batch.json"))); batch_id = b["batch_id"]
        runs_dir = os.path.dirname(os.path.abspath(a.batch.rstrip("/\\")))
        idx_dirs = [os.path.join(runs_dir, d) for d in sorted(os.listdir(runs_dir)) if d.startswith("ablation-")
                    and os.path.exists(os.path.join(runs_dir, d, "run.json"))
                    and json.load(open(os.path.join(runs_dir, d, "run.json"))).get("batch") == batch_id]
        if not idx_dirs: sys.exit(f"batch {batch_id}: no ablation index run records this batch id")
    else:
        idx_dirs = [d.rstrip("/\\") for d in a.ablation_runs]
    for d in idx_dirs:
        idx = json.load(open(os.path.join(d, "run.json")))
        if idx.get("kind") != "ablation-index": sys.exit(f"{d}: not an ablation index run")
        if any("latency" in f for f in idx.get("failed_steps", [])):
            sys.exit(f"{d}: a latency trial of this ablation run failed ({idx['failed_steps']}); repeat the run or leave it out explicitly")
        for c in idx["child_runs"]:
            if c.startswith("bench-"): out.append((os.path.join(os.path.dirname(d), c), idx["run_id"]))
    if not out: sys.exit("the selected ablation runs contain no latency trials")
    return out, batch_id


def per_trial_vs_baseline(base, cfg):
    """base, cfg: [(block, trial median ms)]. Paired by block when the block sets are equal and unique."""
    bb, cb = dict(base), dict(cfg)
    paired = len(bb) == len(base) and len(cb) == len(cfg) and set(bb) == set(cb) and None not in bb
    r = lambda v: None if v is None else round(float(v), 4)
    out = {"unit": "trial (median of its measured requests)", "baseline_trial_medians_ms": [r(v) for _, v in base],
           "config_trial_medians_ms": [r(v) for _, v in cfg], "paired_by_block": paired}
    if not paired:
        out["delta_of_mean_trial_medians_ms"] = r(np.mean([v for _, v in cfg]) - np.mean([v for _, v in base]))
        out["note"] = "trials could not be paired by block (different or repeated blocks); no interval is given"
        return out
    blocks = sorted(bb); d = np.array([cb[b] - bb[b] for b in blocks])
    out.update(blocks=blocks, delta_ms_per_block=[r(x) for x in d], n_blocks=int(len(d)), mean_delta_ms=r(d.mean()),
               median_delta_ms=r(np.median(d)), min_delta_ms=r(d.min()), max_delta_ms=r(d.max()),
               blocks_slower_than_baseline=int((d > 0).sum()))
    if len(d) >= 2:
        h = stats.t.ppf(0.975, len(d) - 1) * d.std(ddof=1) / math.sqrt(len(d))
        out["mean_delta_ci95_t"] = [r(d.mean() - h), r(d.mean() + h)]
        if np.any(d != 0):
            out["wilcoxon_signed_rank_p"] = float(stats.wilcoxon(d).pvalue)
        out["wilcoxon_min_attainable_p"] = 2 / 2 ** len(d)
    else:
        out["note"] = "one block only: a single difference, no interval and no test"
    return out


def hist_quantile(q, buckets):
    """Prometheus histogram_quantile on cumulative {le: count}, seconds; None when empty or beyond the last finite bucket."""
    bs = sorted(((float("inf") if le == "+Inf" else float(le)), c) for le, c in buckets.items())
    if not bs or bs[-1][1] <= 0: return None
    rank, lo, prev = q * bs[-1][1], 0.0, 0.0
    for le, c in bs:
        if c >= rank:
            if le == float("inf"): return None
            return lo + (le - lo) * ((rank - prev) / (c - prev)) if c > prev else le
        lo, prev = le, c
    return None


def server_side(trials):
    """Sum the per-trial histogram differences per webhook."""
    acc = {}
    for t in trials:
        for w in t["webhooks"]:
            e = acc.setdefault((w["webhook"], w["type"]), {"calls": 0, "rejected": 0, "sum": 0.0, "buckets": {}})
            e["calls"] += w["calls"]; e["rejected"] += w["calls_rejected"]; e["sum"] += w["sum_seconds"]
            for le, c in w["buckets_delta"].items(): e["buckets"][le] = e["buckets"].get(le, 0) + c
    ms = lambda v: None if v is None else round(v * 1000, 4)
    return [{"webhook": k[0], "type": k[1], "calls": e["calls"], "calls_rejected": e["rejected"],
             "mean_ms": ms(e["sum"] / e["calls"]) if e["calls"] else None,
             **{f"p{int(q * 100)}_ms_est": (ms(hist_quantile(q, e["buckets"])) if e["calls"] else None) for q in (0.5, 0.95, 0.99)}}
            for k, e in sorted(acc.items()) if e["calls"]]


def pct_fn(q):
    return lambda x: np.percentile(x, q)


def desc(x, failed, B, seed):
    out = {"n": int(len(x)), "failed": int(failed)}
    if len(x) == 0: return out
    r = lambda v: round(float(v), 4)
    out.update(mean_ms=r(x.mean()), sd_ms=(r(x.std(ddof=1)) if len(x) > 1 else None), min_ms=r(x.min()), max_ms=r(x.max()),
               mean_ci95=mc.bootstrap_ci(x, np.mean, B, seed))
    for q in PCTS:
        out[f"p{q}_ms"] = r(np.percentile(x, q)); out[f"p{q}_ci95"] = mc.bootstrap_ci(x, pct_fn(q), B, seed)
    return out


def boot_diff(a, b, fn, B, seed):
    rng = np.random.default_rng(seed)
    ia = rng.integers(0, len(a), size=(B, len(a))); ib = rng.integers(0, len(b), size=(B, len(b)))
    d = np.array([fn(b[j]) - fn(a[i]) for i, j in zip(ia, ib)])
    return [round(float(np.percentile(d, 2.5)), 4), round(float(np.percentile(d, 97.5)), 4)]


def compare(a, b, B, seed):
    """b (config) vs a (baseline). Positive deltas mean the config is slower."""
    w = stats.ttest_ind(b, a, equal_var=False)
    va, vb = a.var(ddof=1) / len(a), b.var(ddof=1) / len(b)
    df = (va + vb) ** 2 / (va ** 2 / (len(a) - 1) + vb ** 2 / (len(b) - 1))
    sp = math.sqrt(((len(a) - 1) * a.var(ddof=1) + (len(b) - 1) * b.var(ddof=1)) / (len(a) + len(b) - 2))
    d = (b.mean() - a.mean()) / sp if sp > 0 else None
    g = d * (1 - 3 / (4 * (len(a) + len(b)) - 9)) if d is not None else None
    mw = stats.mannwhitneyu(b, a, alternative="two-sided")
    r = lambda v: None if v is None else round(float(v), 4)
    out = {"n_baseline": int(len(a)), "n_config": int(len(b)),
           "welch_t": r(w.statistic), "welch_df": r(df), "welch_p": float(w.pvalue),
           "mannwhitney_u": float(mw.statistic), "mannwhitney_p": float(mw.pvalue),
           "cohens_d": r(d), "hedges_g": r(g), "cliffs_delta": r(2 * mw.statistic / (len(a) * len(b)) - 1),
           "delta_mean_ms": r(b.mean() - a.mean()), "delta_mean_ci95_bootstrap": boot_diff(a, b, np.mean, B, seed)}
    for q in PCTS:
        out[f"delta_p{q}_ms"] = r(np.percentile(b, q) - np.percentile(a, q))
        out[f"delta_p{q}_ci95_bootstrap"] = boot_diff(a, b, pct_fn(q), B, seed)
    return out


def resources(runs):
    acc = {}
    for t in runs:
        p = os.path.join(t["dir"], "resources.csv")
        for r in csv.DictReader(open(p)):
            if not r["cpu_millicores"]: continue
            k = (r["namespace"], r["container"]); acc.setdefault(k, {"cpu": [], "mem": []})
            acc[k]["cpu"].append(float(r["cpu_millicores"])); acc[k]["mem"].append(float(r["memory_mib"]))
    s = lambda v: {"n_samples": len(v), "mean": round(float(np.mean(v)), 3), "p95": round(float(np.percentile(v, 95)), 3), "max": round(float(np.max(v)), 3)}
    return {f"{ns}/{c}": {"cpu_millicores": s(v["cpu"]), "memory_mib": s(v["mem"])} for (ns, c), v in sorted(acc.items())}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--baseline-config", required=True); ap.add_argument("runs", nargs="*", help="explicit trial directories")
    ap.add_argument("--batch", help="batch directory (runs/batch-<ts>): use every latency trial of that batch")
    ap.add_argument("--ablation-runs", nargs="+", help="ablation index run directories: use their child latency trials")
    ap.add_argument("--allow-mixed-commits", action="store_true", help="compare trials from different git commits (flagged in the output)")
    ap.add_argument("--bootstrap-B", type=int, required=True); ap.add_argument("--bootstrap-seed", type=int, required=True)
    ap.add_argument("--allow-forced", action="store_true", help="include trials taken with benchmark-ablation.sh --force")
    a = ap.parse_args()
    selected, batch_id = select(a)
    trials = []
    for run, idx in selected:
        t = load(run); t["index"] = idx; trials.append(t)
    commits = sorted({t["meta"]["git"]["commit"] for t in trials})
    if len(commits) > 1 and not a.allow_mixed_commits:
        sys.exit(f"refusing to compare trials from different git commits {commits}; re-run at one commit or pass --allow-mixed-commits (flagged)")
    dirty = [t["meta"]["run_id"] for t in trials if t["meta"]["git"].get("uncommitted_files")]
    for key, label in ((lambda t: t["meta"]["params"]["client_location"], "client locations"),
                       (lambda t: (t["meta"]["params"]["image"], t["meta"]["params"]["concurrency"], t["meta"]["params"]["namespace"]), "request shapes"),
                       (lambda t: mc.run_is_rehearsal(t["dir"], t["meta"]), "publication status (rehearsal vs real)")):
        vals = {json.dumps(key(t)) for t in trials}
        if len(vals) > 1: sys.exit(f"refusing to compare trials with different {label}: {sorted(vals)}")
    forced = [t["meta"]["run_id"] for t in trials if (t["meta"].get("ablation") or {}).get("forced")]
    unverified = [t["meta"]["run_id"] for t in trials if not t["meta"].get("ablation")]
    if unverified: print(f"[!] trials not launched through benchmark-ablation.sh (cluster state unverified): {unverified}", file=sys.stderr)
    if forced and not a.allow_forced: sys.exit(f"trials taken with --force (cluster state did not match the config): {forced}")
    by = {}
    for t in trials: by.setdefault(t["meta"]["params"]["config"], []).append(t)
    if a.baseline_config not in by: sys.exit(f"no trials for baseline config {a.baseline_config}; have {sorted(by)}")
    B, seed = a.bootstrap_B, a.bootstrap_seed
    pooled = {c: np.concatenate([t["ok"] for t in ts]) for c, ts in by.items()}
    res = {"kind": "latency-analysis", "baseline_config": a.baseline_config, "bootstrap_B": B, "bootstrap_seed": seed,
           "client_location": trials[0]["meta"]["params"]["client_location"], "git_commit": commits[0], "git_commits": commits,
           "mixed_commits": len(commits) > 1, "trials_from_a_dirty_tree": dirty, "batch": batch_id,
           "selection": "batch" if a.batch else "ablation-runs" if a.ablation_runs else "explicit trial directories",
           "not_for_publication": mc.run_is_rehearsal(trials[0]["dir"], trials[0]["meta"]) or mc.is_rehearsal(),
           "includes_forced_trials": bool(forced), "trials_with_unverified_cluster_state": unverified,
           "caveat": "requests within a trial are sequential and autocorrelated; pooled p-values overstate evidence. "
                     "Judge robustness from per-trial medians (n = number of trials).",
           "configs": {}}
    for c in sorted(by):
        ts = sorted(by[c], key=lambda t: t["meta"]["started"])
        rtt = np.concatenate([t["rtt"] for t in ts]) if any(len(t["rtt"]) for t in ts) else np.array([])
        entry = {"trials": len(ts), **desc(pooled[c], sum(t["failed"] for t in ts), B, seed),
                 "api_rtt_ms": ({"n": int(len(rtt)), "median": round(float(np.median(rtt)), 4), "p95": round(float(np.percentile(rtt, 95)), 4)} if len(rtt) else {"n": 0}),
                 "per_trial": [{"run_id": t["meta"]["run_id"], "trial": t["meta"]["params"]["trial"], "block": t["meta"]["params"]["block"],
                                "started": t["meta"]["started"], "n": int(len(t["ok"])), "failed": int(t["failed"]),
                                "median_ms": (round(float(np.median(t["ok"])), 4) if len(t["ok"]) else None),
                                "p99_ms": (round(float(np.percentile(t["ok"], 99)), 4) if len(t["ok"]) else None)} for t in ts],
                 "apiserver_webhooks": server_side(ts),
                 "settle": [{"run_id": t["meta"]["run_id"], **{k: t["meta"]["settle"].get(k) for k in
                             ("settle_seconds", "warmup_requests_sent", "time_to_stable_seconds")}} for t in ts],
                 "resources": resources(ts)}
        entry["platform_webhooks"] = [w for w in entry["apiserver_webhooks"] if not any(m in w["webhook"].lower() for m in MSEF_WEBHOOK)]
        entry["msef_webhooks"] = [w for w in entry["apiserver_webhooks"] if any(m in w["webhook"].lower() for m in MSEF_WEBHOOK)]
        if c != a.baseline_config and len(pooled[c]) > 1 and len(pooled[a.baseline_config]) > 1:
            entry["vs_baseline"] = compare(pooled[a.baseline_config], pooled[c], B, seed)
            med = lambda tr: [(t["meta"]["params"]["block"], float(np.median(t["ok"]))) for t in tr if len(t["ok"])]
            entry["per_trial_vs_baseline"] = per_trial_vs_baseline(med(by[a.baseline_config]), med(ts))
        res["configs"][c] = entry
    rid, d = mc.new_run_dir("latency-analysis")
    res["run_id"] = rid
    res["inputs"] = [{"run_id": t["meta"]["run_id"], "config": t["meta"]["params"]["config"], "block": t["meta"]["params"]["block"],
                      "trial": t["meta"]["params"]["trial"], "ablation_index": t["index"], "git_commit": t["meta"]["git"]["commit"],
                      "started": t["meta"]["started"]} for t in sorted(trials, key=lambda t: t["meta"]["started"])]
    json.dump(res, open(os.path.join(d, "analysis.json"), "w"), indent=2)
    print(json.dumps(res, indent=2)); print(f"[+] {os.path.join(d, 'analysis.json')}")


if __name__ == "__main__":
    main()
