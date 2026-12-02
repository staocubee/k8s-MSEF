#!/usr/bin/env python3
"""
Before/after table of the admission measurements of two batches (for example
before and after a policy change). Reads result files only; computes nothing
but Wilson intervals of the recorded counts, and never edits a result.

  compare_batches.py --before <batch dir> [<batch dir> ...] --after <batch dir> [--out FILE.md]

Several "before" batches may be given (for example the batch that ran under the
old policies at the time, and a later batch that redeployed the old policies
for corpora that did not exist then). Each "after" run is paired with the
"before" run of the same configuration, seed, operator set and corpus size;
the column "before batch" says which batch the pair comes from. If two
"before" batches hold the same run, the first one named wins and the other is
listed in a note.

For every configuration present in both batches:
  MBR   one row per (seed, operator set) run: blocked by an intended policy,
        the part denied by PSA, the part denied by MSEF policies only, and the
        operators still admitted. A run is paired with the "before" run of the
        same seed, operator set and corpus size; a run without such a
        counterpart is printed with an empty "before" side.
  SMER  overall and per corpus set, with the manifests still admitted.
Latency is compared by analyze_latency.py inside each batch, not here.
"""
import argparse, json, os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import msef_common as mc  # noqa: E402

ORDER = ["C0", "C1", "C2", "C3", "C4", "C5"]


def cell(k, n):
    if not n: return "not measured"
    lo, hi = mc.wilson(k, n)
    return f"{k}/{n} = {k / n:.3f} [{lo:.3f}, {hi:.3f}]"


def load(batch_dir):
    b, members = mc.batch_members(batch_dir)
    out = {"batch": b, "mbr": {}, "smer": {}}
    for kind, fn in (("mbr", "mbr.json"), ("smer", "smer.json")):
        for cfg, runs in mc.member_results(members, kind, fn).items():
            for _, r in runs:
                if r.get("valid") is False: continue
                key = (r.get("seed"), r.get("operator_set", "v1"), r.get("corpus_size")) if kind == "mbr" else ("smer",)
                out[kind].setdefault(cfg, {})[key] = r
    return out


def psa(r): return (r.get("blocked_by_psa") or {}).get("blocked")
def msef(r): return (r.get("blocked_by_msef_policy_only") or {}).get("blocked")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--before", nargs="+", required=True); ap.add_argument("--after", required=True); ap.add_argument("--out")
    a = ap.parse_args()
    befores, A = [load(b) for b in a.before], load(a.after)
    B = {"mbr": {}, "smer": {}}; src = {}; dup = []
    for b in befores:
        bid = b["batch"]["batch_id"]
        for kind in ("mbr", "smer"):
            for cfg, runs in b[kind].items():
                for key, r in runs.items():
                    if key in B[kind].setdefault(cfg, {}): dup.append(f"{kind} {cfg} {key}: also in {bid} (not used)"); continue
                    B[kind][cfg][key] = r; src[(kind, cfg, key)] = bid
    def pol(b):
        ps = b["batch"].get("policy_state")
        return f"policies of commit {ps['policy_commit'][:12]} redeployed, harness at {b['batch']['git_commit'][:12]}" if ps else f"commit {b['batch']['git_commit'][:12]}"
    L = [f"Before: {b['batch']['batch_id']} ({pol(b)})  " for b in befores]
    L += [f"After: {A['batch']['batch_id']} at commit {A['batch']['git_commit'][:12]}", ""]
    if dup: L += ["Runs present in more than one \"before\" batch: " + "; ".join(dup), ""]
    L += [
         "Each cell: count/n = proportion [Wilson 95% interval]. \"Denied by PSA\" is an upper bound for PSA and \"denied by MSEF "
         "policies only\" a lower bound for the MSEF policies, because the API server reports the first rejection.", "",
         "### MBR", "",
         "| Config | Seed, operator set, mutants | Before batch | Blocked by an intended policy: before | after | Denied by PSA: before | after | "
         "Denied by MSEF policies only: before | after | Admitted before (operators) | Still admitted after (operators) |",
         "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for c in [x for x in ORDER if x in A["mbr"] or x in B["mbr"]]:
        keys = sorted(set(A["mbr"].get(c, {})) | set(B["mbr"].get(c, {})), key=lambda k: (k[1], k[0] or 0, k[2] or 0))
        for k in keys:
            b, r = B["mbr"].get(c, {}).get(k), A["mbr"].get(c, {}).get(k)
            f = lambda x, fn: "" if x is None else cell(fn(x), x["evaluated"])
            adm = lambda x: "" if x is None else (", ".join(x.get("bypassed_operators") or []) or "none")
            L.append(f"| {c} | {k[0]}, {k[1]}, {k[2]} | {src.get(('mbr', c, k), '')} | {f(b, lambda x: x['blocked_by_intended_policy'])} | {f(r, lambda x: x['blocked_by_intended_policy'])} | "
                     f"{f(b, psa)} | {f(r, psa)} | {f(b, msef)} | {f(r, msef)} | {adm(b)} | {adm(r)} |")
    L += ["", "### SMER", "",
          "| Config | Corpus set | Before batch | Blocked by the intended policy: before | after | Denied by MSEF policies only: before | after | Still admitted after (manifests) |",
          "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for c in [x for x in ORDER if x in A["smer"] or x in B["smer"]]:
        b, r = B["smer"].get(c, {}).get(("smer",)), A["smer"].get(c, {}).get(("smer",))
        sets = sorted(set((b or {}).get("by_set", {})) | set((r or {}).get("by_set", {})))
        for st in sets:
            g = lambda x: "" if (x is None or st not in x.get("by_set", {})) else cell(x["by_set"][st]["blocked_intended"], x["by_set"][st]["evaluated"])
            L.append(f"| {c} | {st} | {src.get(('smer', c, ('smer',)), '')} | {g(b)} | {g(r)} | | | |")
        f = lambda x, fn: "" if x is None else cell(fn(x), x["evaluated"])
        L.append(f"| {c} | all | {src.get(('smer', c, ('smer',)), '')} | {f(b, lambda x: x['blocked_by_intended_policy'])} | {f(r, lambda x: x['blocked_by_intended_policy'])} | {f(b, msef)} | {f(r, msef)} | "
                 f"{'' if r is None else (', '.join(r.get('bypassed_manifests') or []) or 'none')} |")
    text = "\n".join(L) + "\n"
    if a.out: open(a.out, "w", encoding="utf-8", newline="\n").write(text); print(f"[+] {a.out}")
    else: print(text)


if __name__ == "__main__":
    main()
