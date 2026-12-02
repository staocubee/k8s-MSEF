#!/usr/bin/env python3
"""
Derive ground-truth/images.json from data that no scanner under test produced.

  derive_image_ground_truth.py --oval com.ubuntu.bionic.cve.oval.xml.bz2 \\
      --packages image-packages.tsv --image-id sha256:... --seed N --sample-b N --out ground-truth/images.json

SELECTION RULE (fixed before any entry is selected; also in READINESS.md)

Source      Canonical's OVAL CVE data for the image's release
            (https://security-metadata.canonical.com/oval/com.ubuntu.<release>.cve.oval.xml.bz2,
            generated from the Ubuntu CVE tracker). Its file hash and generator
            timestamp are written into the output.
Candidates  Only from the image's own package database:
            `dpkg-query -W` run inside the image (image-packages.tsv, written by
            verify_image_ground_truth.py). A CVE is a candidate when the OVAL
            data says, for a source package with at least one installed binary
            package, "is affected and has been fixed (note: '<version>')" and
            dpkg's version comparison puts the installed version BELOW that
            fixed version.
            No scanner output is read by this script, so no finding of Trivy or
            Snyk can add or remove an entry.
Strata      A  the fixed version is in the release's standard repositories
               (OVAL pocket "<release>")
            B  the fixed version exists only in ESM / Ubuntu Pro
               (OVAL pockets "esm-infra/<release>", "esm-apps/<release>")
            Every entry is tagged. A CVE with rows in both pockets is A.
Excluded    OVAL rows "might be affected and may need fixing": Canonical has not
            decided whether the package is affected, so presence is unconfirmed.
            CVEs whose every row concerns a package that is not installed.
Sampling    Stratum A: all candidates (census). Stratum B: a simple random
            sample of --sample-b CVEs without replacement, drawn with
            random.Random(--seed) from the candidates sorted by CVE id. If a
            stratum has fewer candidates than requested, all are taken.
One entry per CVE. It records every affected installed binary package with
installed and fixed version; verify_image_ground_truth.py re-checks the first.

The script prints the stratum sizes. It does not judge whether they are large
enough: a stratum that is empty or too small on the image is a finding to be
decided by the authors (READINESS.md), not something to repair here.
"""
import argparse, bz2, collections, hashlib, json, random, re, sys


def _order(c):
    if c == '~': return -1
    if c.isdigit(): return 0
    if c.isalpha(): return ord(c)
    return ord(c) + 256


def _cmp_part(a, b):
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ca = _order(a[i]) if i < len(a) else 0
            cb = _order(b[j]) if j < len(b) else 0
            if ca != cb: return -1 if ca < cb else 1
            i += 1; j += 1
        si = i
        while i < len(a) and a[i].isdigit(): i += 1
        sj = j
        while j < len(b) and b[j].isdigit(): j += 1
        na, nb = int(a[si:i] or 0), int(b[sj:j] or 0)
        if na != nb: return -1 if na < nb else 1
    return 0


def deb_cmp(a, b):
    """dpkg version comparison (epoch, upstream, revision). Unit-tested in tests/test_predeployment_compare.py."""
    def split(v):
        e, r = (v.split(':', 1) if ':' in v else ('0', v))
        u, d = (r.rsplit('-', 1) if '-' in r else (r, ''))
        return int(e), u, d
    ea, ua, da = split(a); eb, ub, db = split(b)
    if ea != eb: return -1 if ea < eb else 1
    return _cmp_part(ua, ub) or _cmp_part(da, db)


def candidates(oval_text, installed, release):
    var = {m.group(1): re.findall(r'<value>([^<]*)</value>', m.group(2))
           for m in re.finditer(r'<constant_variable id="([^"]*)"[^>]*>(.*?)</constant_variable>', oval_text, re.S)}
    obj = {m.group(1): m.group(2) for m in re.finditer(r'<linux-def:dpkginfo_object id="([^"]*)"[^>]*>.*?var_ref="([^"]*)"', oval_text, re.S)}
    tst = {m.group(1): m.group(2) for m in re.finditer(r'<linux-def:dpkginfo_test id="([^"]*)"[^>]*>\s*<linux-def:object object_ref="([^"]*)"', oval_text, re.S)}
    out, unconfirmed = {}, set()
    for d in re.finditer(r'<definition [^>]*class="vulnerability".*?</definition>', oval_text, re.S):
        d = d.group(0)
        m = re.search(r'<title>(CVE-\d+-\d+) ', d)
        if not m: continue
        cve = m.group(1)
        for ref, com in re.findall(r'<criterion test_ref="([^"]*)" comment="([^"]*)"', d):
            m = re.match(r"(\S+) source package in ([^,]+), (is affected and has been fixed \(note: '([^']*)'\)|might be affected and may need fixing)", com)
            if not m: continue
            src, pocket, fixed = m.group(1), m.group(2), m.group(4)
            bins = sorted(b for b in var.get(obj.get(tst.get(ref, ''), ''), []) if b in installed)
            if not bins: continue
            if not fixed:
                unconfirmed.add(cve); continue
            vuln = [b for b in bins if deb_cmp(installed[b], fixed) < 0]
            if not vuln: continue
            stratum = "A" if pocket == release else "B" if pocket in (f"esm-infra/{release}", f"esm-apps/{release}") else None
            if stratum is None: continue
            e = out.setdefault(cve, {"id": cve, "cve": [cve], "stratum": stratum, "packages": []})
            if stratum == "A": e["stratum"] = "A"
            e["packages"].append({"source_package": src, "pocket": pocket, "fixed_version": fixed,
                                  "installed": {b: installed[b] for b in vuln}})
    return out, unconfirmed - set(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--oval", required=True); ap.add_argument("--packages", required=True); ap.add_argument("--release", default="bionic")
    ap.add_argument("--image-id", required=True); ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--sample-b", type=int, required=True); ap.add_argument("--out", required=True)
    # A second test image is a second category with its own metric name (the comparator
    # writes one metrics file per metric). The defaults are those of the bionic image.
    ap.add_argument("--category", default="image"); ap.add_argument("--metric", default="cvdr")
    ap.add_argument("--artifact", default="test-artifacts/vulnerable-image (built as msef/vulnerable-image:latest)")
    a = ap.parse_args()
    raw = open(a.oval, "rb").read()
    text = (bz2.decompress(raw) if a.oval.endswith(".bz2") else raw).decode("utf-8", "replace")
    gen = re.search(r"<oval:timestamp>([^<]*)</oval:timestamp>", text)
    installed = {}
    for line in open(a.packages):
        f = line.rstrip("\n").split("\t")
        if len(f) >= 3 and f[2].strip().startswith("ii"): installed[f[0]] = f[1]
    cand, unconfirmed = candidates(text, installed, a.release)
    A = sorted((e for e in cand.values() if e["stratum"] == "A"), key=lambda e: e["id"])
    B = sorted((e for e in cand.values() if e["stratum"] == "B"), key=lambda e: e["id"])
    rng = random.Random(a.seed)
    Bs = sorted(rng.sample(B, min(a.sample_b, len(B))), key=lambda e: e["id"])
    entries = []
    for e in A + Bs:
        p = e["packages"][0]; b = sorted(p["installed"])[0]
        entries.append({"id": e["id"], "cve": e["cve"], "stratum": e["stratum"], "source_package": p["source_package"],
                        "binary_package": b, "installed_version_at_derivation": p["installed"][b], "fixed_version": p["fixed_version"],
                        "oval_pocket": p["pocket"], "source_url": f"https://ubuntu.com/security/{e['id']}", "all_affected_packages": e["packages"]})
    doc = {
        "schema_version": 2, "category": a.category, "metric": a.metric, "match_on": "cve", "exhaustive": False,
        "artifact": a.artifact,
        "_schema": "Schema v2, documented in pre-deployment/scripts/compare_findings.py (module docstring).",
        "selection_rule": " ".join(__doc__.split("SELECTION RULE", 1)[1].split("The script prints", 1)[0].split()),
        "strata": {"A": "fix available in the release's standard repositories and not installed in the image",
                   "B": "fix available only in ESM / Ubuntu Pro for this end-of-life release" if a.release == "bionic"
                        else "fix available only in ESM / Ubuntu Pro (OVAL pockets esm-infra, esm-apps)"},
        "derivation": {
            "script": "pre-deployment/scripts/derive_image_ground_truth.py", "release": a.release,
            "oval_file": a.oval.replace("\\", "/").rsplit("/", 1)[-1], "oval_sha256": hashlib.sha256(raw).hexdigest(),
            "oval_generator_timestamp": gen.group(1) if gen else None,
            "oval_url": f"https://security-metadata.canonical.com/oval/com.ubuntu.{a.release}.cve.oval.xml.bz2",
            "image_id": a.image_id, "installed_packages": len(installed), "seed": a.seed, "sample_b_requested": a.sample_b,
            "candidates": {"A": len(A), "B": len(B)}, "selected": {"A": len(A), "B": len(Bs)},
            "excluded_unconfirmed_cves": len(unconfirmed),
            "candidates_B_by_source_package": dict(collections.Counter(e["packages"][0]["source_package"] for e in B).most_common()),
        },
        "entries": entries,
    }
    open(a.out, "w", newline="\n").write(json.dumps(doc, indent=2) + "\n")
    print(json.dumps({k: doc["derivation"][k] for k in ("candidates", "selected", "excluded_unconfirmed_cves", "oval_generator_timestamp")}))


if __name__ == "__main__":
    main()
