#!/usr/bin/env python3
"""
Check that every CVE in ground-truth/images.json is really present in the
scanned image, using the image's own package database and not a scanner.

  verify_image_ground_truth.py --image msef/vulnerable-image:latest --run-dir DIR [--engine docker]

Each ground-truth entry names the binary package and the first version in
which Ubuntu fixed the CVE for this release (from the Ubuntu CVE tracker; the
fixes are ESM-only, so an image built from the standard archive cannot contain
them). The entry is CONFIRMED when, inside the image,
    dpkg-query reports the package as installed, and
    dpkg --compare-versions <installed> lt <fixed_version> is true.
Anything else (package missing, version at or above the fix) is NOT CONFIRMED.

Writes <run-dir>/image-ground-truth-verification.json (per entry: installed
version, fixed version, verdict, tracker URL; plus the full package list in
image-packages.tsv) and exits 1 if any entry is not confirmed, so Layer 1 never
reports a detection rate against CVEs that are not in the image (the v1 list
contained four such CVEs out of five).
"""
import argparse, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--image", required=True); ap.add_argument("--run-dir", required=True)
    ap.add_argument("--engine", default="docker"); ap.add_argument("--ground-truth", default=os.path.join(HERE, "..", "ground-truth", "images.json"))
    a = ap.parse_args()
    gt = json.load(open(a.ground_truth))
    entries = gt["entries"]
    missing = [e["id"] for e in entries if not (e.get("binary_package") and e.get("fixed_version"))]
    if missing: sys.exit(f"[!] ground-truth entries without binary_package/fixed_version: {missing}")
    lines = ["dpkg-query -W -f '${Package}\\t${Version}\\t${db:Status-Abbrev}\\n' > /tmp/pkgs.tsv 2>/dev/null || true", "echo ===PKGS; cat /tmp/pkgs.tsv; echo ===CHECKS"]
    for e in entries:
        p, f = e["binary_package"], e["fixed_version"]
        lines.append(f"v=$(dpkg-query -W -f '${{Version}}' {p} 2>/dev/null || true); "
                     f"if [ -z \"$v\" ]; then echo \"{e['id']}\\t{p}\\t\\tabsent\"; "
                     f"elif dpkg --compare-versions \"$v\" lt '{f}'; then echo \"{e['id']}\\t{p}\\t$v\\tlt\"; "
                     f"else echo \"{e['id']}\\t{p}\\t$v\\tge\"; fi")
    p = subprocess.run([a.engine, "run", "--rm", "--entrypoint", "/bin/sh", a.image, "-c", "\n".join(lines)], capture_output=True, text=True)
    if p.returncode != 0 or "===CHECKS" not in p.stdout:
        sys.exit(f"[!] could not inspect the image with {a.engine}: rc={p.returncode} {p.stderr.strip()[:400]}")
    pk, ck = p.stdout.split("===CHECKS")
    open(os.path.join(a.run_dir, "image-packages.tsv"), "w").write(pk.split("===PKGS", 1)[1].lstrip("\n"))
    got = {}
    for line in ck.strip().splitlines():
        f = line.split("\t")
        if len(f) == 4: got[f[0]] = {"binary_package": f[1], "installed_version": f[2] or None, "comparison": f[3]}
    rows, bad = [], []
    for e in entries:
        g = got.get(e["id"], {"binary_package": e["binary_package"], "installed_version": None, "comparison": "no result"})
        ok = g["comparison"] == "lt"
        rows.append({"id": e["id"], "cve": e["cve"], "source_package": e.get("source_package"), **g, "fixed_version": e["fixed_version"],
                     "confirmed_present": ok, "tracker_status": e.get("tracker_status"), "source_url": e.get("source_url")})
        if not ok: bad.append(e["id"])
    iid = subprocess.run([a.engine, "image", "inspect", "--format", "{{.Id}}", a.image], capture_output=True, text=True).stdout.strip()
    out = {"kind": "image-ground-truth-verification", "image": a.image, "image_id": iid or None,
           "method": "dpkg-query and dpkg --compare-versions inside the image; fixed versions from the Ubuntu CVE tracker",
           "confirmed": len(rows) - len(bad), "entries": len(rows), "not_confirmed": bad,
           "summary": f"{len(rows) - len(bad)}/{len(rows)} ground-truth CVEs confirmed present", "rows": rows}
    json.dump(out, open(os.path.join(a.run_dir, "image-ground-truth-verification.json"), "w"), indent=2)
    print(out["summary"])
    if bad: sys.exit(f"[!] ground-truth CVEs NOT present in {a.image}: {bad}. Fix ground-truth/images.json or the image; no comparison was computed.")


if __name__ == "__main__":
    main()
