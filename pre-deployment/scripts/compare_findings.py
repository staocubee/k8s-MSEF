#!/usr/bin/env python3
"""MSEF Layer 1 (pre-deployment) scanner comparison: run, validate, compare.

Standard library only. Every number this module writes is computed from raw
scanner output that it has validated. It never substitutes a default for a
missing, empty, ``{}``, non-JSON or error-object input: it raises Layer1Error
and the process exits non-zero.

Subcommands
-----------
init-run     create the run directory and run.json (git commit, host, time)
run-logged   run an auxiliary command (e.g. docker build) and log it in run.json
annotate     store key=value provenance facts in run.json
run-scan     execute ONE scanner command, capture stdout as the raw result,
             validate it and write a sidecar ``<tool>-<scan-id>.meta.json``
compare      match findings against ground truth and write all metrics
normalize    dump the finding keys extracted from each raw scan (no metrics)
report       render comparison.json as a Markdown report

Run directory layout
--------------------
<run-dir>/run.json
<run-dir>/scans/<tool>-<scan-id>.json          raw scanner stdout
<run-dir>/scans/<tool>-<scan-id>.stderr.log    scanner stderr
<run-dir>/scans/<tool>-<scan-id>.meta.json     sidecar (exit code, version,
                                               command, timestamps, wall time,
                                               sha256, status, supported)
<run-dir>/comparison/comparison.json
<run-dir>/comparison/metrics/<metric>.json
<run-dir>/comparison/normalized/<tool>.json
<run-dir>/comparison/report.md

Ground-truth schema (version 2), one file per category
------------------------------------------------------
{
  "schema_version": 2,
  "category":  "manifests",          # must equal the --category used in run-scan
  "metric":    "mmdr",               # name of the detection-rate metric
  "match_on":  "rule",               # one of: cve | rule | location | package
  "exhaustive": false,               # true only if EVERY real issue is listed
  "entries": [ ... ]
}

Entry fields by ``match_on``:

cve       {"id": ..., "cve": ["CVE-YYYY-NNNN", ...]}
          Tool-neutral. Trivy: Results[].Vulnerabilities[].VulnerabilityID.
          Snyk: vulnerabilities[].identifiers.CVE (SNYK-... ids are NOT used).
package   {"id": ..., "package": "lodash"}
          Detected if the tool reports >=1 vulnerability for that package
          (names compared after PEP 503 style normalisation).
location  {"id": ..., "locations": [{"file": ".env", "line": 5}, ...]}
          Detected if the tool reports a secret whose file matches and whose
          line range covers ``line`` for any listed location.
rule      {"id": ..., "file": "privilege-pod.yaml",        # optional
           "tool_ids": {"trivy": ["KSV-0017", ...], "snyk": ["SNYK-CC-K8S-1"]}}
          Trivy and Snyk use different rule namespaces, so every entry must
          list the accepted rule IDs PER TOOL. IDs are compared verbatim
          (case-insensitive); no alias expansion is performed. A tool value
          may instead be {"no_rule": true, "reason": "..."} by which the
          authors assert that the tool has no rule for the issue; the entry is
          then counted as a miss (FN) for that tool. A missing or empty list
          is a hard error: "ground truth entry X has no <tool> ID mapping".

Applicability
-------------
A (tool, category) pair is "not applicable" only when every scan sidecar for
it says ``"supported": false`` (written by run-scan from scanner evidence, see
--na-on-exit / --na-if-no-results). Such a pair gets no detection rate at all
(null), never 0. A pair with no sidecar at all is a hard error.
"""

import argparse
import datetime
import glob
import hashlib
import json
import math
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import time

SCHEMA_VERSION = 2
KNOWN_TOOLS = ("trivy", "snyk")
MATCH_MODES = ("cve", "rule", "location", "package")
# Two-sided 95% normal quantile used by the Wilson score interval.
Z_95 = 1.959963984540054

# Exit-code semantics. Snyk: 0 = no issues, 1 = issues found (a SUCCESSFUL
# scan), 2 = failure, 3 = no supported projects detected. Trivy returns 0 for
# a completed scan unless --exit-code is passed (the runner never passes it).
SUCCESS_EXIT_CODES = {"snyk": (0, 1), "trivy": (0,)}
SNYK_EXIT_MEANING = {
    0: "scan completed, no issues found",
    1: "scan completed, issues found",
    2: "failure (scan did not complete)",
    3: "failure (no supported projects/files detected)",
}

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


class Layer1Error(Exception):
    """Any condition under which a result must not be produced."""


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------

def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path, obj):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(obj, handle, indent=2, sort_keys=False)
        handle.write("\n")
    os.replace(tmp, path)


def load_json_strict(path, what):
    """Load JSON or raise. Missing, empty and invalid files are all errors."""
    if not os.path.isfile(path):
        raise Layer1Error("%s is missing: %s" % (what, path))
    with open(path, "rb") as handle:
        raw = handle.read()
    if not raw.strip():
        raise Layer1Error("%s is empty (0 bytes of content): %s" % (what, path))
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise Layer1Error("%s is not UTF-8 text: %s (%s)" % (what, path, exc))
    try:
        return json.loads(text)
    except ValueError as exc:
        raise Layer1Error("%s is not valid JSON: %s (%s)" % (what, path, exc))


def check_scan_payload(doc, path):
    """Reject placeholder and error bodies. Returns nothing; raises."""
    if doc is None:
        raise Layer1Error("scanner output is JSON null: %s" % path)
    if isinstance(doc, (dict, list)) and len(doc) == 0:
        raise Layer1Error(
            "scanner output is an empty JSON %s (a placeholder, not a scan "
            "result): %s" % ("object {}" if isinstance(doc, dict) else "array []",
                             path))
    if not isinstance(doc, (dict, list)):
        raise Layer1Error("scanner output is not a JSON object/array: %s" % path)
    items = doc if isinstance(doc, list) else [doc]
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise Layer1Error(
                "scanner output element %d is not a JSON object: %s" % (index, path))
        if len(item) == 0:
            raise Layer1Error(
                "scanner output element %d is an empty object {}: %s" % (index, path))
        if "error" in item and item["error"] not in (None, "", [], {}):
            raise Layer1Error(
                "scanner output is an error object (error=%r): %s"
                % (item["error"], path))


def wilson_interval(successes, n):
    """Wilson score 95% interval. Returns None when n == 0 (undefined)."""
    if n == 0:
        return None
    p = successes / n
    z2 = Z_95 * Z_95
    denom = 1.0 + z2 / n
    centre = (p + z2 / (2.0 * n)) / denom
    half = (Z_95 * math.sqrt(p * (1.0 - p) / n + z2 / (4.0 * n * n))) / denom
    return [max(0.0, centre - half), min(1.0, centre + half)]


def rate_block(successes, n):
    """A proportion with its n and Wilson interval; null rate when n == 0."""
    return {
        "numerator": successes,
        "n": n,
        "rate": (successes / n) if n else None,
        "wilson95": wilson_interval(successes, n),
    }


def norm_path(value):
    return str(value or "").replace("\\", "/").strip()


def path_matches(found, wanted):
    """True if ``found`` is the ground-truth file (equal, or a path suffix)."""
    found = norm_path(found)
    wanted = norm_path(wanted)
    # Strip only a literal "./" prefix: ".env" must stay ".env".
    while found.startswith("./"):
        found = found[2:]
    while wanted.startswith("./"):
        wanted = wanted[2:]
    if not wanted or not found or wanted == ".":
        return False
    return found == wanted or found.endswith("/" + wanted)


def norm_package(name):
    return re.sub(r"[-_.]+", "-", str(name or "").strip().lower())


def quote_command(argv):
    return " ".join(shlex.quote(str(part)) for part in argv)


# --------------------------------------------------------------------------
# run directory / run.json
# --------------------------------------------------------------------------

def scans_dir(run_dir):
    return os.path.join(run_dir, "scans")


def run_json_path(run_dir):
    return os.path.join(run_dir, "run.json")


def git_info(cwd):
    """Read-only git provenance. Failure is recorded verbatim, never guessed."""
    info = {"commit": None, "dirty": None, "branch": None, "error": None}
    try:
        base = ["git", "--no-optional-locks", "-C", cwd]
        commit = subprocess.run(base + ["rev-parse", "HEAD"],
                                capture_output=True, text=True)
        if commit.returncode != 0:
            info["error"] = commit.stderr.strip() or "git rev-parse failed"
            return info
        info["commit"] = commit.stdout.strip()
        branch = subprocess.run(base + ["rev-parse", "--abbrev-ref", "HEAD"],
                                capture_output=True, text=True)
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()
        # results/ is excluded, as in scripts/benchmark-ablation.sh and
        # scripts/run-ablation-batch.sh: a publication batch writes its runs to
        # results/runs/, which git does not ignore, and those files are output,
        # not a change to the harness (batch-20261202T205929Z failed its audit on
        # exactly this).
        status = subprocess.run(base + ["status", "--porcelain", "--", ".", ":(exclude)results"],
                                capture_output=True, text=True)
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())
            info["dirty_paths"] = len(status.stdout.splitlines())
    except OSError as exc:
        info["error"] = "git not runnable: %s" % exc
    return info


def init_run(run_dir, repo_root=None):
    """Create run.json if absent; return its content."""
    run_dir = os.path.abspath(run_dir)
    os.makedirs(scans_dir(run_dir), exist_ok=True)
    path = run_json_path(run_dir)
    if os.path.isfile(path):
        return load_json_strict(path, "run.json")
    repo_root = os.path.abspath(repo_root) if repo_root else os.getcwd()
    doc = {
        "schema_version": SCHEMA_VERSION,
        "layer": "layer1-pre-deployment",
        "run_dir": run_dir,
        "created_utc": utc_now(),
        "updated_utc": utc_now(),
        "repo_root": repo_root,
        "git": git_info(repo_root),
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version.split()[0],
        },
        "tool_versions": {},
        "annotations": {},
        "commands": [],
        "scans": [],
    }
    write_json(path, doc)
    return doc


def update_run_json(run_dir, mutate):
    doc = init_run(run_dir)
    mutate(doc)
    doc["updated_utc"] = utc_now()
    write_json(run_json_path(run_dir), doc)
    return doc


def resolve_executable(name):
    resolved = shutil.which(name)
    if not resolved:
        raise Layer1Error("executable not found on PATH: %s" % name)
    return resolved


def tool_version(executable, version_args):
    """Return the tool's own version string or raise (never 'unknown')."""
    try:
        proc = subprocess.run([executable] + list(version_args),
                              capture_output=True, text=True)
    except OSError as exc:
        raise Layer1Error("cannot run %s: %s" % (executable, exc))
    text = (proc.stdout or "").strip() or (proc.stderr or "").strip()
    if proc.returncode != 0 or not text:
        raise Layer1Error(
            "cannot determine version: '%s %s' exited %d with output %r"
            % (executable, " ".join(version_args), proc.returncode, text))
    return text


def run_logged(run_dir, label, argv):
    """Run an auxiliary command with inherited stdio; record it in run.json."""
    executable = resolve_executable(argv[0])
    start_utc = utc_now()
    t0 = time.perf_counter()
    proc = subprocess.run([executable] + list(argv[1:]))
    wall = time.perf_counter() - t0
    entry = {
        "label": label,
        "command": quote_command(argv),
        "argv": list(argv),
        "start_utc": start_utc,
        "end_utc": utc_now(),
        "wall_time_seconds": wall,
        "exit_code": proc.returncode,
    }
    update_run_json(run_dir, lambda doc: doc["commands"].append(entry))
    return proc.returncode


# --------------------------------------------------------------------------
# run-scan: execute one scanner command and write its sidecar
# --------------------------------------------------------------------------

def sidecar_path(run_dir, tool, scan_id):
    return os.path.join(scans_dir(run_dir), "%s-%s.meta.json" % (tool, scan_id))


def run_scan(run_dir, tool, category, scan_id, scan_type, argv,
             na_on_exit=(), na_if_no_results=False, version_args=("--version",)):
    """Execute one scan. Returns the sidecar dict. status is one of
    ok | not_applicable | failed. Nothing is ever written in place of a
    missing result: on failure the raw file holds exactly what the tool
    printed and the sidecar says status=failed."""
    if tool not in KNOWN_TOOLS:
        raise Layer1Error("unknown tool %r (expected one of %s)"
                          % (tool, ", ".join(KNOWN_TOOLS)))
    if not argv:
        raise Layer1Error("run-scan needs a command after '--'")
    run_dir = os.path.abspath(run_dir)
    init_run(run_dir)
    executable = resolve_executable(argv[0])
    version = tool_version(executable, version_args)

    base = "%s-%s" % (tool, scan_id)
    raw_path = os.path.join(scans_dir(run_dir), base + ".json")
    err_path = os.path.join(scans_dir(run_dir), base + ".stderr.log")
    meta_path = sidecar_path(run_dir, tool, scan_id)
    for stale in (raw_path, err_path, meta_path):
        if os.path.exists(stale):
            raise Layer1Error(
                "refusing to overwrite an existing scan artefact: %s (use a "
                "fresh --run-dir for every run)" % stale)

    start_utc = utc_now()
    t0 = time.perf_counter()
    with open(raw_path, "wb") as out, open(err_path, "wb") as err:
        proc = subprocess.run([executable] + list(argv[1:]), stdout=out, stderr=err)
    wall = time.perf_counter() - t0
    end_utc = utc_now()
    exit_code = proc.returncode

    reasons = []
    status = "ok"
    supported = True
    na_reason = None
    with open(err_path, "rb") as handle:
        stderr_tail = handle.read().decode("utf-8", "replace")[-2000:]

    if exit_code in tuple(na_on_exit):
        # Evidence-based "unsupported": the tool itself reported that it has
        # nothing it can analyse in this target.
        status = "not_applicable"
        supported = False
        na_reason = (
            "%s exited %d (%s) for this target, i.e. the tool found no "
            "project/file type it supports here"
            % (tool, exit_code,
               SNYK_EXIT_MEANING.get(exit_code, "tool-specific") if tool == "snyk"
               else "tool-specific"))
    elif exit_code not in SUCCESS_EXIT_CODES[tool]:
        status = "failed"
        reasons.append(
            "%s exited with code %d%s" % (
                tool, exit_code,
                " = " + SNYK_EXIT_MEANING[exit_code]
                if tool == "snyk" and exit_code in SNYK_EXIT_MEANING else ""))

    doc = None
    if status != "not_applicable":
        # Validate the body even when the exit code already failed, so the
        # sidecar carries the scanner's own error text.
        try:
            doc = load_json_strict(raw_path, "%s %s scan output" % (tool, scan_id))
            check_scan_payload(doc, raw_path)
            validate_structure(tool, scan_type, doc, raw_path)
        except Layer1Error as exc:
            status = "failed"
            reasons.append(str(exc))

    if status == "ok" and na_if_no_results:
        results = doc.get("Results") if isinstance(doc, dict) else None
        if not results:
            status = "not_applicable"
            supported = False
            na_reason = (
                "the %s report is valid but contains no 'Results' entry: the "
                "scanner recognised no file of a type it supports in the "
                "target" % tool)

    # A scanner that printed nothing leaves no result file behind at all (an
    # empty file could be mistaken for a result). The sidecar records that.
    raw_bytes = os.path.getsize(raw_path)
    raw_sha256 = sha256_file(raw_path)
    raw_name = os.path.basename(raw_path)
    if raw_bytes == 0:
        os.remove(raw_path)
        raw_name = None

    sidecar = {
        "schema_version": SCHEMA_VERSION,
        "tool": tool,
        "category": category,
        "scan_id": scan_id,
        "scan_type": scan_type,
        "command": quote_command(argv),
        "argv": list(argv),
        "resolved_executable": executable,
        "cwd": os.getcwd(),
        "tool_version": version,
        "version_command": quote_command([argv[0]] + list(version_args)),
        "start_utc": start_utc,
        "end_utc": end_utc,
        "wall_time_seconds": wall,
        "exit_code": exit_code,
        "exit_code_meaning": (SNYK_EXIT_MEANING.get(exit_code) if tool == "snyk"
                              else ("scan completed" if exit_code == 0
                                    else "failure")),
        "raw_output": raw_name,
        "raw_output_bytes": raw_bytes,
        "raw_output_sha256": raw_sha256,
        "stderr_log": os.path.basename(err_path),
        "stderr_tail": stderr_tail,
        "status": status,
        "supported": supported,
        "not_applicable_reason": na_reason,
        "failure_reasons": reasons,
    }
    write_json(meta_path, sidecar)

    def mutate(run_doc):
        run_doc["tool_versions"][tool] = version
        run_doc["scans"].append({
            "tool": tool, "category": category, "scan_id": scan_id,
            "command": sidecar["command"], "exit_code": exit_code,
            "status": status, "start_utc": start_utc, "end_utc": end_utc,
            "wall_time_seconds": wall, "sidecar": os.path.basename(meta_path),
        })
    update_run_json(run_dir, mutate)
    return sidecar


# --------------------------------------------------------------------------
# raw-output structure validation and finding extraction
# --------------------------------------------------------------------------

def validate_structure(tool, scan_type, doc, path):
    """Fail if the body is not what this scanner mode emits on success."""
    if tool == "trivy":
        if not isinstance(doc, dict) or "SchemaVersion" not in doc \
                or "ArtifactName" not in doc:
            raise Layer1Error(
                "not a Trivy JSON report (SchemaVersion/ArtifactName missing): %s"
                % path)
        results = doc.get("Results", [])
        if results is not None and not isinstance(results, list):
            raise Layer1Error("Trivy 'Results' is not a list: %s" % path)
        return
    if tool == "snyk":
        if scan_type == "code":
            if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
                raise Layer1Error(
                    "not a Snyk Code SARIF document ('runs' missing): %s" % path)
            return
        key = ("infrastructureAsCodeIssues" if scan_type == "iac"
               else "vulnerabilities")
        for item in (doc if isinstance(doc, list) else [doc]):
            if not isinstance(item.get(key), list):
                raise Layer1Error(
                    "Snyk %s output has no '%s' list (keys: %s): %s"
                    % (scan_type, key, sorted(item.keys())[:12], path))
        return
    raise Layer1Error("unknown tool %r" % tool)


def empty_findings():
    return {"vulnerabilities": [], "misconfigurations": [], "secrets": []}


def extract_trivy(doc):
    found = empty_findings()
    for result in doc.get("Results") or []:
        target = norm_path(result.get("Target"))
        for vuln in result.get("Vulnerabilities") or []:
            vid = str(vuln.get("VulnerabilityID") or "").strip()
            cves = [vid.upper()] if CVE_RE.match(vid) else []
            found["vulnerabilities"].append({
                "native_id": vid, "cves": cves,
                "package": vuln.get("PkgName"),
                "version": vuln.get("InstalledVersion"),
                "severity": vuln.get("Severity"), "file": target})
        for mis in result.get("Misconfigurations") or []:
            if str(mis.get("Status") or "FAIL").upper() != "FAIL":
                continue
            ids = sorted({str(v).strip().upper()
                          for v in (mis.get("ID"), mis.get("AVDID")) if v})
            found["misconfigurations"].append({
                "ids": ids, "file": target, "title": mis.get("Title"),
                "severity": mis.get("Severity")})
        for sec in result.get("Secrets") or []:
            start = sec.get("StartLine")
            found["secrets"].append({
                "rule_id": sec.get("RuleID"), "file": target,
                "start_line": start, "end_line": sec.get("EndLine", start),
                "title": sec.get("Title"), "severity": sec.get("Severity")})
    return found


def _snyk_projects(doc):
    """Yield every project object, including nested container app scans."""
    for item in (doc if isinstance(doc, list) else [doc]):
        yield item
        for app in item.get("applications") or []:
            if isinstance(app, dict):
                yield app


def extract_snyk(doc, scan_type):
    found = empty_findings()
    if scan_type == "code":
        for run in doc.get("runs") or []:
            for res in run.get("results") or []:
                for loc in res.get("locations") or [{}]:
                    phys = loc.get("physicalLocation") or {}
                    region = phys.get("region") or {}
                    start = region.get("startLine")
                    found["secrets"].append({
                        "rule_id": res.get("ruleId"),
                        "file": norm_path((phys.get("artifactLocation") or {})
                                          .get("uri")),
                        "start_line": start,
                        "end_line": region.get("endLine", start),
                        "title": ((res.get("message") or {}).get("text")),
                        "severity": res.get("level")})
        return found
    for project in _snyk_projects(doc):
        target = norm_path(project.get("targetFile")
                           or project.get("displayTargetFile"))
        for vuln in project.get("vulnerabilities") or []:
            identifiers = vuln.get("identifiers") or {}
            cves = sorted({str(c).strip().upper()
                           for c in (identifiers.get("CVE") or [])
                           if CVE_RE.match(str(c).strip())})
            found["vulnerabilities"].append({
                "native_id": vuln.get("id"), "cves": cves,
                "package": vuln.get("packageName") or vuln.get("moduleName")
                or vuln.get("name"),
                "version": vuln.get("version"),
                "severity": vuln.get("severity"), "file": target})
        for issue in project.get("infrastructureAsCodeIssues") or []:
            ids = sorted({str(v).strip().upper()
                          for v in (issue.get("id"), issue.get("publicId")) if v})
            found["misconfigurations"].append({
                "ids": ids, "file": target, "title": issue.get("title"),
                "severity": issue.get("severity")})
    return found


def extract_findings(tool, scan_type, doc):
    if tool == "trivy":
        return extract_trivy(doc)
    if tool == "snyk":
        return extract_snyk(doc, scan_type)
    raise Layer1Error("unknown tool %r" % tool)


# --------------------------------------------------------------------------
# loading a run
# --------------------------------------------------------------------------

def load_sidecars(run_dir):
    pattern = os.path.join(scans_dir(run_dir), "*.meta.json")
    paths = sorted(glob.glob(pattern))
    if not paths:
        raise Layer1Error(
            "no scan sidecars (*.meta.json) in %s: run the scanners first"
            % scans_dir(run_dir))
    sidecars = []
    required = ("tool", "category", "scan_id", "scan_type", "status",
                "supported", "exit_code", "wall_time_seconds", "raw_output",
                "raw_output_sha256", "tool_version", "command")
    for path in paths:
        meta = load_json_strict(path, "scan sidecar")
        if not isinstance(meta, dict):
            raise Layer1Error("scan sidecar is not a JSON object: %s" % path)
        missing = [key for key in required if key not in meta]
        if missing:
            raise Layer1Error("scan sidecar %s lacks field(s): %s"
                              % (path, ", ".join(missing)))
        meta["_path"] = path
        sidecars.append(meta)
    return sidecars


def load_scan_findings(run_dir, meta):
    """Validated findings of one successful scan (re-checked from disk)."""
    label = "%s scan '%s'" % (meta["tool"], meta["scan_id"])
    if meta["status"] == "failed":
        raise Layer1Error(
            "%s FAILED (exit code %s): %s. Fix the scan and re-run in a fresh "
            "run directory; no metric is computed from a failed scan."
            % (label, meta["exit_code"],
               "; ".join(meta.get("failure_reasons") or ["no reason recorded"])))
    if meta["status"] != "ok" or meta["supported"] is not True:
        raise Layer1Error("%s is not a usable scan (status=%r, supported=%r)"
                          % (label, meta["status"], meta["supported"]))
    if meta["exit_code"] not in SUCCESS_EXIT_CODES.get(meta["tool"], ()):
        raise Layer1Error("%s has exit code %s, which is not a success code for %s"
                          % (label, meta["exit_code"], meta["tool"]))
    if not meta["raw_output"]:
        raise Layer1Error("%s is marked ok but recorded no raw output file" % label)
    raw_path = os.path.join(scans_dir(run_dir), meta["raw_output"])
    doc = load_json_strict(raw_path, label + " output")
    check_scan_payload(doc, raw_path)
    actual = sha256_file(raw_path)
    if actual != meta["raw_output_sha256"]:
        raise Layer1Error(
            "%s output %s was modified after the scan (sha256 %s, sidecar "
            "recorded %s)" % (label, raw_path, actual, meta["raw_output_sha256"]))
    validate_structure(meta["tool"], meta["scan_type"], doc, raw_path)
    return extract_findings(meta["tool"], meta["scan_type"], doc)


def merge_findings(parts):
    merged = empty_findings()
    for part in parts:
        for key in merged:
            merged[key].extend(part[key])
    return merged


# --------------------------------------------------------------------------
# ground truth
# --------------------------------------------------------------------------

def load_ground_truth(gt_dir):
    if not os.path.isdir(gt_dir):
        raise Layer1Error("ground-truth directory is missing: %s" % gt_dir)
    paths = sorted(glob.glob(os.path.join(gt_dir, "*.json")))
    if not paths:
        raise Layer1Error("no ground-truth *.json files in %s" % gt_dir)
    categories = {}
    for path in paths:
        doc = load_json_strict(path, "ground-truth file")
        name = os.path.basename(path)
        if not isinstance(doc, dict) or doc.get("schema_version") != SCHEMA_VERSION:
            raise Layer1Error(
                "ground-truth file %s is not schema_version %d (v1 name-only "
                "lists cannot be matched by ID)" % (name, SCHEMA_VERSION))
        for key in ("category", "metric", "match_on", "exhaustive", "entries"):
            if key not in doc:
                raise Layer1Error("ground-truth file %s lacks '%s'" % (name, key))
        if doc["match_on"] not in MATCH_MODES:
            raise Layer1Error("ground-truth file %s: match_on must be one of %s"
                              % (name, ", ".join(MATCH_MODES)))
        if not isinstance(doc["exhaustive"], bool):
            raise Layer1Error("ground-truth file %s: 'exhaustive' must be true/false"
                              % name)
        entries = doc["entries"]
        if not isinstance(entries, list) or not entries:
            raise Layer1Error("ground-truth file %s has no entries" % name)
        seen = set()
        for entry in entries:
            if not isinstance(entry, dict) or not entry.get("id"):
                raise Layer1Error("ground-truth file %s: every entry needs an 'id'"
                                  % name)
            if entry["id"] in seen:
                raise Layer1Error("ground-truth file %s: duplicate entry id %r"
                                  % (name, entry["id"]))
            seen.add(entry["id"])
            validate_entry(doc["match_on"], entry, name)
        category = doc["category"]
        if category in categories:
            raise Layer1Error("category %r is defined by two ground-truth files"
                              % category)
        doc["_file"] = name
        categories[category] = doc
    metrics = [doc["metric"] for doc in categories.values()]
    if len(set(metrics)) != len(metrics):
        raise Layer1Error("two ground-truth files declare the same metric name")
    return categories


def validate_entry(mode, entry, name):
    eid = entry["id"]
    if mode == "cve":
        cves = entry.get("cve")
        if not isinstance(cves, list) or not cves \
                or not all(CVE_RE.match(str(c)) for c in cves):
            raise Layer1Error(
                "ground truth entry %s (%s) needs a non-empty 'cve' list of "
                "CVE-YYYY-NNNN identifiers" % (eid, name))
    elif mode == "package":
        if not norm_package(entry.get("package")):
            raise Layer1Error("ground truth entry %s (%s) needs a 'package' name"
                              % (eid, name))
    elif mode == "location":
        locs = entry.get("locations")
        ok = isinstance(locs, list) and locs and all(
            isinstance(loc, dict) and loc.get("file")
            and isinstance(loc.get("line"), int) and loc["line"] > 0
            for loc in locs)
        if not ok:
            raise Layer1Error(
                "ground truth entry %s (%s) needs 'locations': "
                "[{\"file\": ..., \"line\": N}]" % (eid, name))
    elif mode == "rule":
        if "tool_ids" in entry and not isinstance(entry["tool_ids"], dict):
            raise Layer1Error("ground truth entry %s (%s): 'tool_ids' must be an "
                              "object keyed by tool" % (eid, name))


def accepted_rule_ids(entry, tool):
    """Accepted IDs for a tool: a set, or None for a declared 'no_rule'.
    Raises when the mapping is absent/empty."""
    value = (entry.get("tool_ids") or {}).get(tool)
    if isinstance(value, dict) and value.get("no_rule") is True \
            and str(value.get("reason") or "").strip():
        return None
    if isinstance(value, list):
        ids = {str(v).strip().upper() for v in value if str(v).strip()}
        if ids:
            return ids
    raise Layer1Error("ground truth entry %s has no %s ID mapping"
                      % (entry["id"], tool))


# --------------------------------------------------------------------------
# matching
# --------------------------------------------------------------------------

def match_category(gt, tool, findings):
    """Match one tool's findings to one category's ground truth.
    Returns (matched, missed, extras, total_findings, notes)."""
    mode = gt["match_on"]
    matched, missed, notes = [], [], []
    extras = []

    if mode == "cve":
        vulns = findings["vulnerabilities"]
        tool_cves = {}
        without_cve = set()
        for vuln in vulns:
            if not vuln["cves"]:
                without_cve.add(str(vuln["native_id"]))
            for cve in vuln["cves"]:
                tool_cves.setdefault(cve, set()).add(str(vuln["native_id"]))
        used = set()
        for entry in gt["entries"]:
            wanted = {str(c).upper() for c in entry["cve"]}
            hits = sorted(wanted & set(tool_cves))
            if hits:
                used.update(hits)
                matched.append({"gt_id": entry["id"], "matched_by": hits})
            else:
                missed.append(entry["id"])
        extras = sorted(set(tool_cves) - used)
        if without_cve:
            notes.append(
                "%d distinct finding id(s) carry no CVE identifier and cannot "
                "be matched by CVE; they are excluded from the extra-findings "
                "count" % len(without_cve))
        total = len(set(tool_cves)) + len(without_cve)
        return matched, missed, extras, total, notes, {
            "findings_without_cve": sorted(without_cve)}

    if mode == "package":
        pkgs = {}
        for vuln in findings["vulnerabilities"]:
            name = norm_package(vuln["package"])
            if name:
                pkgs.setdefault(name, set()).add(str(vuln["native_id"]))
        used = set()
        for entry in gt["entries"]:
            name = norm_package(entry["package"])
            if name in pkgs:
                used.add(name)
                matched.append({"gt_id": entry["id"],
                                "matched_by": sorted(pkgs[name])})
            else:
                missed.append(entry["id"])
        extras = sorted(set(pkgs) - used)
        return matched, missed, extras, len(pkgs), notes, {}

    if mode == "location":
        secrets = findings["secrets"]
        used = set()
        for entry in gt["entries"]:
            hits = []
            for index, sec in enumerate(secrets):
                start, end = sec["start_line"], sec["end_line"]
                if not isinstance(start, int):
                    continue
                end = end if isinstance(end, int) else start
                for loc in entry["locations"]:
                    if path_matches(sec["file"], loc["file"]) \
                            and start <= loc["line"] <= end:
                        used.add(index)
                        hits.append("%s:%d[%s]" % (sec["file"], start,
                                                   sec["rule_id"]))
                        break
            if hits:
                matched.append({"gt_id": entry["id"], "matched_by": sorted(set(hits))})
            else:
                missed.append(entry["id"])
        extras = sorted({"%s:%s[%s]" % (s["file"], s["start_line"], s["rule_id"])
                         for i, s in enumerate(secrets) if i not in used})
        return matched, missed, extras, len(secrets), notes, {}

    # mode == "rule"
    accepted = {}
    for entry in gt["entries"]:
        accepted[entry["id"]] = accepted_rule_ids(entry, tool)   # may raise
    miscs = findings["misconfigurations"]
    used = set()
    for entry in gt["entries"]:
        ids = accepted[entry["id"]]
        if ids is None:
            missed.append(entry["id"])
            notes.append(
                "%s: ground truth declares that %s has no rule for this issue "
                "(%s); counted as a miss" % (
                    entry["id"], tool, entry["tool_ids"][tool]["reason"]))
            continue
        hits = []
        for index, mis in enumerate(miscs):
            if entry.get("file") and not path_matches(mis["file"], entry["file"]):
                continue
            common = ids & set(mis["ids"])
            if common:
                used.add(index)
                hits.extend("%s:%s" % (mis["file"], rid) for rid in sorted(common))
        if hits:
            matched.append({"gt_id": entry["id"], "matched_by": sorted(set(hits))})
        else:
            missed.append(entry["id"])
    extras = sorted({"%s:%s" % (m["file"], "/".join(m["ids"]))
                     for i, m in enumerate(miscs) if i not in used})
    return matched, missed, extras, len(miscs), notes, {}


# --------------------------------------------------------------------------
# compare
# --------------------------------------------------------------------------

def compare_run(run_dir, gt_dir, tools=KNOWN_TOOLS):
    run_dir = os.path.abspath(run_dir)
    tools = list(tools)
    for tool in tools:
        if tool not in KNOWN_TOOLS:
            raise Layer1Error("unknown tool %r" % tool)
    if not tools:
        raise Layer1Error("no tools to compare")
    categories = load_ground_truth(gt_dir)
    sidecars = load_sidecars(run_dir)

    # A scan whose category is "<category>@<variant>" was run with a NON-DEFAULT
    # scanner setting. It never enters the category's result: it is matched
    # against the same ground truth and reported as a separate row (variants).
    variant_sidecars = [m for m in sidecars if "@" in m["category"]]
    sidecars = [m for m in sidecars if "@" not in m["category"]]
    for meta in variant_sidecars:
        if meta["category"].split("@", 1)[0] not in categories:
            raise Layer1Error("variant scan %s-%s refers to unknown category %r"
                              % (meta["tool"], meta["scan_id"], meta["category"]))
    known = {(m["tool"], m["category"]) for m in sidecars}
    for meta in sidecars:
        if meta["tool"] in tools and meta["category"] not in categories:
            raise Layer1Error(
                "scan %s-%s has category %r, for which there is no "
                "ground-truth file" % (meta["tool"], meta["scan_id"],
                                       meta["category"]))

    per_category = {}
    vuln_cves = {}          # (tool, category) -> set of CVE ids, for TAR
    for category in sorted(categories):
        gt = categories[category]
        block = {
            "metric": gt["metric"],
            "match_on": gt["match_on"],
            "ground_truth_file": gt["_file"],
            "ground_truth_exhaustive": gt["exhaustive"],
            "ground_truth_n": len(gt["entries"]),
            "ground_truth_ids": [e["id"] for e in gt["entries"]],
            "tools": {},
        }
        for tool in tools:
            metas = [m for m in sidecars
                     if m["tool"] == tool and m["category"] == category]
            if not metas:
                raise Layer1Error(
                    "no %s scan for category '%s' in %s (expected a sidecar "
                    "%s-<scan-id>.meta.json); a missing scan is an error, not "
                    "a zero" % (tool, category, scans_dir(run_dir), tool))
            failed = [m for m in metas if m["status"] == "failed"]
            if failed:
                load_scan_findings(run_dir, failed[0])      # raises with reason
            unsupported = [m for m in metas if m["supported"] is False]
            scan_ids = [m["scan_id"] for m in metas]
            if unsupported and len(unsupported) != len(metas):
                raise Layer1Error(
                    "%s category '%s' is only partially supported (%s "
                    "unsupported of %s): split the category instead of "
                    "reporting a partial rate"
                    % (tool, category,
                       [m["scan_id"] for m in unsupported], scan_ids))
            if unsupported:
                for meta in unsupported:
                    if meta["status"] != "not_applicable" \
                            or not meta.get("not_applicable_reason"):
                        raise Layer1Error(
                            "%s scan '%s' says supported=false without a "
                            "not_applicable status and reason"
                            % (tool, meta["scan_id"]))
                block["tools"][tool] = {
                    "status": "not_applicable",
                    "reason": "; ".join(m["not_applicable_reason"]
                                        for m in unsupported),
                    "scans": scan_ids,
                    "evidence": [{"scan_id": m["scan_id"],
                                  "command": m["command"],
                                  "exit_code": m["exit_code"],
                                  "stderr_tail": m.get("stderr_tail")}
                                 for m in unsupported],
                    "detection": None,
                }
                continue
            findings = merge_findings(
                [load_scan_findings(run_dir, m) for m in metas])
            matched, missed, extras, total, notes, extra_fields = \
                match_category(gt, tool, findings)
            n_gt = len(gt["entries"])
            tp = len(matched)
            result = {
                "status": "ok",
                "scans": scan_ids,
                "tool_version": sorted({m["tool_version"] for m in metas}),
                "tp": tp,
                "fn": len(missed),
                "detection": rate_block(tp, n_gt),
                "detection_by_stratum": by_stratum(gt, matched),
                "matched": matched,
                "missed_ground_truth_ids": missed,
                "total_findings_considered": total,
                "extra_findings_not_in_ground_truth": {
                    "count": len(extras),
                    "items": extras,
                    "interpretation": (
                        "false positives (ground truth declared exhaustive)"
                        if gt["exhaustive"] else
                        "NOT false positives: the ground truth is not declared "
                        "exhaustive, so these may be real issues that were "
                        "simply not seeded/listed"),
                },
                "notes": notes,
            }
            if gt["exhaustive"]:
                result["false_positives"] = len(extras)
                result["precision"] = rate_block(tp, tp + len(extras))
            result.update(extra_fields)
            block["tools"][tool] = result
            if gt["match_on"] == "cve":
                vuln_cves[(tool, category)] = {
                    c for v in findings["vulnerabilities"] for c in v["cves"]}
        per_category[category] = block

    variants = []
    for meta in variant_sidecars:
        base, variant = meta["category"].split("@", 1)
        gt = categories[base]
        if meta["status"] == "failed":
            load_scan_findings(run_dir, meta)               # raises with reason
        findings = merge_findings([load_scan_findings(run_dir, meta)])
        matched, missed, extras, total, notes, _ = match_category(gt, meta["tool"], findings)
        variants.append({
            "tool": meta["tool"], "category": base, "variant": variant, "scan_id": meta["scan_id"],
            "command": meta["command"], "tool_version": meta["tool_version"],
            "note": "non-default scanner setting; reported separately and never merged into the tool's result for the category",
            "tp": len(matched), "fn": len(missed), "detection": rate_block(len(matched), len(gt["entries"])),
            "detection_by_stratum": by_stratum(gt, matched), "missed_ground_truth_ids": missed,
            "total_findings_considered": total, "extra_findings_not_in_ground_truth": len(extras)})

    comparison = {
        "schema_version": SCHEMA_VERSION,
        "generated_utc": utc_now(),
        "run_dir": run_dir,
        "ground_truth_dir": os.path.abspath(gt_dir),
        "tools": tools,
        "categories": per_category,
        "fnr": compute_fnr(per_category, tools),
        "tar": compute_tar(per_category, tools, vuln_cves),
        "mst": compute_mst(sidecars, tools),
        "variants": variants,
        "unused_scans": sorted(
            "%s/%s" % key for key in known if key[0] not in tools),
    }
    return comparison


def by_stratum(gt, matched):
    """Detection per ground-truth stratum (entries tagged "stratum"); {} when the ground truth has no strata."""
    strata = sorted({e.get("stratum") for e in gt["entries"] if e.get("stratum")})
    if not strata:
        return {}
    hit = {m["gt_id"] for m in matched}
    out = {}
    for st in strata:
        ids = [e["id"] for e in gt["entries"] if e.get("stratum") == st]
        out[st] = rate_block(sum(i in hit for i in ids), len(ids))
    declared = gt.get("strata") or {}
    for st in declared:
        out.setdefault(st, rate_block(0, 0))                # a declared but empty stratum is shown as n=0
    return out


def compute_fnr(per_category, tools):
    """False-negative rate = missed ground-truth entries / ground-truth
    entries, pooled over the categories the tool could be evaluated on."""
    out = {"metric": "fnr",
           "definition": "sum(FN) / sum(|GT|) over categories with status ok "
                         "for the tool; not-applicable categories are excluded "
                         "and listed, never counted as misses or as zero",
           "tools": {}}
    common = [c for c in sorted(per_category)
              if all(per_category[c]["tools"][t]["status"] == "ok" for t in tools)]
    for tool in tools:
        included = [c for c in sorted(per_category)
                    if per_category[c]["tools"][tool]["status"] == "ok"]
        excluded = [c for c in sorted(per_category) if c not in included]
        fn = sum(per_category[c]["tools"][tool]["fn"] for c in included)
        n = sum(per_category[c]["ground_truth_n"] for c in included)
        fn_c = sum(per_category[c]["tools"][tool]["fn"] for c in common)
        n_c = sum(per_category[c]["ground_truth_n"] for c in common)
        out["tools"][tool] = {
            "categories_included": included,
            "categories_not_applicable": excluded,
            "fnr": rate_block(fn, n),
            "fnr_on_categories_common_to_all_tools": rate_block(fn_c, n_c),
        }
    out["categories_common_to_all_tools"] = common
    return out


def compute_tar(per_category, tools, vuln_cves):
    """Tool agreement. Only defined for exactly the pairs present."""
    out = {"metric": "tar",
           "definition": "Jaccard = |A and B| / |A or B|; null when the union "
                         "is empty or a tool is not applicable",
           "pairs": {}}
    for i, tool_a in enumerate(tools):
        for tool_b in tools[i + 1:]:
            pair = {"cve_level": {}, "ground_truth_level": {}}
            pooled_both = pooled_either = pooled_same = pooled_n = 0
            for category in sorted(per_category):
                block = per_category[category]
                res_a, res_b = block["tools"][tool_a], block["tools"][tool_b]
                if res_a["status"] != "ok" or res_b["status"] != "ok":
                    na = {"status": "not_applicable",
                          "reason": "at least one tool is not applicable here"}
                    pair["ground_truth_level"][category] = na
                    if block["match_on"] == "cve":
                        pair["cve_level"][category] = na
                    continue
                set_a = {m["gt_id"] for m in res_a["matched"]}
                set_b = {m["gt_id"] for m in res_b["matched"]}
                both, either = len(set_a & set_b), len(set_a | set_b)
                n = block["ground_truth_n"]
                same = both + (n - either)
                pair["ground_truth_level"][category] = {
                    "status": "ok", "both_detected": both,
                    "either_detected": either,
                    "only_%s" % tool_a: sorted(set_a - set_b),
                    "only_%s" % tool_b: sorted(set_b - set_a),
                    "jaccard": (both / either) if either else None,
                    "same_outcome": rate_block(same, n)}
                pooled_both += both
                pooled_either += either
                pooled_same += same
                pooled_n += n
                if block["match_on"] == "cve":
                    cves_a = vuln_cves[(tool_a, category)]
                    cves_b = vuln_cves[(tool_b, category)]
                    shared, union = len(cves_a & cves_b), len(cves_a | cves_b)
                    pair["cve_level"][category] = {
                        "status": "ok",
                        "%s_total" % tool_a: len(cves_a),
                        "%s_total" % tool_b: len(cves_b),
                        "shared": shared,
                        "%s_only" % tool_a: len(cves_a - cves_b),
                        "%s_only" % tool_b: len(cves_b - cves_a),
                        "union": union,
                        "jaccard": (shared / union) if union else None}
            pair["ground_truth_level"]["pooled"] = {
                "both_detected": pooled_both, "either_detected": pooled_either,
                "jaccard": (pooled_both / pooled_either) if pooled_either else None,
                "same_outcome": rate_block(pooled_same, pooled_n)}
            out["pairs"]["%s_vs_%s" % (tool_a, tool_b)] = pair
    return out


def compute_mst(sidecars, tools):
    """Mean scan wall time per tool, over categories whose scans completed.
    A category scanned by several commands (e.g. one per dependency manifest)
    contributes the sum of their wall times."""
    out = {"metric": "mst", "unit": "seconds",
           "definition": "arithmetic mean over categories of the summed "
                         "wall_time_seconds of that category's scans, for "
                         "categories with status ok; each scan is executed "
                         "once, so a single run gives no variance estimate",
           "tools": {}}
    ok_categories = {}
    for tool in tools:
        per_category, excluded = {}, set()
        for meta in sidecars:
            if meta["tool"] != tool:
                continue
            if meta["status"] != "ok":
                excluded.add(meta["category"])
                continue
            value = meta["wall_time_seconds"]
            if not isinstance(value, (int, float)) or isinstance(value, bool) \
                    or value < 0:
                raise Layer1Error("%s scan %r has no valid wall_time_seconds"
                                  % (tool, meta["scan_id"]))
            per_category[meta["category"]] = \
                per_category.get(meta["category"], 0.0) + value
        for category in excluded:
            per_category.pop(category, None)
        ok_categories[tool] = set(per_category)
        out["tools"][tool] = {
            "per_category": dict(sorted(per_category.items())),
            "n": len(per_category),
            "total": sum(per_category.values()) if per_category else None,
            "mean": (sum(per_category.values()) / len(per_category)
                     if per_category else None),
            "categories_excluded_not_applicable": sorted(excluded),
        }
    common = sorted(set.intersection(*ok_categories.values())) \
        if ok_categories else []
    out["categories_common_to_all_tools"] = common
    for tool in tools:
        values = [out["tools"][tool]["per_category"][c] for c in common]
        out["tools"][tool]["mean_on_common_categories"] = (
            sum(values) / len(values) if values else None)
        out["tools"][tool]["n_common"] = len(values)
    return out


def write_comparison(run_dir, comparison):
    out_dir = os.path.join(run_dir, "comparison")
    metrics_dir = os.path.join(out_dir, "metrics")
    write_json(os.path.join(out_dir, "comparison.json"), comparison)
    written = {}
    for category, block in comparison["categories"].items():
        doc = {"metric": block["metric"], "category": category,
               "definition": "TP / |ground truth| with matching by '%s'"
                             % block["match_on"],
               "generated_utc": comparison["generated_utc"]}
        doc.update({k: v for k, v in block.items() if k != "metric"})
        path = os.path.join(metrics_dir, "%s.json" % block["metric"])
        write_json(path, doc)
        written[block["metric"]] = path
    for name in ("fnr", "tar", "mst"):
        if name in written:
            raise Layer1Error("ground-truth metric name '%s' is reserved" % name)
        doc = dict(comparison[name])
        doc["generated_utc"] = comparison["generated_utc"]
        path = os.path.join(metrics_dir, "%s.json" % name)
        write_json(path, doc)
        written[name] = path
    return written


def normalize_run(run_dir, tools=KNOWN_TOOLS):
    """Dump extracted finding keys per tool/scan. No ground truth involved."""
    sidecars = load_sidecars(run_dir)
    written = []
    for tool in tools:
        metas = [m for m in sidecars if m["tool"] == tool]
        if not metas:
            raise Layer1Error("no %s scans in %s" % (tool, scans_dir(run_dir)))
        doc = {"tool": tool, "generated_utc": utc_now(), "scans": {}}
        for meta in metas:
            if meta["supported"] is False:
                doc["scans"][meta["scan_id"]] = {
                    "category": meta["category"], "status": "not_applicable",
                    "reason": meta.get("not_applicable_reason")}
                continue
            findings = load_scan_findings(run_dir, meta)
            doc["scans"][meta["scan_id"]] = {
                "category": meta["category"], "status": "ok",
                "counts": {k: len(v) for k, v in findings.items()},
                "findings": findings}
        path = os.path.join(run_dir, "comparison", "normalized", "%s.json" % tool)
        write_json(path, doc)
        written.append(path)
    return written


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------

def fmt_rate(block):
    if block is None or block["rate"] is None:
        return "undefined (n=0)" if block is not None else "n/a"
    lo, hi = block["wilson95"]
    return "%d/%d = %.3f (Wilson 95%% %.3f-%.3f, n=%d)" % (
        block["numerator"], block["n"], block["rate"], lo, hi, block["n"])


def fmt_seconds(value):
    return "n/a" if value is None else "%.3f s" % value


def render_report(comparison, run_doc):
    tools = comparison["tools"]
    lines = ["# MSEF Layer 1 pre-deployment scanner comparison", ""]
    lines.append("- Run directory: `%s`" % comparison["run_dir"])
    lines.append("- Generated (UTC): %s" % comparison["generated_utc"])
    git = run_doc.get("git") or {}
    lines.append("- Git commit: %s (dirty: %s)" % (git.get("commit"), git.get("dirty")))
    for tool, version in sorted((run_doc.get("tool_versions") or {}).items()):
        lines.append("- %s version: %s" % (tool, " ".join(str(version).split())))
    lines += ["", "All values below are computed from the raw scanner output in "
              "`scans/`. \"not applicable\" means the scanner reported that it "
              "supports nothing in that target; it is not a 0% detection rate.",
              "", "## Detection rates (matched ground-truth IDs / ground truth)", ""]
    lines.append("| Metric | Category | |GT| | " + " | ".join(tools) + " |")
    lines.append("|---|---|---|" + "---|" * len(tools))
    for category, block in sorted(comparison["categories"].items(),
                                  key=lambda kv: kv[1]["metric"]):
        cells = []
        for tool in tools:
            res = block["tools"][tool]
            cells.append("not applicable" if res["status"] != "ok"
                         else fmt_rate(res["detection"]))
        lines.append("| %s | %s | %d | %s |" % (
            block["metric"].upper(), category, block["ground_truth_n"],
            " | ".join(cells)))
    strat = [(c, b) for c, b in sorted(comparison["categories"].items())
             if any(r.get("detection_by_stratum") for r in b["tools"].values() if r["status"] == "ok")]
    for category, block in strat:
        names = sorted({st for r in block["tools"].values() if r["status"] == "ok" for st in r.get("detection_by_stratum", {})})
        lines += ["", "### %s by ground-truth stratum (default scanner settings)" % block["metric"].upper(), "",
                  "| Stratum | " + " | ".join(tools) + " |", "|---|" + "---|" * len(tools)]
        for st in names + ["pooled"]:
            cells = []
            for tool in tools:
                res = block["tools"][tool]
                if res["status"] != "ok": cells.append("not applicable"); continue
                cells.append(fmt_rate(res["detection"] if st == "pooled" else res["detection_by_stratum"].get(st)))
            lines.append("| %s | %s |" % (st, " | ".join(cells)))
    if comparison.get("variants"):
        lines += ["", "### Non-default scanner settings (separate rows, not part of the comparison above)", "",
                  "| Tool | Category | Setting | Pooled | By stratum | Command |", "|---|---|---|---|---|---|"]
        for v in comparison["variants"]:
            lines.append("| %s | %s | %s | %s | %s | `%s` |" % (
                v["tool"], v["category"], v["variant"], fmt_rate(v["detection"]),
                "; ".join("%s: %s" % (k, fmt_rate(b)) for k, b in sorted(v["detection_by_stratum"].items())) or "no strata",
                " ".join(v["command"]) if isinstance(v["command"], list) else v["command"]))
    lines += ["", "## Per category detail", ""]
    for category, block in sorted(comparison["categories"].items()):
        lines.append("### %s (%s, match on %s)" % (
            category, block["metric"].upper(), block["match_on"]))
        for tool in tools:
            res = block["tools"][tool]
            if res["status"] != "ok":
                lines.append("- **%s**: not applicable. %s" % (tool, res["reason"]))
                continue
            extra = res["extra_findings_not_in_ground_truth"]
            lines.append("- **%s**: TP=%d FN=%d; missed: %s; extra findings not "
                         "in ground truth: %d (%s)" % (
                             tool, res["tp"], res["fn"],
                             ", ".join(res["missed_ground_truth_ids"]) or "none",
                             extra["count"], extra["interpretation"]))
            for note in res["notes"]:
                lines.append("  - note: %s" % note)
        lines.append("")
    lines += ["## False-negative rate (pooled)", ""]
    for tool in tools:
        res = comparison["fnr"]["tools"][tool]
        lines.append("- **%s**: %s over %s; excluded as not applicable: %s; on "
                     "categories common to all tools: %s" % (
                         tool, fmt_rate(res["fnr"]),
                         ", ".join(res["categories_included"]) or "no category",
                         ", ".join(res["categories_not_applicable"]) or "none",
                         fmt_rate(res["fnr_on_categories_common_to_all_tools"])))
    lines += ["", "## Tool agreement", ""]
    for name, pair in comparison["tar"]["pairs"].items():
        for category, res in sorted(pair["cve_level"].items()):
            if res.get("status") != "ok":
                lines.append("- %s, CVE-level, %s: not applicable" % (name, category))
            else:
                lines.append("- %s, CVE-level, %s: shared=%d union=%d Jaccard=%s" % (
                    name, category, res["shared"], res["union"],
                    "undefined" if res["jaccard"] is None
                    else "%.3f" % res["jaccard"]))
        pooled = pair["ground_truth_level"]["pooled"]
        lines.append("- %s, ground-truth level (pooled over common categories): "
                     "same outcome %s; Jaccard of detected entries %s" % (
                         name, fmt_rate(pooled["same_outcome"]),
                         "undefined" if pooled["jaccard"] is None
                         else "%.3f" % pooled["jaccard"]))
    lines += ["", "## Scan time (single execution per scan)", ""]
    for tool in tools:
        res = comparison["mst"]["tools"][tool]
        lines.append("- **%s**: mean %s over n=%d completed categories; mean on "
                     "categories common to all tools %s (n=%d); excluded: %s" % (
                         tool, fmt_seconds(res["mean"]), res["n"],
                         fmt_seconds(res["mean_on_common_categories"]),
                         res["n_common"],
                         ", ".join(res["categories_excluded_not_applicable"])
                         or "none"))
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def default_gt_dir():
    return os.path.normpath(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "ground-truth"))


def parse_tools(value):
    tools = [t.strip() for t in value.split(",") if t.strip()]
    if not tools:
        raise Layer1Error("--tools is empty")
    return tools


def split_command(argv):
    if "--" not in argv:
        return argv, []
    index = argv.index("--")
    return argv[:index], argv[index + 1:]


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    own, command = split_command(argv)
    parser = argparse.ArgumentParser(
        description="MSEF Layer 1 scanner runner/comparator (see module docstring)")
    sub = parser.add_subparsers(dest="action", required=True)

    p = sub.add_parser("init-run")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--repo-root")

    p = sub.add_parser("run-logged")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--label", required=True)

    p = sub.add_parser("annotate")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--section", required=True)
    p.add_argument("pairs", nargs="+", help="key=value")

    p = sub.add_parser("run-scan")
    p.add_argument("--run-dir", required=True)
    p.add_argument("--tool", required=True, choices=KNOWN_TOOLS)
    p.add_argument("--category", required=True)
    p.add_argument("--scan-id", required=True)
    p.add_argument("--scan-type", required=True,
                   choices=("image", "fs", "config", "container", "oss", "iac",
                            "code"))
    p.add_argument("--na-on-exit", type=int, action="append", default=[])
    p.add_argument("--na-if-no-results", action="store_true")

    for name in ("compare", "normalize", "report"):
        p = sub.add_parser(name)
        p.add_argument("--run-dir", required=True)
        p.add_argument("--tools", default=",".join(KNOWN_TOOLS))
        if name == "compare":
            p.add_argument("--ground-truth", default=default_gt_dir())
            p.add_argument("--print-metric")

    args = parser.parse_args(own)
    try:
        if args.action == "init-run":
            init_run(args.run_dir, args.repo_root)
            print(os.path.abspath(args.run_dir))
            return 0
        if args.action == "run-logged":
            if not command:
                raise Layer1Error("run-logged needs a command after '--'")
            return run_logged(args.run_dir, args.label, command)
        if args.action == "annotate":
            pairs = {}
            for pair in args.pairs:
                if "=" not in pair:
                    raise Layer1Error("annotate expects key=value, got %r" % pair)
                key, value = pair.split("=", 1)
                pairs[key] = value
            update_run_json(
                args.run_dir,
                lambda doc: doc["annotations"].setdefault(args.section, {})
                .update(pairs))
            return 0
        if args.action == "run-scan":
            sidecar = run_scan(args.run_dir, args.tool, args.category,
                               args.scan_id, args.scan_type, command,
                               na_on_exit=args.na_on_exit,
                               na_if_no_results=args.na_if_no_results)
            line = "[%s %s] exit=%d wall=%.3fs status=%s" % (
                sidecar["tool"], sidecar["scan_id"], sidecar["exit_code"],
                sidecar["wall_time_seconds"], sidecar["status"])
            if sidecar["status"] == "failed":
                print("ERROR: " + line, file=sys.stderr)
                for reason in sidecar["failure_reasons"]:
                    print("ERROR:   " + reason, file=sys.stderr)
                print("ERROR:   stderr log: %s" % os.path.join(
                    scans_dir(os.path.abspath(args.run_dir)),
                    sidecar["stderr_log"]), file=sys.stderr)
                return 1
            print(line)
            if sidecar["status"] == "not_applicable":
                print("  not applicable: " + sidecar["not_applicable_reason"])
            return 0
        tools = parse_tools(args.tools)
        if args.action == "compare":
            comparison = compare_run(args.run_dir, args.ground_truth, tools)
            written = write_comparison(os.path.abspath(args.run_dir), comparison)
            invocation = quote_command([sys.executable, os.path.abspath(__file__)]
                                       + argv)
            update_run_json(args.run_dir, lambda doc: doc["commands"].append({
                "label": "compare", "command": invocation,
                "end_utc": comparison["generated_utc"], "exit_code": 0}))
            if args.print_metric:
                if args.print_metric not in written:
                    raise Layer1Error("unknown metric %r (available: %s)" % (
                        args.print_metric, ", ".join(sorted(written))))
                with open(written[args.print_metric], encoding="utf-8") as handle:
                    sys.stdout.write(handle.read())
            else:
                print("comparison written to %s" % os.path.join(
                    os.path.abspath(args.run_dir), "comparison"))
            return 0
        if args.action == "normalize":
            for path in normalize_run(os.path.abspath(args.run_dir), tools):
                print(path)
            return 0
        if args.action == "report":
            run_dir = os.path.abspath(args.run_dir)
            comparison = load_json_strict(
                os.path.join(run_dir, "comparison", "comparison.json"),
                "comparison.json (run 'compare' first)")
            run_doc = load_json_strict(run_json_path(run_dir), "run.json")
            text = render_report(comparison, run_doc)
            path = os.path.join(run_dir, "comparison", "report.md")
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
            sys.stdout.write(text)
            print("report written to %s" % path)
            return 0
        raise Layer1Error("unhandled action %r" % args.action)
    except Layer1Error as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
