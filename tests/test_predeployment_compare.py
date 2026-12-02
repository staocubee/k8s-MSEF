#!/usr/bin/env python3
"""Tests for pre-deployment/scripts/compare_findings.py (Layer 1 comparator).

Run:  python tests/test_predeployment_compare.py      (exit code != 0 on failure)

Every fixture is synthetic and is created in a temporary directory that is
deleted afterwards. Nothing is read from or written to the repository's
results, and no real scanner is invoked: scans are produced by a stand-in
"scanner" (a tiny Python script) driven through the real run-scan code path,
so exit-code handling, validation and sidecar writing are exercised too.
"""

import json
import math
import os
import shutil
import sys
import tempfile
import traceback

sys.dont_write_bytecode = True
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "pre-deployment", "scripts"))

import compare_findings as cf  # noqa: E402

FAKE_TOOL = r'''
import sys
payload, code = sys.argv[1], int(sys.argv[2])
if payload != "-":
    with open(payload, "rb") as handle:
        sys.stdout.buffer.write(handle.read())
sys.stderr.write("fake scanner stderr\n")
sys.exit(code)
'''


class Fixture:
    """A temp directory holding ground truth, a run dir and fake payloads."""

    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="layer1-test-")
        self.gt = os.path.join(self.root, "ground-truth")
        self.run = os.path.join(self.root, "run")
        self.payloads = os.path.join(self.root, "payloads")
        for path in (self.gt, self.payloads):
            os.makedirs(path)
        self.tool = os.path.join(self.root, "fake_scanner.py")
        with open(self.tool, "w", encoding="utf-8") as handle:
            handle.write(FAKE_TOOL)
        self.counter = 0

    def close(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def write_gt(self, name, doc):
        with open(os.path.join(self.gt, name), "w", encoding="utf-8") as handle:
            json.dump(doc, handle)

    def scan(self, tool, category, scan_id, scan_type, payload, exit_code=0,
             raw_text=None, **kwargs):
        """Run the stand-in scanner through cf.run_scan. ``payload`` is a JSON
        value; ``raw_text`` overrides it with literal bytes; None = no output."""
        self.counter += 1
        if raw_text is None and payload is None:
            source = "-"
        else:
            source = os.path.join(self.payloads, "p%d.json" % self.counter)
            with open(source, "w", encoding="utf-8") as handle:
                handle.write(raw_text if raw_text is not None
                             else json.dumps(payload))
        argv = [sys.executable, self.tool, source, str(exit_code)]
        return cf.run_scan(self.run, tool, category, scan_id, scan_type, argv,
                           **kwargs)

    def compare(self, tools=("trivy", "snyk")):
        return cf.compare_run(self.run, self.gt, tools)


def trivy_report(results):
    doc = {"SchemaVersion": 2, "ArtifactName": "synthetic", "ArtifactType": "filesystem"}
    if results is not None:
        doc["Results"] = results
    return doc


def expect_error(fragment, func, *args, **kwargs):
    try:
        func(*args, **kwargs)
    except cf.Layer1Error as exc:
        assert fragment in str(exc), "expected %r in error %r" % (fragment, str(exc))
        return str(exc)
    raise AssertionError("expected Layer1Error containing %r, but no error was raised"
                         % fragment)


def close(a, b, tol=1e-9):
    return abs(a - b) <= tol


# --------------------------------------------------------------------------
# ground-truth builders (synthetic)
# --------------------------------------------------------------------------

def gt_image():
    return {"schema_version": 2, "category": "image", "metric": "cvdr",
            "match_on": "cve", "exhaustive": False,
            "entries": [{"id": "CVE-2020-0001", "cve": ["CVE-2020-0001"]},
                        {"id": "CVE-2020-0002", "cve": ["CVE-2020-0002"]},
                        {"id": "CVE-2020-0003", "cve": ["CVE-2020-0003"]},
                        {"id": "CVE-2020-0004", "cve": ["CVE-2020-0004"]}]}


def gt_manifests(snyk_b=("SNYK-CC-K8S-8",)):
    return {"schema_version": 2, "category": "manifests", "metric": "mmdr",
            "match_on": "rule", "exhaustive": False,
            "entries": [
                {"id": "privileged", "file": "priv.yaml",
                 "tool_ids": {"trivy": ["KSV-0017", "KSV017"],
                              "snyk": ["SNYK-CC-K8S-1"]}},
                {"id": "rootfs", "file": "rootfs.yaml",
                 "tool_ids": {"trivy": ["KSV-0014"], "snyk": list(snyk_b)}}]}


def gt_secrets():
    return {"schema_version": 2, "category": "secrets", "metric": "sdr",
            "match_on": "location", "exhaustive": False,
            "entries": [
                {"id": "token-a", "locations": [{"file": ".env", "line": 5}]},
                {"id": "token-b", "locations": [{"file": "s.txt", "line": 9},
                                                {"file": ".env", "line": 7}]}]}


def gt_dependencies():
    return {"schema_version": 2, "category": "dependencies", "metric": "ddr",
            "match_on": "package", "exhaustive": False,
            "entries": [{"id": "lodash", "package": "lodash"},
                        {"id": "pyyaml", "package": "pyyaml"}]}


# --------------------------------------------------------------------------
# tests
# --------------------------------------------------------------------------

def test_matching_fn_listing_and_intervals(fx):
    fx.write_gt("images.json", gt_image())
    fx.write_gt("manifests.json", gt_manifests())
    fx.write_gt("secrets.json", gt_secrets())
    fx.write_gt("dependencies.json", gt_dependencies())

    # --- trivy -------------------------------------------------------------
    fx.scan("trivy", "image", "image", "image", trivy_report([
        {"Target": "img (os)", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2020-0001", "PkgName": "a"},
            {"VulnerabilityID": "CVE-2020-0002", "PkgName": "b"},
            {"VulnerabilityID": "CVE-2020-0003", "PkgName": "c"},
            {"VulnerabilityID": "CVE-2099-9999", "PkgName": "d"},
            {"VulnerabilityID": "GHSA-xxxx-yyyy-zzzz", "PkgName": "e"}]}]))
    fx.scan("trivy", "manifests", "manifests", "config", trivy_report([
        {"Target": "priv.yaml", "Misconfigurations": [
            {"ID": "KSV-0017", "Status": "FAIL"},
            {"ID": "KSV-0014", "Status": "FAIL"},     # wrong file for 'rootfs'
            {"ID": "KSV-0001", "Status": "FAIL"}]},
        {"Target": "rootfs.yaml", "Misconfigurations": [
            {"ID": "KSV-0014", "Status": "PASS"},     # a PASS is not a finding
            {"ID": "KSV-0001", "Status": "FAIL"}]}]))
    fx.scan("trivy", "secrets", "secrets", "fs", trivy_report([
        {"Target": ".env", "Secrets": [
            {"RuleID": "github-pat", "StartLine": 5, "EndLine": 5},
            {"RuleID": "other", "StartLine": 30, "EndLine": 30}]}]))
    fx.scan("trivy", "dependencies", "dependencies", "fs", trivy_report([
        {"Target": "requirements.txt", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2020-1747", "PkgName": "PyYAML"},
            {"VulnerabilityID": "CVE-2020-9999", "PkgName": "Django"}]}]))

    # --- snyk (exit code 1 = issues found = a successful scan) ---------------
    snyk_image = fx.scan("snyk", "image", "image", "container", {
        "ok": False, "path": "img", "vulnerabilities": [
            {"id": "SNYK-A-1", "identifiers": {"CVE": ["CVE-2020-0001"]},
             "packageName": "a"},
            {"id": "SNYK-A-1", "identifiers": {"CVE": ["CVE-2020-0001"]},
             "packageName": "a"},                      # duplicate path, same vuln
            {"id": "CVE-2020-0002-lookalike", "identifiers": {"CVE": []},
             "packageName": "b"},                      # no CVE: must NOT match
            {"id": "SNYK-A-3", "identifiers": {"CVE": ["CVE-2020-0003"]},
             "packageName": "c"}]}, exit_code=1)
    assert snyk_image["status"] == "ok" and snyk_image["exit_code"] == 1
    fx.scan("snyk", "manifests", "manifests", "iac", [
        {"targetFile": "priv.yaml", "infrastructureAsCodeIssues": [
            {"id": "SNYK-CC-K8S-1", "publicId": "SNYK-CC-K8S-1"}]},
        {"targetFile": "rootfs.yaml", "infrastructureAsCodeIssues": [
            {"id": "SNYK-CC-K8S-8", "publicId": "SNYK-CC-K8S-8"},
            {"id": "SNYK-CC-K8S-41", "publicId": "SNYK-CC-K8S-41"}]}], exit_code=1)
    fx.scan("snyk", "secrets", "secrets", "code", {"runs": [{"results": [
        {"ruleId": "HardcodedSecret", "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "s.txt"},
            "region": {"startLine": 9, "endLine": 9}}}]}]}]}, exit_code=1)
    # two scans feed one category and are merged
    fx.scan("snyk", "dependencies", "dependencies-npm", "oss", {
        "ok": False, "vulnerabilities": [
            {"id": "SNYK-JS-LODASH-1", "identifiers": {"CVE": ["CVE-2020-8203"]},
             "packageName": "lodash"}]}, exit_code=1)
    fx.scan("snyk", "dependencies", "dependencies-pip", "oss", {
        "ok": True, "vulnerabilities": []}, exit_code=0)

    cmp_ = fx.compare()
    cats = cmp_["categories"]

    # image / CVE matching
    t = cats["image"]["tools"]["trivy"]
    assert (t["tp"], t["fn"]) == (3, 1), t
    assert t["missed_ground_truth_ids"] == ["CVE-2020-0004"]
    assert t["extra_findings_not_in_ground_truth"]["count"] == 1
    assert t["extra_findings_not_in_ground_truth"]["items"] == ["CVE-2099-9999"]
    assert "NOT false positives" in t["extra_findings_not_in_ground_truth"]["interpretation"]
    assert "false_positives" not in t and "precision" not in t
    assert t["findings_without_cve"] == ["GHSA-xxxx-yyyy-zzzz"]
    assert t["detection"]["n"] == 4 and close(t["detection"]["rate"], 0.75)
    s = cats["image"]["tools"]["snyk"]
    assert (s["tp"], s["fn"]) == (2, 2), s
    assert s["missed_ground_truth_ids"] == ["CVE-2020-0002", "CVE-2020-0004"]
    assert [m["gt_id"] for m in s["matched"]] == ["CVE-2020-0001", "CVE-2020-0003"]

    # Wilson 95% for 2/4 is symmetric around 0.5; compare with the closed form
    lo, hi = s["detection"]["wilson95"]
    z = 1.959963984540054
    half = z * math.sqrt(0.25 / 4 + z * z / 64) / (1 + z * z / 4)
    assert close(lo, 0.5 - half) and close(hi, 0.5 + half), (lo, hi)
    assert 0.15 < lo < 0.151 and 0.849 < hi < 0.85, (lo, hi)

    # manifests / per-tool rule IDs, file-scoped
    t = cats["manifests"]["tools"]["trivy"]
    assert (t["tp"], t["fn"]) == (1, 1), t
    assert t["missed_ground_truth_ids"] == ["rootfs"]
    assert t["matched"][0]["matched_by"] == ["priv.yaml:KSV-0017"]
    assert t["extra_findings_not_in_ground_truth"]["count"] == 3
    s = cats["manifests"]["tools"]["snyk"]
    assert (s["tp"], s["fn"]) == (2, 0) and close(s["detection"]["rate"], 1.0)
    assert s["extra_findings_not_in_ground_truth"]["items"] == \
        ["rootfs.yaml:SNYK-CC-K8S-41"]

    # secrets / location
    t = cats["secrets"]["tools"]["trivy"]
    assert t["missed_ground_truth_ids"] == ["token-b"] and t["tp"] == 1
    assert t["extra_findings_not_in_ground_truth"]["count"] == 1
    s = cats["secrets"]["tools"]["snyk"]
    assert s["missed_ground_truth_ids"] == ["token-a"] and s["tp"] == 1

    # dependencies / package, PEP 503 normalisation, merged scans
    t = cats["dependencies"]["tools"]["trivy"]
    assert t["missed_ground_truth_ids"] == ["lodash"] and t["tp"] == 1
    assert t["extra_findings_not_in_ground_truth"]["items"] == ["django"]
    s = cats["dependencies"]["tools"]["snyk"]
    assert s["missed_ground_truth_ids"] == ["pyyaml"] and s["tp"] == 1
    assert s["scans"] == ["dependencies-npm", "dependencies-pip"]

    # pooled FNR: trivy FN = 1+1+1+1 over 4+2+2+2
    f = cmp_["fnr"]["tools"]["trivy"]["fnr"]
    assert (f["numerator"], f["n"]) == (4, 10) and close(f["rate"], 0.4)
    f = cmp_["fnr"]["tools"]["snyk"]["fnr"]
    assert (f["numerator"], f["n"]) == (4, 10)

    # tool agreement on image CVEs: trivy {1,2,3,2099}, snyk {1,3}
    pair = cmp_["tar"]["pairs"]["trivy_vs_snyk"]["cve_level"]["image"]
    assert (pair["shared"], pair["union"]) == (2, 4) and close(pair["jaccard"], 0.5)

    # MST is exactly the mean over categories of the recorded wall times
    metas = [m for m in cf.load_sidecars(fx.run) if m["tool"] == "trivy"]
    expected = sum(m["wall_time_seconds"] for m in metas) / len(metas)
    assert close(cmp_["mst"]["tools"]["trivy"]["mean"], expected)
    assert cmp_["mst"]["tools"]["trivy"]["n"] == 4
    snyk_metas = [m for m in cf.load_sidecars(fx.run) if m["tool"] == "snyk"]
    assert len(snyk_metas) == 5                 # two scans feed 'dependencies'
    assert cmp_["mst"]["tools"]["snyk"]["n"] == 4
    assert close(cmp_["mst"]["tools"]["snyk"]["mean"],
                 sum(m["wall_time_seconds"] for m in snyk_metas) / 4)
    assert close(cmp_["mst"]["tools"]["snyk"]["per_category"]["dependencies"],
                 sum(m["wall_time_seconds"] for m in snyk_metas
                     if m["category"] == "dependencies"))
    assert cmp_["mst"]["categories_common_to_all_tools"] == \
        ["dependencies", "image", "manifests", "secrets"]

    # sidecar content
    meta = metas[0]
    for key in ("command", "tool_version", "start_utc", "end_utc",
                "wall_time_seconds", "exit_code", "raw_output_sha256"):
        assert meta[key] not in (None, ""), key
    assert meta["tool_version"].startswith("Python ")     # stand-in scanner

    # the CLI writes metric files and run.json records the scans
    rc = cf.main(["compare", "--run-dir", fx.run, "--ground-truth", fx.gt])
    assert rc == 0
    with open(os.path.join(fx.run, "comparison", "metrics", "cvdr.json"),
              encoding="utf-8") as handle:
        cvdr = json.load(handle)
    assert cvdr["tools"]["trivy"]["tp"] == 3 and cvdr["ground_truth_n"] == 4
    for name in ("mmdr", "sdr", "ddr", "fnr", "tar", "mst"):
        assert os.path.isfile(os.path.join(fx.run, "comparison", "metrics",
                                           name + ".json")), name
    with open(os.path.join(fx.run, "run.json"), encoding="utf-8") as handle:
        run_doc = json.load(handle)
    assert len(run_doc["scans"]) == 9 and set(run_doc["tool_versions"]) == {"trivy", "snyk"}
    assert cf.main(["report", "--run-dir", fx.run]) == 0
    assert cf.main(["normalize", "--run-dir", fx.run]) == 0


def test_exhaustive_ground_truth_reports_false_positives(fx):
    gt = gt_image()
    gt["exhaustive"] = True
    fx.write_gt("images.json", gt)
    fx.scan("trivy", "image", "image", "image", trivy_report([
        {"Target": "img", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2020-0001", "PkgName": "a"},
            {"VulnerabilityID": "CVE-2099-9999", "PkgName": "d"}]}]))
    res = fx.compare(tools=("trivy",))["categories"]["image"]["tools"]["trivy"]
    assert res["false_positives"] == 1
    assert (res["precision"]["numerator"], res["precision"]["n"]) == (1, 2)


def test_empty_object_fails(fx):
    fx.write_gt("images.json", gt_image())
    meta = fx.scan("snyk", "image", "image", "container", {}, exit_code=0)
    assert meta["status"] == "failed", meta
    assert any("empty JSON object {}" in r for r in meta["failure_reasons"]), meta
    expect_error("FAILED", fx.compare, tools=("snyk",))
    # CLI: non-zero exit and no comparison file
    assert cf.main(["compare", "--run-dir", fx.run, "--ground-truth", fx.gt,
                    "--tools", "snyk"]) == 1
    assert not os.path.exists(os.path.join(fx.run, "comparison"))


def test_empty_object_fails_even_with_forged_ok_sidecar(fx):
    """A {} placed next to a sidecar that claims success must still fail."""
    fx.write_gt("images.json", gt_image())
    fx.scan("snyk", "image", "image", "container",
            {"ok": True, "vulnerabilities": []}, exit_code=0)
    raw = os.path.join(fx.run, "scans", "snyk-image.json")
    with open(raw, "w", encoding="utf-8") as handle:
        handle.write("{}\n")
    expect_error("empty JSON object {}", fx.compare, tools=("snyk",))


def test_tampered_output_fails(fx):
    fx.write_gt("images.json", gt_image())
    fx.scan("snyk", "image", "image", "container",
            {"ok": True, "vulnerabilities": []}, exit_code=0)
    raw = os.path.join(fx.run, "scans", "snyk-image.json")
    with open(raw, "w", encoding="utf-8") as handle:
        json.dump({"ok": False, "vulnerabilities": [
            {"id": "X", "identifiers": {"CVE": ["CVE-2020-0001"]}}]}, handle)
    expect_error("was modified after the scan", fx.compare, tools=("snyk",))


def test_invalid_json_fails(fx):
    fx.write_gt("images.json", gt_image())
    meta = fx.scan("trivy", "image", "image", "image", None,
                   raw_text="{\"SchemaVersion\": 2, \"Results\": [")
    assert meta["status"] == "failed"
    assert any("not valid JSON" in r for r in meta["failure_reasons"]), meta
    expect_error("not valid JSON", fx.compare, tools=("trivy",))


def test_empty_output_fails(fx):
    fx.write_gt("images.json", gt_image())
    meta = fx.scan("trivy", "image", "image", "image", None)
    assert meta["status"] == "failed"
    assert any("is empty" in r for r in meta["failure_reasons"]), meta
    expect_error("is empty", fx.compare, tools=("trivy",))


def test_missing_file_fails(fx):
    fx.write_gt("images.json", gt_image())
    fx.scan("trivy", "image", "image", "image", trivy_report([]))
    os.remove(os.path.join(fx.run, "scans", "trivy-image.json"))
    expect_error("is missing", fx.compare, tools=("trivy",))


def test_missing_scan_for_tool_fails(fx):
    fx.write_gt("images.json", gt_image())
    fx.scan("trivy", "image", "image", "image", trivy_report([]))
    expect_error("no snyk scan for category 'image'", fx.compare)


def test_no_scans_at_all_fails(fx):
    fx.write_gt("images.json", gt_image())
    cf.init_run(fx.run, fx.root)
    expect_error("no scan sidecars", fx.compare)


def test_snyk_exit_codes_and_error_objects(fx):
    fx.write_gt("images.json", gt_image())
    # exit 2 = failure, even with a well-formed body
    meta = fx.scan("snyk", "image", "exit2", "container",
                   {"ok": False, "vulnerabilities": []}, exit_code=2)
    assert meta["status"] == "failed"
    assert any("code 2" in r for r in meta["failure_reasons"]), meta
    # exit 3 without an explicit --na-on-exit is a failure
    meta = fx.scan("snyk", "image", "exit3", "container", None, exit_code=3)
    assert meta["status"] == "failed" and meta["supported"] is True
    # an error object is a failure even when the exit code looks fine
    meta = fx.scan("snyk", "image", "errobj", "container",
                   {"ok": False, "error": "Authentication failed", "path": "x"},
                   exit_code=0)
    assert meta["status"] == "failed"
    assert any("error object" in r for r in meta["failure_reasons"]), meta
    # trivy: any non-zero exit is a failure
    meta = fx.scan("trivy", "image", "exit1", "image", trivy_report([]), exit_code=1)
    assert meta["status"] == "failed"
    expect_error("FAILED", fx.compare)


def test_unmapped_ground_truth_entry_fails(fx):
    fx.write_gt("manifests.json", gt_manifests(snyk_b=()))
    fx.scan("trivy", "manifests", "manifests", "config", trivy_report([
        {"Target": "priv.yaml", "Misconfigurations": [
            {"ID": "KSV-0017", "Status": "FAIL"}]}]))
    fx.scan("snyk", "manifests", "manifests", "iac", {
        "targetFile": "priv.yaml", "infrastructureAsCodeIssues": [
            {"id": "SNYK-CC-K8S-1"}]}, exit_code=1)
    message = expect_error("ground truth entry rootfs has no snyk ID mapping",
                           fx.compare)
    assert "rootfs" in message
    # the same ground truth is fine for a tool whose mapping is complete
    res = fx.compare(tools=("trivy",))["categories"]["manifests"]["tools"]["trivy"]
    assert res["tp"] == 1 and res["missed_ground_truth_ids"] == ["rootfs"]


def test_declared_no_rule_is_a_miss_not_an_error(fx):
    gt = gt_manifests()
    gt["entries"][1]["tool_ids"]["snyk"] = {"no_rule": True,
                                             "reason": "synthetic: no such rule"}
    fx.write_gt("manifests.json", gt)
    fx.scan("snyk", "manifests", "manifests", "iac", {
        "targetFile": "priv.yaml", "infrastructureAsCodeIssues": [
            {"id": "SNYK-CC-K8S-1"}]}, exit_code=1)
    res = fx.compare(tools=("snyk",))["categories"]["manifests"]["tools"]["snyk"]
    assert res["tp"] == 1 and res["missed_ground_truth_ids"] == ["rootfs"]
    assert any("no rule" in note for note in res["notes"]), res["notes"]
    # no_rule without a reason is not accepted
    gt["entries"][1]["tool_ids"]["snyk"] = {"no_rule": True}
    fx.write_gt("manifests.json", gt)
    expect_error("ground truth entry rootfs has no snyk ID mapping",
                 fx.compare, tools=("snyk",))


def test_not_applicable_is_not_zero(fx):
    fx.write_gt("secrets.json", gt_secrets())
    wf = {"schema_version": 2, "category": "workflows", "metric": "wfdr",
          "match_on": "rule", "exhaustive": False,
          "entries": [{"id": "wf-issue", "tool_ids": {"trivy": [], "snyk": []}}]}
    fx.write_gt("workflows.json", wf)

    fx.scan("trivy", "secrets", "secrets", "fs", trivy_report([
        {"Target": ".env", "Secrets": [
            {"RuleID": "github-pat", "StartLine": 5, "EndLine": 5}]}]))
    snyk_secrets = fx.scan("snyk", "secrets", "secrets", "code", None,
                           exit_code=3, na_on_exit=(3,))
    assert snyk_secrets["status"] == "not_applicable"
    assert snyk_secrets["supported"] is False
    assert "exited 3" in snyk_secrets["not_applicable_reason"]
    # valid Trivy report without Results + --na-if-no-results
    trivy_wf = fx.scan("trivy", "workflows", "workflows", "config",
                       trivy_report(None), na_if_no_results=True)
    assert trivy_wf["status"] == "not_applicable" and trivy_wf["supported"] is False
    fx.scan("snyk", "workflows", "workflows", "iac", None,
            exit_code=3, na_on_exit=(3,))

    cmp_ = fx.compare()
    snyk = cmp_["categories"]["secrets"]["tools"]["snyk"]
    assert snyk["status"] == "not_applicable" and snyk["detection"] is None
    assert "tp" not in snyk and "fn" not in snyk
    assert snyk["evidence"][0]["exit_code"] == 3
    trivy = cmp_["categories"]["secrets"]["tools"]["trivy"]
    assert trivy["status"] == "ok" and trivy["tp"] == 1 and trivy["fn"] == 1

    # workflows: not applicable for both, so the unmapped entries are no error
    for tool in ("trivy", "snyk"):
        assert cmp_["categories"]["workflows"]["tools"][tool]["status"] == \
            "not_applicable"

    # FNR excludes not-applicable categories instead of counting misses
    f = cmp_["fnr"]["tools"]["snyk"]
    assert f["categories_included"] == []
    assert f["categories_not_applicable"] == ["secrets", "workflows"]
    assert f["fnr"]["rate"] is None and f["fnr"]["n"] == 0
    f = cmp_["fnr"]["tools"]["trivy"]
    assert f["categories_included"] == ["secrets"]
    assert (f["fnr"]["numerator"], f["fnr"]["n"]) == (1, 2)
    assert cmp_["fnr"]["categories_common_to_all_tools"] == []
    assert cmp_["mst"]["tools"]["snyk"]["mean"] is None
    assert cmp_["mst"]["tools"]["snyk"]["categories_excluded_not_applicable"] == \
        ["secrets", "workflows"]

    # the rendered report says "not applicable", never a 0 rate, for snyk
    cf.write_comparison(fx.run, cmp_)
    assert cf.main(["report", "--run-dir", fx.run]) == 0
    with open(os.path.join(fx.run, "comparison", "report.md"),
              encoding="utf-8") as handle:
        report = handle.read()
    row = [line for line in report.splitlines() if line.startswith("| SDR ")][0]
    assert row.rstrip(" |").endswith("not applicable"), row


def test_supported_scan_with_unmapped_workflow_entries_fails(fx):
    """If the scanner DOES analyse the target, missing mappings are an error."""
    wf = {"schema_version": 2, "category": "workflows", "metric": "wfdr",
          "match_on": "rule", "exhaustive": False,
          "entries": [{"id": "wf-issue", "tool_ids": {"trivy": [], "snyk": []}}]}
    fx.write_gt("workflows.json", wf)
    meta = fx.scan("trivy", "workflows", "workflows", "config", trivy_report([
        {"Target": "ci.yaml", "Misconfigurations": []}]), na_if_no_results=True)
    assert meta["status"] == "ok"
    expect_error("ground truth entry wf-issue has no trivy ID mapping",
                 fx.compare, tools=("trivy",))


def test_v1_ground_truth_is_rejected(fx):
    fx.write_gt("images.json", {"known_vulnerabilities": ["CVE-2020-0001"]})
    fx.scan("trivy", "image", "image", "image", trivy_report([]))
    expect_error("not schema_version 2", fx.compare, tools=("trivy",))


def test_run_scan_never_overwrites(fx):
    fx.write_gt("images.json", gt_image())
    fx.scan("trivy", "image", "image", "image", trivy_report([]))
    expect_error("refusing to overwrite", fx.scan, "trivy", "image", "image",
                 "image", trivy_report([]))


def test_repo_ground_truth_loads_and_lists_open_items(fx):
    """The committed ground truth must parse; its unmapped entries are the
    documented open items (this asserts the files, not any result)."""
    categories = cf.load_ground_truth(os.path.join(REPO, "pre-deployment",
                                                   "ground-truth"))
    assert set(categories) == {"image", "image-jammy", "manifests", "terraform", "secrets",
                               "dependencies", "workflows"}
    unmapped = []
    for category, doc in sorted(categories.items()):
        if doc["match_on"] != "rule":
            continue
        for entry in doc["entries"]:
            for tool in cf.KNOWN_TOOLS:
                try:
                    cf.accepted_rule_ids(entry, tool)
                except cf.Layer1Error:
                    unmapped.append((category, entry["id"], tool))
    assert ("manifests", "privileged-container", "snyk") not in unmapped
    # decided 2026-12-01: declared no_rule (a miss), so no longer unmapped
    assert ("manifests", "latest-tag", "snyk") not in unmapped
    assert not [u for u in unmapped if u[1] == "EXCESSIVE_IAM"]
    print("    open items (ground-truth entries without a tool ID mapping): %d"
          % len(unmapped))
    for item in unmapped:
        print("      %s / %s / %s" % item)


def test_dpkg_version_comparison(fx):
    import derive_image_ground_truth as d
    lt = [("7.58.0-2ubuntu3.24", "7.58.0-2ubuntu3.24+esm2"), ("2:8.0.1453-1ubuntu1.13", "2:8.0.1453-1ubuntu1.13+esm8"),
          ("1.0~rc1", "1.0"), ("1.9", "1.10"), ("1:0.9", "2:0.1"), ("2.27-3ubuntu1.6", "2.27-3ubuntu1.6+esm2"),
          ("1.1.1-1ubuntu2.1~18.04.23", "1.1.1-1ubuntu2.1~18.04.23+esm4"), ("3.6.9-1~18.04ubuntu1.12", "3.6.9-1~18.04ubuntu1.13+esm1")]
    for a, b in lt:
        assert d.deb_cmp(a, b) < 0 and d.deb_cmp(b, a) > 0, (a, b)
    assert d.deb_cmp("1:1.2.11.dfsg-0ubuntu2.2", "1:1.2.11.dfsg-0ubuntu2.2") == 0


def test_strata_and_variants_are_reported_separately(fx):
    gt = {"match_on": "cve", "strata": {"A": "x", "B": "y"},
          "entries": [{"id": "CVE-2020-0001", "cve": ["CVE-2020-0001"], "stratum": "B"},
                      {"id": "CVE-2020-0002", "cve": ["CVE-2020-0002"], "stratum": "B"}]}
    out = cf.by_stratum(gt, [{"gt_id": "CVE-2020-0001", "matched_by": ["CVE-2020-0001"]}])
    assert out["B"]["numerator"] == 1 and out["B"]["n"] == 2
    assert out["A"]["n"] == 0 and out["A"]["rate"] is None     # an empty declared stratum is shown, as n=0
    assert cf.by_stratum({"match_on": "cve", "entries": [{"id": "x", "cve": ["CVE-2020-0003"]}]}, []) == {}


TESTS = [value for name, value in sorted(globals().items())
         if name.startswith("test_") and callable(value)]


def main():
    failures = 0
    for test in TESTS:
        fixture = Fixture()
        try:
            test(fixture)
            print("PASS  %s" % test.__name__)
        except Exception:                                  # noqa: BLE001
            failures += 1
            print("FAIL  %s" % test.__name__)
            traceback.print_exc()
        finally:
            fixture.close()
    print("%d test(s), %d failure(s)" % (len(TESTS), failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
