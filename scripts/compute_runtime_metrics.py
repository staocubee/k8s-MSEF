#!/usr/bin/env python3
"""
Compute Layer 4 metrics from one runtime-suite run directory. Raw files in,
statistics out; nothing is imputed and a missing input aborts.

Inputs (written by scripts/run-runtime-suite.sh):
  run.json, scenarios.tsv, scenarios/<scenario>__rep<k>/{state.json,pod.log},
  benign/*.json, falco/*.log, kre-audit.jsonl (when KRE is part of the config)

Definitions (seconds; tol = skew_tolerance_seconds from run.json):
  attack_start  runtime timestamp of the pod's MSEF_ATTACK_START log line
  detected      a Falco event with rule == the scenario's expected rule AND
                k8s.pod.name == the scenario's pod (namespace hardened) AND
                time in [attack_start - slack, t_observe_end + tol] (slack =
                --log-stamp-slack, 0.05 s: pod log and Falco share the node clock).
                Expected-rule events on the pod *before* attack_start - slack are
                "premature" (the scenario wrapper, not the attack, triggered
                the rule): they are reported and never count as detection.
                No MSEF_ATTACK_START line => the repetition is INVALID, not a
                miss: the marker was lost with the pod log, or the pod was
                removed before the attack action. run-runtime-suite.sh repeats
                such an attempt (kept as ...__invalid_attempt<i> and listed in
                invalid_attempts with what was seen); a repetition that still
                has no marker makes the whole run INVALID.
  pipeline latency
                kernel event -> Falco output line, and kernel event -> KRE
                receipt, for the first detecting event. Unlike MTTD it does not
                contain the time the simulated attack itself needs before the
                offending syscall returns (a connect to an address that never
                answers returns only when nc's timeout expires: 1-2 s), so it
                is the figure to compare across scenarios and configurations.
  scenario class
                column `class` of scenarios.tsv, fixed before the run:
                non-network, network-answered (the peer answers at once) and
                network-unanswered (the attack is a connect that waits for its
                timeout). MTTD is bimodal across these classes, so every
                duration is also reported per class (by_class) and the
                headline is the MEDIAN; the mean is kept as a secondary value.
  marker_to_kernel_event
                first detecting event's Falco "time" - attack_start. Falco's
                "time" is the kernel timestamp of the syscall, not the moment
                Falco reported it, so this is the delay between the marker
                line and the offending syscall (sub-millisecond, or the nc
                timeout for a connect that never answers). It says nothing
                about how fast the pipeline detects and was formerly, wrongly,
                reported as MTTD. Kept under this name for diagnosis.
  MTTD          detection latency: the time until the alert is available to
                act on. Two endpoints, both from attack_start:
                  kre_receipt   first KRE audit record for that pod + rule
                                (any status), t_received. Covers Falco rule
                                evaluation and output, Falcosidekick and the
                                HTTP hop. Cross-node clocks (tol applies).
                  falco_output  the container runtime's stamp on the Falco
                                stdout line of the first detecting event
                                (kubectl logs --timestamps); same node as the
                                pod. Absent when the logs carry no stamps.
                                Read it as an UPPER BOUND: Falco's stdout
                                reaches the runtime late. On the 2026-11-30
                                OKE cluster the same alerts were stamped a
                                median 1.5 s after the attack while KRE had
                                already received them over HTTP after 20 ms.
                Headline mttd_seconds = kre_receipt when KRE is part of the
                configuration, otherwise falco_output; mttd_endpoint says
                which. DES uses this value. Also recorded, not headline:
                time_from_pod_created_s and time_from_apply_s.
  contained     detected AND a KRE audit record exists for that pod + rule
                (status processed, success true, same pod UID, received inside
                the window) AND the harness's own end-state check agrees:
                  terminate plans   pod absent or replaced by a new UID
                  quarantine plans  the policy KRE reports exists at window end
                  revoke plans      attack RoleBinding absent
  MTTC          KRE t_confirmed - t_received (alert receipt -> containment
                state confirmed through the API), contained repetitions only,
                and only from runs with quarantine hold 0.
  E2EML         KRE t_confirmed - attack_start (cross-node clocks)
                = MTTD (kre_receipt) + MTTC for the same repetition
  RDR           detected / all scenario repetitions
  RRSR          contained / detected
  OFPR          benign windows with >= 1 MSEF alert / valid benign windows.
                One window = one benign workload deployed alone, from apply
                until dwell_seconds_after_ready after it became Ready.
                Also: alerts per window and alerts per hour of benign time.
                Decision: the headline counts only the MSEF rules (name
                starts with "MSEF "). They are the detection content under
                evaluation and the only rules KRE has a containment plan for;
                Falco's stock ruleset ships enabled beside them and is not
                tuned here. Its alerts are not hidden: ofpr.any_falco_rule is
                the same proportion counting every Falco rule that fired on
                the benign workload's own pod, and stock_rule_alerts lists
                them per window and for the whole run (per rule and pod), so
                noise such as "Redirect STDOUT/STDIN to Network Connection in
                Container" on the harness's probe target stays visible.
  isolation     (--isolation-probe runs) for each quarantined pod: probes to
                the probe target succeeded before the attack and every probe
                later than t_quarantined + grace failed (>= min_probes probes).
Proportions carry Wilson 95% intervals; durations carry n, mean, median, SD and
percentile-bootstrap 95% intervals (B and seed from run.json), plus raw samples.
"""
import argparse, glob, json, os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import msef_common as mc  # noqa: E402

NS = "hardened"


class InputError(RuntimeError):
    pass


def need(path):
    if not os.path.exists(path):
        raise InputError(f"required input missing: {path}")
    return path


def load_falco(run):
    files = sorted(glob.glob(os.path.join(run, "falco", "*.log")))
    if not files:
        raise InputError(f"no Falco logs under {run}/falco")
    seen, events, stats = set(), [], {}
    for f in files:
        n_lines = n_json = 0
        for line in open(f, errors="replace"):
            n_lines += 1
            line = line.strip()
            t_out = None
            if not line.startswith("{"):
                # kubectl logs --timestamps: "<RFC3339 stamp> <line>"; the stamp is when Falco wrote the line.
                stamp, _, rest = line.partition(" ")
                if not rest.startswith("{"): continue
                try: t_out = mc.parse_ts(stamp)
                except (ValueError, IndexError): continue
                line = rest
            try: e = json.loads(line)
            except json.JSONDecodeError: continue
            if "rule" not in e or "time" not in e: continue
            n_json += 1
            key = (e.get("time"), e.get("rule"), json.dumps(e.get("output_fields", {}), sort_keys=True))
            if key in seen: continue
            seen.add(key); e["_t"] = mc.parse_ts(e["time"]); e["_t_out"] = t_out; e["_of"] = e.get("output_fields") or {}; events.append(e)
        stats[os.path.basename(f)] = {"lines": n_lines, "alert_events": n_json}
    return events, stats


def load_kre(run):
    recs = []
    with open(need(os.path.join(run, "kre-audit.jsonl"))) as f:
        for i, line in enumerate(f, 1):
            if not line.strip(): continue
            try: recs.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise InputError(f"kre-audit.jsonl line {i} is not JSON: {e}")
    return recs


def parse_pod_log(path):
    """-> attack_start, pre_probe_ok (bool|None), probes [(t, ok)], imds_result."""
    attack_start, pre, probes, imds = None, None, [], None
    if not os.path.exists(path):
        return attack_start, pre, probes, imds
    for line in open(path, errors="replace"):
        stamp, _, msg = line.partition(" ")
        msg = msg.strip()
        try: t = mc.parse_ts(stamp)
        except (ValueError, IndexError): continue
        if msg.startswith("MSEF_ATTACK_START") and attack_start is None: attack_start = t
        elif msg.startswith("MSEF_PROBE_PRE"): pre = msg.endswith("ok")
        elif msg.startswith("MSEF_PROBE "): probes.append((t, msg.endswith("ok")))
        elif msg.startswith("MSEF_IMDS_RESULT"): imds = msg.split()[-1]
    return attack_start, pre, probes, imds


def evaluate_scenario(st, d, falco, kre, tol, kre_expected, probe_mode, grace, min_probes, slack):
    row = {"scenario": st["scenario"], "rep": st["rep"], "pod": st.get("pod"), "expected_rule": st.get("expected_rule"),
           "expected_action": st.get("expected_action"), "harness_error": st.get("error"),
           "scenario_class": st.get("scenario_class") or "unclassified", "attempt": st.get("attempt"),
           "invalid_attempts_before": st.get("invalid_attempts") or []}
    if st.get("error"):
        row.update(detected=False, contained=False if kre_expected else None); return row
    t0, t1, pod, rule = mc.parse_ts(st["t_apply"]), mc.parse_ts(st["t_observe_end"]), st["pod"], st["expected_rule"]
    attack_start, pre_ok, probes, imds = parse_pod_log(os.path.join(d, "pod.log"))
    on_pod = [e for e in falco if t0 - tol <= e["_t"] <= t1 + tol
              and e["_of"].get("k8s.pod.name") == pod and e["_of"].get("k8s.ns.name") == NS]
    rule_hits = sorted((e for e in on_pod if e.get("rule") == rule), key=lambda e: e["_t"])
    if attack_start is None:
        hits, premature = [], rule_hits
    else:
        # Same node, same clock: no skew tolerance here, only the small slack
        # between the echo and the container runtime stamping the log line.
        hits = [e for e in rule_hits if e["_t"] >= attack_start - slack]
        premature = [e for e in rule_hits if e["_t"] < attack_start - slack]
    t_detect = hits[0]["_t"] if hits else None
    created = mc.parse_ts(st["pod_created"]) if st.get("pod_created") else None
    t_out = hits[0].get("_t_out") if hits else None
    rx = sorted(r["t_received"] for r in kre if r.get("target_pod") == pod and r.get("target_namespace") == NS
                and r.get("falco_rule") == rule and r.get("t_received") is not None
                and attack_start is not None and attack_start - tol <= r["t_received"] <= t1 + tol)
    lat_out = (t_out - attack_start) if (hits and t_out is not None) else None
    lat_kre = (rx[0] - attack_start) if (hits and rx) else None
    row.update(
        t_apply=t0, pod_created=created, attack_start=attack_start, t_detect=t_detect,
        attack_start_logged=attack_start is not None, detected=bool(hits),
        expected_rule_events=len(hits), premature_expected_rule_events=len(premature),
        other_msef_rules_on_pod=sorted({e.get("rule") for e in on_pod if str(e.get("rule", "")).startswith("MSEF ")} - {rule}),
        marker_to_kernel_event_s=(t_detect - attack_start) if hits else None,
        t_falco_output=t_out, kre_first_receipt=(rx[0] if rx else None),
        detection_latency_falco_output_s=lat_out, detection_latency_kre_receipt_s=lat_kre,
        mttd_s=lat_kre if kre_expected else lat_out,
        pipeline_latency_falco_output_s=(t_out - t_detect) if (hits and t_out is not None) else None,
        pipeline_latency_kre_receipt_s=(rx[0] - t_detect) if (hits and rx) else None,
        invalid_repetition=attack_start is None,
        time_from_pod_created_s=(t_detect - created) if (hits and created) else None,
        time_from_apply_s=(t_detect - t0) if hits else None,
        probe_pre_ok=pre_ok, imds_result=imds)
    if not kre_expected:
        row.update(contained=None, kre_record=None); return row

    cands = sorted((r for r in kre if r.get("target_pod") == pod and r.get("target_namespace") == NS
                    and r.get("falco_rule") == rule and r.get("status") == "processed"
                    and r.get("t_received") is not None and t0 - tol <= r["t_received"] <= t1 + tol),
                   key=lambda r: r["t_received"])
    rec = cands[0] if cands else None
    row.update(kre_record=bool(rec), kre_records_for_pod_and_rule=len(cands))
    if rec is None:
        row.update(contained=False, kre_success=None, effects=None, mttc_s=None, e2eml_s=None, queue_wait_s=None); return row
    plan = st["expected_action"]
    uid_match = bool(rec.get("target_pod_uid")) and rec.get("target_pod_uid") == st.get("pod_uid_at_start")
    effects = {"same_pod_uid": uid_match, "kre_plan_matches_expected": rec.get("action_taken") == plan}
    if "TERMINATE" in plan:
        effects["pod_gone"] = st["pod_phase_at_end"] == "absent" or (st.get("pod_uid_at_end") not in (None, "", st.get("pod_uid_at_start")))
    if "QUARANTINE" in plan:
        pol = next((a.get("policy") for a in rec.get("actions", []) if a.get("action") == "quarantine"), None)
        effects["quarantine_policy_present"] = bool(pol) and pol in [p["name"] for p in st["quarantine_policies_at_end"]]
    if "REVOKE" in plan:
        effects["rolebinding_removed"] = st["attack_rolebinding_present_at_end"] is False
    hold = rec.get("quarantine_hold_seconds")
    contained = bool(hits) and rec.get("success") is True and all(effects.values())
    row.update(
        kre_success=rec.get("success"), kre_action=rec.get("action_taken"), effects=effects, contained=contained,
        kre_t_received=rec.get("t_received"), kre_t_confirmed=rec.get("t_confirmed"), kre_quarantine_hold_s=hold,
        mttc_s=rec.get("mttc_seconds") if (contained and hold == 0) else None,
        queue_wait_s=rec.get("queue_wait_seconds"),
        e2eml_s=(rec["t_confirmed"] - attack_start) if (contained and hold == 0 and rec.get("t_confirmed") and attack_start) else None)
    if probe_mode and "QUARANTINE" in plan:
        t_q = rec.get("t_quarantined")
        after = [ok for t, ok in probes if t_q is not None and t > t_q + grace]
        if pre_ok is not True: verdict = "inconclusive_no_connectivity_before_attack"
        elif t_q is None: verdict = "inconclusive_not_quarantined"
        elif len(after) < min_probes: verdict = "inconclusive_too_few_probes"
        else: verdict = "isolated" if not any(after) else "not_isolated"
        row["isolation"] = {"verdict": verdict, "t_quarantined": t_q, "probes_total": len(probes),
                            "probes_after_grace": len(after), "probes_after_grace_ok": sum(after),
                            "probes_ok_before_quarantine": sum(ok for t, ok in probes if t_q is not None and t <= t_q)}
    return row


def compute(run, grace=3.0, min_probes=3, slack=0.05):
    meta = json.load(open(need(os.path.join(run, "run.json"))))
    P = meta["params"]
    for k in ("config", "repeats", "kre", "isolation_probe", "skew_tolerance_seconds", "bootstrap_B", "bootstrap_seed", "benign_phase"):
        if k not in P: raise InputError(f"run.json params lacks {k!r}")
    tol, B, seed = float(P["skew_tolerance_seconds"]), int(P["bootstrap_B"]), int(P["bootstrap_seed"])
    kre_expected, probe_mode = P["kre"] == "expected", bool(P["isolation_probe"])
    falco, falco_stats = load_falco(run)
    kre = load_kre(run) if kre_expected else []
    with open(need(os.path.join(run, "scenarios.tsv"))) as f:
        tsv = [l.split("\t") for l in f.read().splitlines()[1:] if l.strip()]
    scen = [r[0] for r in tsv]
    tsv_class = {r[0]: r[6] for r in tsv if len(r) > 6 and r[6]}
    invalid = []
    if meta.get("collection_failed"): invalid.append("collection_failed flag set in run.json")
    if meta.get("finished") is None: invalid.append("run.json has no finish time (harness did not complete)")
    s0 = {p["pod"]: (p["uid"], p["restarts"]) for p in P.get("falco_pods_at_start") or []}
    s1 = {p["pod"]: (p["uid"], p["restarts"]) for p in meta.get("falco_pods_at_end") or []}
    if not s0 or s0 != s1: invalid.append(f"Falco pods restarted or changed during the run (logs incomplete): start={s0} end={s1}")
    if not any(v["alert_events"] for v in falco_stats.values()):
        invalid.append("Falco logs contain no JSON alert events at all (json_output off, or logs not collected)")

    rows = []
    for s in scen:
        for rep in range(1, int(P["repeats"]) + 1):
            d = os.path.join(run, "scenarios", f"{s}__rep{rep}")
            st = json.load(open(need(os.path.join(d, "state.json"))))
            st.setdefault("scenario_class", tsv_class.get(s))   # runs older than the class column
            rows.append(evaluate_scenario(st, d, falco, kre, tol, kre_expected, probe_mode, grace, min_probes, slack))
    errs = [f"{r['scenario']}#{r['rep']}:{r['harness_error']}" for r in rows if r["harness_error"]]
    if errs: invalid.append(f"harness errors (scenario did not run): {errs}")
    if not rows: invalid.append("no scenarios")
    nomark = [f"{r['scenario']}#{r['rep']}" for r in rows if r.get("invalid_repetition") and not r["harness_error"]]
    if nomark: invalid.append(f"repetitions without an attack-start marker (invalid, not a miss; repeat them): {nomark}")
    # Attempts the harness discarded and repeated: say what was seen in each.
    invalid_attempts = []
    for d in sorted(glob.glob(os.path.join(run, "scenarios", "*__invalid_attempt*"))):
        sp = os.path.join(d, "state.json")
        if not os.path.exists(sp): continue
        st = json.load(open(sp))
        if st.get("error") or not st.get("t_observe_end"):
            invalid_attempts.append({"dir": os.path.basename(d), "scenario": st.get("scenario"), "rep": st.get("rep"), "reason": st.get("error") or "incomplete"}); continue
        r = evaluate_scenario(st, d, falco, kre, tol, kre_expected, probe_mode, grace, min_probes, slack)
        invalid_attempts.append({"dir": os.path.basename(d), "scenario": r["scenario"], "rep": r["rep"], "attempt": st.get("attempt"),
                                 "expected_rule_events_without_marker": r.get("premature_expected_rule_events"),
                                 "kre_acted": bool(r.get("kre_record")),
                                 "reason": ("expected rule fired but the pod log has no attack-start marker (log lost or premature detection)"
                                            if r.get("premature_expected_rule_events") else "no attack-start marker and no expected-rule event")})

    total, det = len(rows), sum(r["detected"] for r in rows)
    out = {"run_id": meta["run_id"], "config": P["config"], "valid": not invalid, "invalid_reasons": invalid,
           "not_for_publication": meta.get("not_for_publication"), "git_commit": meta["git"]["commit"],
           "definitions": "see scripts/compute_runtime_metrics.py docstring",
           "parameters": {"skew_tolerance_seconds": tol, "bootstrap_B": B, "bootstrap_seed": seed,
                          "enforcement_grace_seconds": grace, "min_probes": min_probes, "log_stamp_slack_seconds": slack,
                          "observe_seconds": P.get("observe_seconds"), "repeats": P["repeats"], "scenarios": len(scen)},
           "falco_log_stats": falco_stats,
           "invalid_attempts_repeated": invalid_attempts,
           "rdr": mc.proportion(det, total, "detected", "total"),
           "mttd_seconds": mc.describe([r.get("mttd_s") for r in rows], B, seed),
           "mttd_endpoint": "kre_receipt" if kre_expected else "falco_output",
           "mttd_definition": ("attack_start -> first KRE t_received for the pod and rule (cross-node clocks)" if kre_expected else
                               "attack_start -> runtime stamp of Falco's output line for the first detecting event (same node)"),
           "detection_latency_kre_receipt_seconds": (mc.describe([r.get("detection_latency_kre_receipt_s") for r in rows], B, seed)
                                                     if kre_expected else {"not_applicable": "KRE is not part of this configuration"}),
           "detection_latency_falco_output_seconds": mc.describe([r.get("detection_latency_falco_output_s") for r in rows], B, seed),
           "marker_to_kernel_event_seconds": mc.describe([r.get("marker_to_kernel_event_s") for r in rows], B, seed),
           "pipeline_latency_falco_output_seconds": mc.describe([r.get("pipeline_latency_falco_output_s") for r in rows], B, seed),
           "pipeline_latency_kre_receipt_seconds": (mc.describe([r.get("pipeline_latency_kre_receipt_s") for r in rows], B, seed)
                                                    if kre_expected else {"not_applicable": "KRE is not part of this configuration"}),
           "headline_statistic": "median (MTTD is bimodal across scenario classes; the mean is secondary)",
           "detected_without_mttd": [f"{r['scenario']}#{r['rep']}" for r in rows if r.get("detected") and r.get("mttd_s") is None],
           "time_from_pod_created_seconds": mc.describe([r.get("time_from_pod_created_s") for r in rows], B, seed),
           "time_from_apply_seconds": mc.describe([r.get("time_from_apply_s") for r in rows], B, seed),
           "attack_never_started": [f"{r['scenario']}#{r['rep']}" for r in rows if r.get("attack_start_logged") is False],
           "premature_detections": [f"{r['scenario']}#{r['rep']}" for r in rows if r.get("premature_expected_rule_events")],
           "negative_mttd": [f"{r['scenario']}#{r['rep']}" for r in rows if (r.get("mttd_s") is not None and r["mttd_s"] < 0)],
           "negative_marker_to_kernel_event": [f"{r['scenario']}#{r['rep']}" for r in rows
                                               if (r.get("marker_to_kernel_event_s") is not None and r["marker_to_kernel_event_s"] < 0)]}
    if det and not any(r.get("mttd_s") is not None for r in rows):
        invalid.append("scenarios were detected but no detection latency could be computed "
                       + ("(no KRE receipt records)" if kre_expected else "(Falco logs collected without --timestamps)"))
    if kre_expected:
        con = sum(bool(r["contained"]) for r in rows)
        out["rrsr"] = mc.proportion(con, det, "contained", "detected")
        if probe_mode:
            out["mttc_seconds"] = out["e2eml_seconds"] = {"not_reported": "quarantine hold > 0 in an isolation-probe run"}
            iso = [r["isolation"]["verdict"] for r in rows if "isolation" in r]
            k_iso, n_iso = iso.count("isolated"), iso.count("isolated") + iso.count("not_isolated")
            out["isolation"] = {**mc.proportion(k_iso, n_iso, "isolated", "conclusive"),
                                "inconclusive": len(iso) - n_iso, "verdicts": {v: iso.count(v) for v in sorted(set(iso))}}
        else:
            out["mttc_seconds"] = mc.describe([r.get("mttc_s") for r in rows], B, seed)
            out["e2eml_seconds"] = mc.describe([r.get("e2eml_s") for r in rows], B, seed)
            out["isolation"] = {"not_measured": "network enforcement is only verified by an --isolation-probe run"}
        out["queue_wait_seconds"] = mc.describe([r.get("queue_wait_s") for r in rows], B, seed)
        w0, w1 = mc.parse_ts(meta["started"]), mc.parse_ts(meta["finished"]) if meta.get("finished") else float("inf")
        counts = {}
        for r in kre:
            if r.get("t_received") is not None and w0 - tol <= r["t_received"] <= w1 + tol:
                counts[r.get("status", "?")] = counts.get(r.get("status", "?"), 0) + 1
        out["kre_audit_status_counts_in_run"] = counts
        out["kre_events_lost_in_run"] = counts.get("dropped_queue_full", 0) + counts.get("worker_error", 0)
    else:
        out["rrsr"] = out["mttc_seconds"] = out["e2eml_seconds"] = {"not_applicable": "KRE is not part of this configuration"}

    # ---- OFPR ----------------------------------------------------------------
    windows, ofpr_invalid = [], []
    bfiles = sorted(glob.glob(os.path.join(run, "benign", "*.json")))
    if P["benign_phase"]:
        expect = int(P["benign_workloads"]) * int(P["benign_repeats"])
        if len(bfiles) != expect: ofpr_invalid.append(f"expected {expect} benign windows, found {len(bfiles)}")
    for bp in bfiles:
        b = json.load(open(bp)); b0, b1 = mc.parse_ts(b["t_start"]), mc.parse_ts(b["t_end"])
        inwin = [e for e in falco if b0 <= e["_t"] <= b1]
        al = [e for e in inwin if str(e.get("rule", "")).startswith("MSEF ")]
        by_pod = {}
        for e in al: by_pod[e["_of"].get("k8s.pod.name") or "?"] = by_pod.get(e["_of"].get("k8s.pod.name") or "?", 0) + 1
        own = lambda e: e["_of"].get("k8s.ns.name") == NS and str(e["_of"].get("k8s.pod.name") or "").startswith(b["workload"])
        stock = {}
        for e in inwin:
            if not str(e.get("rule", "")).startswith("MSEF ") and e["_of"].get("k8s.ns.name") == NS:
                k = f"{e.get('rule')} @ {e['_of'].get('k8s.pod.name')}"; stock[k] = stock.get(k, 0) + 1
        windows.append({"window": b["window"], "workload": b["workload"], "valid": b["valid"], "invalid_reason": b.get("invalid_reason"),
                        "duration_s": round(b1 - b0, 3), "msef_alerts": len(al), "rules": sorted({e["rule"] for e in al}),
                        "alerts_by_pod": by_pod, "any_rule_alerts_on_workload": sum(1 for e in inwin if own(e)),
                        "stock_rule_alerts_in_namespace": stock})
    vw = [w for w in windows if w["valid"]]
    bad = [w["window"] for w in windows if not w["valid"]]
    if bad: ofpr_invalid.append(f"invalid benign windows (workload not running): {bad}")
    if P["benign_phase"] and not vw: ofpr_invalid.append("no valid benign window")
    fp = sum(1 for w in vw if w["msef_alerts"] > 0); hours = sum(w["duration_s"] for w in vw) / 3600
    out["ofpr"] = {"benign_phase_run": bool(P["benign_phase"]), "valid": bool(P["benign_phase"]) and not ofpr_invalid,
                   "invalid_reasons": ofpr_invalid,
                   **mc.proportion(fp, len(vw), "windows_with_alert", "windows"),
                   "window_definition": "one benign workload alone in namespace hardened, from apply until "
                                        f"{P.get('benign_seconds_after_ready')} s after Ready",
                   "total_alerts": sum(w["msef_alerts"] for w in vw), "benign_hours": round(hours, 6),
                   "alerts_per_hour": round(sum(w["msef_alerts"] for w in vw) / hours, 6) if hours else None,
                   "alerts_per_window": [w["msef_alerts"] for w in vw],
                   "rules_counted": "MSEF rules only (see OFPR decision in scripts/compute_runtime_metrics.py)",
                   "any_falco_rule": {**mc.proportion(sum(1 for w in vw if w["any_rule_alerts_on_workload"] > 0), len(vw), "windows_with_alert", "windows"),
                                      "definition": "windows in which any Falco rule, stock or MSEF, fired on the benign workload's own pod",
                                      "total_alerts": sum(w["any_rule_alerts_on_workload"] for w in vw)},
                   "windows_detail": windows}
    stock_run = {}
    for e in falco:
        if not str(e.get("rule", "")).startswith("MSEF ") and e["_of"].get("k8s.ns.name") == NS:
            k = f"{e.get('rule')} @ {e['_of'].get('k8s.pod.name')}"; stock_run[k] = stock_run.get(k, 0) + 1
    out["stock_rule_alerts_in_namespace_whole_run"] = dict(sorted(stock_run.items(), key=lambda kv: -kv[1]))
    pods = {r["pod"] for r in rows}
    out["msef_alerts_on_other_pods_outside_benign_windows"] = sum(
        1 for e in falco if str(e.get("rule", "")).startswith("MSEF ") and e["_of"].get("k8s.pod.name") not in pods
        and not any(mc.parse_ts(json.load(open(bp))["t_start"]) <= e["_t"] <= mc.parse_ts(json.load(open(bp))["t_end"]) for bp in bfiles))
    # ---- breakdown by scenario class (fixed in scenarios.tsv before the run) ------
    by_class = {}
    for c in sorted({r["scenario_class"] for r in rows}):
        rc = [r for r in rows if r["scenario_class"] == c]
        e = {"scenarios": sorted({r["scenario"] for r in rc}), "repetitions": len(rc), "detected": sum(bool(r.get("detected")) for r in rc)}
        for key, col in (("mttd_seconds", "mttd_s"), ("detection_latency_falco_output_seconds", "detection_latency_falco_output_s"),
                         ("detection_latency_kre_receipt_seconds", "detection_latency_kre_receipt_s"),
                         ("marker_to_kernel_event_seconds", "marker_to_kernel_event_s"),
                         ("pipeline_latency_falco_output_seconds", "pipeline_latency_falco_output_s"),
                         ("pipeline_latency_kre_receipt_seconds", "pipeline_latency_kre_receipt_s"),
                         ("mttc_seconds", "mttc_s"), ("e2eml_seconds", "e2eml_s")):
            e[key] = {k: v for k, v in mc.describe([r.get(col) for r in rc], B, seed).items() if k != "samples"}
        by_class[c] = e
    out["by_class"] = by_class
    out["n_for_wilson_halfwidth_0.10"] = {k: mc.n_for_halfwidth(out[k]["score"]) for k in ("rdr", "rrsr", "ofpr")
                                          if isinstance(out.get(k), dict) and out[k].get("score") is not None}
    out["probe_target_stock_rule_alerts"] = sum(v for k, v in stock_run.items() if k.endswith("@ msef-probe-target"))
    out["per_scenario"] = rows
    return meta, out


def publish(meta, out):
    """Copy headline values to <results_root>/json only from a valid run."""
    jd = mc.latest_dir()
    prov = {"run_id": out["run_id"], "config": out["config"], "git_commit": out["git_commit"],
            "not_for_publication": out["not_for_publication"]}
    w = lambda name, body: json.dump({**body, **prov}, open(os.path.join(jd, name), "w"), indent=2)
    if meta["params"]["isolation_probe"]:
        w("isolation.json", {"metric": "quarantine isolation", **out["isolation"]}); return
    w("rdr.json", {"metric": "RDR", **out["rdr"]})
    w("mttd.json", {"metric": "MTTD", **out["mttd_seconds"], "endpoint": out["mttd_endpoint"], "definition": out["mttd_definition"],
                    "detection_latency_falco_output_seconds": out["detection_latency_falco_output_seconds"],
                    "detection_latency_kre_receipt_seconds": out["detection_latency_kre_receipt_seconds"],
                    "pipeline_latency_falco_output_seconds": out["pipeline_latency_falco_output_seconds"],
                    "pipeline_latency_kre_receipt_seconds": out["pipeline_latency_kre_receipt_seconds"],
                    "by_class": out["by_class"], "headline_statistic": out["headline_statistic"],
                    "marker_to_kernel_event_seconds": out["marker_to_kernel_event_seconds"],
                    "time_from_pod_created_seconds": out["time_from_pod_created_seconds"]})
    if "not_applicable" not in out["rrsr"]:
        w("rrsr.json", {"metric": "RRSR", **out["rrsr"]})
        w("mttc.json", {"metric": "MTTC", **out["mttc_seconds"]})
        w("e2eml.json", {"metric": "E2EML", **out["e2eml_seconds"], "definition": "attack_start -> KRE t_confirmed = MTTD (kre_receipt) + MTTC"})
    if out["ofpr"]["valid"]:
        w("fpr.json", {"metric": "OFPR", **{k: v for k, v in out["ofpr"].items() if k != "windows_detail"}})


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("run_dir")
    ap.add_argument("--enforcement-grace", type=float, default=3.0, help="seconds after t_quarantined before probes must fail")
    ap.add_argument("--min-probes", type=int, default=3)
    ap.add_argument("--log-stamp-slack", type=float, default=0.05,
                    help="a rule event may precede the MSEF_ATTACK_START log stamp by at most this many seconds (same-node clocks)")
    a = ap.parse_args()
    try:
        meta, out = compute(a.run_dir, a.enforcement_grace, a.min_probes, a.log_stamp_slack)
    except (InputError, mc.MetadataError, KeyError) as e:
        sys.exit(f"[!] cannot compute runtime metrics: {e!r}")
    json.dump(out, open(os.path.join(a.run_dir, "metrics.json"), "w"), indent=2)
    print(json.dumps({k: out[k] for k in ("run_id", "valid", "invalid_reasons", "rdr", "rrsr") if k in out}, indent=2))
    print("mttd_endpoint", out["mttd_endpoint"])
    for k in ("mttd_seconds", "detection_latency_falco_output_seconds", "pipeline_latency_falco_output_seconds",
              "marker_to_kernel_event_seconds", "mttc_seconds", "e2eml_seconds"):
        print(k, {x: y for x, y in out[k].items() if x != "samples"})
    print("ofpr", {k: v for k, v in out["ofpr"].items() if k != "windows_detail"})
    if not out["valid"]:
        sys.exit(f"INVALID RUN {out['run_id']}: {'; '.join(out['invalid_reasons'])} (metrics.json kept for diagnosis; nothing published)")
    publish(meta, out)
