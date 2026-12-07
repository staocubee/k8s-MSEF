# MSEFv2 readiness for a publication run

Status of the checks raised by the review of the 1 December 2026 rehearsal on
OKE. One row per check: what is required, where it stands, and the evidence.

**Verdict (2 December 2026, after the readiness batch and the stress rehearsal):
the harness is ready.** The two points that were open in the publication profile
were decided by the authors the same day and are implemented: the profile runs
the v2 MBR corpus as well, and the stress generator reaches the rates the profile
asks for ("Step 4" and "Step 5"). Decisions D5, D6, D7 and B-4 are still open and
change what is run. The readiness batch (batch-20261202T121435Z, commit 20576fc)
and the stress rehearsal (batch-20261202T171858Z, commit 3cddec5) ran end to end
without a manual step and passed their audits. Every number in Steps 1 to 5 is
rehearsal data.

**Publication batch (3 December 2026): batch-20261202T205929Z, commit ef65d8e,
completed all 108 runs; its audit did NOT pass.** The single audit problem is a
dirty-tree flag on the Layer 1 run, which is a fault of the harness and not of
the measurement. The batch was also stopped once and resumed. See "Step 6".

**Second publication batch (3 to 4 December 2026): batch-20261203T180433Z,
commit 455fa40, 108 runs, exit 0, audit passed, no stop, no repeated step.**
The authors chose to repeat the whole batch after both fixes; this is the batch
to report. One figure in it is not valid: the Falco drop count of the benign
stress run at 500 pods/min (Falco restarted during the run). See "Step 7".

Status values: PASS (implemented and shown on the cluster), IMPLEMENTED
(code in place and tested offline, cluster evidence pending), OPEN (needs an
author decision), FAIL. "Readiness batch" in the evidence column is
batch-20261202T121435Z (commit 20576fc, "Step 4").

Evidence paths starting with `smoke-20261201/` refer to the archive of the
1 December runs (`msef-smoke-20261201.tgz`, kept outside the repository);
`results/rehearsal/` is the rehearsal tree on the bench VM (gitignored).

## Rules the harness now enforces

- A run is a rehearsal unless `MSEF_PUBLICATION=1` is set **and** the results
  root has no path component named `rehearsal`. Without `MSEF_RESULTS_ROOT`
  the root is `results/rehearsal`. Readers also treat anything stored under a
  `rehearsal` directory as a rehearsal, whatever its flag says.
- A batch (`scripts/run-ablation-batch.sh`) runs at one commit: preflight
  refuses a dirty tree, an unpushed HEAD, or an Argo CD root application that
  is not synced to HEAD; the driver re-checks HEAD and the tree before every
  step; `check_batch.py audit` fails the batch if any run records another
  commit, a dirty tree, a forced configuration, an invalid result or the wrong
  publication status; the exporter refuses a batch whose audit failed.
- Nothing is selected as "the latest run". The latency analysis, the
  composites and the tables read exactly the runs that record the batch id.

## Checks

| # | Check | Status | Evidence |
| --- | --- | --- | --- |
| 1a | Settle step after every switch: fixed wait (`--settle-seconds`, default 120), then warm-up until the rolling median over 20 requests is stable within 10 %, hard cap, recorded in `run.json`, trial fails if never stable | PASS | `bench_admission.py` (`is_stable`, `settle` in `run.json`). Batch: all 12 trials stabilised, 39 to 94 warm-up requests after the 120 s wait; C0 P99 9.5 ms (1 Dec: 202 ms) |
| 1b | Several trials per configuration in randomised blocks, compared on per-trial medians | PASS | `run-ablation-batch.sh`, `analyze_latency.py` `per_trial_vs_baseline`. Batch: 2 blocks x 6 configurations; C1 minus C0 (same cluster state) is -0.9 ms. Profile default: 5 blocks (publication), 2 (rehearsal) |
| 1c | OKE's own webhook reported separately in every configuration | PASS | Separate table; OKE's webhook is called in all six configurations, mean 0.5 to 0.9 ms |
| 2a | Analysis selects trials explicitly, lists every input with run id and commit, refuses mixed commits unless forced | PASS | `analyze_latency.py --batch / --ablation-runs / explicit dirs`; `inputs` and `mixed_commits` in `analysis.json`. Cause on 1 Dec: I restored two superseded trials by hand to get a single-commit set Readiness batch: the analysis read the four trials that record the batch id and lists each with its ablation run and commit |
| 2b | Exporter refuses or warns loudly on mixed commits | IMPLEMENTED | `export_results_tables.py`: refusal by default, warning banner with `--allow-mixed-commits`; offline test "exporter refuses runs from more than one commit" Cannot be shown on a clean batch: every batch since has one commit, so the refusal is covered by the offline test only |
| 3a | MBR, SPR, SMER, NPER at C0 (and every other configuration); runtime where meaningful | PASS | Batch: MBR, SPR, SMER, NPER in all six configurations. Runtime runs in C3, C4, C5 only: C0, C1, C2 have no Falco, so there is no sensor and no run (stated in the tables) |
| 3b | MBR per denier, and "blocked by MSEF policy only" versus "blocked by PSA", per configuration | IMPLEMENTED, with a limit | `measure_admission.py` `blocked_by`, `blocked_by_psa`, `blocked_by_msef_policy_only`; denier matrix in the tables. Limit: the API server returns the first rejection and PodSecurity runs before the webhooks, so a mutant PSA rejects does not show whether Gatekeeper would also reject it. The clean measure of the MSEF contribution is MBR(C2/C4/C5) minus MBR(C0). A PSA-off MBR run would remove the masking; it is not implemented (decision D5) |
| 3c | C1: run it or remove it | DECIDED (2 Dec): keep as A/A control | C1 has the same cluster state as C0 (it adds only the Layer 1 scan, which runs outside the cluster). The batch runs it as an A/A control: C1 minus C0 latency estimates the noise between two switches into the same state. The paper must describe it that way |
| 4 | MBR bypasses explained, not fixed | PASS (report); policies tightened afterwards on request | Section "MBR bypasses" and "Part B". The policy change is in its own commit; the results before it are batch-20261201T192556Z |
| 5 | Runtime harness: cause found, marker strictly before the attack, premature detection is an invalid repetition that is retried | IMPLEMENTED | Section "Runtime harness race". `run-runtime-suite.sh` (`run_attempt`, `--max-attempts`), `compute_runtime_metrics.py` (`invalid_repetition`, `invalid_attempts_repeated`). The stored C4 run recomputed with the new code is INVALID ("repetitions without an attack-start marker"), no longer RDR 0.9 Readiness batch: the runtime run is valid, 10/10 repetitions have a marker, no attempt had to be repeated. The retry path itself has only been exercised offline |
| 6a | Exporter reads probe runs, reports isolated / conclusive with a Wilson interval, tied to configuration and commit | PASS | `probe_quarantine.py --config`, `probe.json` carries config, commit, batch; "Quarantine isolation" tables (standalone probe and KRE-driven) Standalone probe: batch-20261201T192556Z, all six configurations. KRE-driven: readiness batch, 6/6 conclusive pods isolated in C5 |
| 6b | Nothing under rehearsal can be publishable; the 08:23 probe corrected or deleted | PASS | Cause: `quarantine-probe-20261201T082300Z` was run without `MSEF_RESULTS_ROOT`, so it was written to `results/` (flag false) and later moved into `results/rehearsal/` by hand. New rule above; audit check "stored under a rehearsal directory but flagged not_for_publication=false". The run was deleted from the unpacked 1 Dec results (it remains only inside the raw archive) Every batch audit since has run this check and passed |
| 7a | Median as headline, breakdown by scenario class with n, mean secondary | PASS | `scenarios.tsv` column `class`; `by_class` in `metrics.json`; table order in the exporter Readiness batch tables: median table first, class breakdown with n, mean table second |
| 7b | Falco-output latency for C3, C4, C5; KRE-receipt figure labelled separately | PASS | Duration tables have one row per endpoint and one column per configuration. Added: pipeline latency (kernel event to Falco output / KRE receipt), which excludes the simulated attack's own connect timeout Readiness batch tables (C5); batch-20261202T080537Z for C3 and C4 |
| 7c | DES lambda justified or changed | OPEN (D3) | Section "DES lambda". Not changed |
| 8a | Both OFPR figures in the tables | PASS | Runtime table: "OFPR, MSEF rules only" and "OFPR, any Falco rule"; stock-rule alerts per benign workload listed Readiness batch: 0/7 (MSEF rules) and 1/7 (any rule; one stock-rule alert on `benign-internal-http`) |
| 8b | Probe target no longer triggers "Redirect STDOUT/STDIN to Network Connection in Container" | PASS | Probe target is now nginx. Batch: 0 stock-rule alerts on it in C3, C4 and C5 (1 Dec: 742 to 2,758) |
| 9a | Each image ground-truth CVE verified present; ground truth fixed; evidence recorded | PASS | "Part A" and "Step 3": the ground truth of each image is derived by a written rule from Canonical's OVAL data and the image's dpkg list, in two strata, and re-verified inside the image on every run. Bionic image: stratum B 40/40 confirmed. Jammy image (added 2 Dec): stratum A 710/710, stratum B 9/9 confirmed |
| 9b | Seven missed secrets: real misses or matching problem | PASS | Section "Layer 1 secrets": real scanner misses, not a matching problem |
| 9c | Workflows: add a tool or remove WFDR | OPEN (D4) | Recommendation: remove WFDR from the paper. Neither Trivy nor Snyk analyses GitHub Actions workflows; the comparison keeps reporting "not applicable" |
| 10a | Publication profile with larger samples; n needed for a half-width of 0.10 printed for each proportion | IMPLEMENTED | `scripts/profiles/publication.env`; column "n for +/-0.10" in every proportion table. SMER 4 -> 24 deny manifests, SPR 4 -> 16 (over the same 4 test images). NPER stays at 3 block tests: repeats do not raise n (see "Sample sizes") **The publication profile has never been run at its full size**; the rehearsals used the same code paths with smaller numbers. See "Step 4" for what the profile does not contain |
| 10b | Stress run, or remove the claim | PASS for the harness | Batch: two stress runs in C5 are in the tables. Rehearsal rates only; the paper's claim about 500 pods/min is not measured yet The generator reached 30 pods/min when asked for 30 and 48.6 when asked for 100; the profile asks for up to 500. See "Step 4" Superseded by "Step 5": the generator now reaches 500 pods/min; the cluster starts all pods at 250 and about a quarter at 500 |
| 11 | Preflight refuses a publication run unless the tree is clean and every run records the same commit | PASS | Batch: preflight passed, audit passed, 60 runs, one commit (6cc0384), no dirty tree Readiness batch: 23 runs, one commit (20576fc), no dirty tree, audit passed |

## Open decisions (authors)

Decided on 2 December 2026 (after the re-test batch-20261202T080537Z):

| Decision | Outcome | Where it is implemented |
| --- | --- | --- |
| D1, C1 | Keep C1 as an A/A control | Unchanged; profiles keep C1 |
| D2, MBR bypasses | Tighten the policies (Part B) | `bef2689`, `7425af2` |
| A-1, stratum A | Add a second test image on a supported Ubuntu release; the bionic image stays, unmodified, as the image for stratum B. Confirmed afterwards: Ubuntu 22.04, census of all stratum A candidates | "Step 3" below |
| A-2, Trivy `--distro` | Keep it as a separate, labelled row outside the comparison; the table note says the flag is experimental and not documented for this use | `run-trivy.sh`, exporter note |
| B-1, policy values | Accepted as they are: CPU 1m to 4, memory 4Mi to 16Gi, `get` on `pods/exec` counted as exec, the credential word list, scanning ConfigMap values. They are constraint / policy parameters and are printed in the header of the tables | `2040fee`; "Policy parameters" in the tables |
| B-2, ClusterRole exemptions | Accepted. The exempted names are printed in the tables and the audit behind them is a script | `scripts/audit_clusterrole_exemptions.py`, run at every batch start |
| B-3, API-normalised operators | New expected-verdict class "normalised"; the operators stay in the corpus; MBR is reported as run and excluding them, with n for both | "Step 2" below |
| B-5, "before" for the new seeds | Run them against the policy state immediately before `bef2689` | "Step 1" below |
| B-6, remaining RBAC gaps | Report them, do not close them. **No further policy change before the publication batch** | "What is still admitted" in Part B |

Still open (which of them must be settled before the publication batch is in "Step 4"):

- **D3, DES lambda.** DECIDED 7 December: PES and DES are dropped from the paper; the components are reported. See "Step 12".
- **D4, WFDR.** Remove from the paper (recommended) or add a workflow scanner.
- **D5, PSA-off MBR.** Whether to add an MBR run with PSA not enforced on the namespace, to measure what Gatekeeper blocks on its own.
- **D6, `require-sealed-secret`.** The policy was changed on 1 Dec (commit 360b390) because it rejected every SealedSecret. It is the system under test: keep the fix and say so in the paper, or revert and report the defect.
- **D7, new SMER and SPR manifests.** Their expected verdicts are my reading of each policy's stated intent, fixed before any run. Confirm them, in particular the six "v2-intent" SMER cases.

## What changed in each script

| File | Change |
| --- | --- |
| `scripts/lib/msef_common.py` | Rehearsal rule (`MSEF_PUBLICATION`, `under_rehearsal`, `run_is_rehearsal`); default results root is `results/rehearsal`; dirty-tree check excludes `results/`; `batch` id in every `run.json`; `n_for_halfwidth`; batch helpers; CLI `results-root`, `is-rehearsal` |
| `scripts/bench_admission.py` | Settle step and stability-gated warm-up; trial fails if latency never stabilises; server-side scrape window now starts after the warm-up |
| `scripts/benchmark-ablation.sh` | MBR, SPR, SMER, NPER in every configuration; `--settle-seconds`, `--latency-only`, `--nper-repeats`; index run records commit, batch, block |
| `scripts/switch-ablation-config.sh` | C1 (same state as C0); KRE digest check shared by C4 and C5 |
| `scripts/run-ablation-batch.sh` (new) | Whole batch at one commit: preflight, Layer 1, randomised blocks, probes, stress, composites, analysis, audit, tables; one retry per step; `--resume` |
| `scripts/check_batch.py` (new) | `preflight` and `audit` |
| `scripts/profiles/*.env` (new) | Rehearsal and publication sample sizes and seeds |
| `scripts/analyze_latency.py` | Explicit input selection; settle required; per-trial comparison paired by block; platform webhooks separate; input list with commits; mixed commits refused unless flagged |
| `scripts/measure_admission.py` | Blocked-by-layer breakdown; SMER by corpus set; n for half-width 0.10; SPR records the test image |
| `scripts/run-runtime-suite.sh` | Re-attaching log follower plus a final full read; a repetition without attack marker is an invalid attempt and is repeated (`--max-attempts`, default 3); scenario class recorded |
| `scripts/compute_runtime_metrics.py` | Missing marker makes the run INVALID instead of a miss; discarded attempts listed; pipeline latency; breakdown by class; median declared the headline; probe-target stock alerts counted |
| `scripts/compute_composites.py` | `batch` mode: PES and DES per configuration from that configuration's runs |
| `scripts/probe_quarantine.py` | `--config`; result carries config, commit, batch and observation counts |
| `scripts/export_results_tables.py` | Rewritten around a batch: per-configuration tables, both OFPR figures, isolation, stress, Layer 1, input list; refuses a failed audit, mixed commits and rehearsal data outside `results/rehearsal` |
| `k8s/runtime-tests/scenarios.tsv`, `_probe-target.yaml` | Scenario class column; nginx probe target |
| `k8s/secrets-test/*`, `k8s/integrity-tests/*` | 22 new SMER manifests (20 deny, 2 controls), 13 new SPR manifests (12 deny, 1 control); `expected.tsv` gains `set` / `image` |
| `pre-deployment/ground-truth/images.json`, `scripts/verify_image_ground_truth.py` (new), `run-predeployment-evaluation.sh`, `lib-layer1.sh` | New image ground truth, verified inside the image on every run; Layer 1 follows the rehearsal rule |
| `tests/*` | Offline rehearsal covers preflight, audit, batch tables, the stability gate and the new refusals |
| `scripts/verify_policy_state.py`, `scripts/run-policy-state-batch.sh` (new, 2 Dec) | Deploy the policy directory of another commit into one configuration, prove it is the deployed state, measure, restore and prove the restore. Used for Step 1 |
| `scripts/compare_batches.py` | Several "before" batches; pairs only runs of the same corpus (by hash) |
| `scripts/measure_network.py` | Own, labelled namespaces; never touches a namespace it did not create (Step 2a) |
| `scripts/fuzz_manifests.py`, `scripts/measure_admission.py`, `scripts/mbr_derive.py` (new), `scripts/record_normalisation.py` (new) | Class "normalised", MBR two ways, family and PSA-unblocked tables, evidence run (Step 2b, 2c) |
| `scripts/audit_clusterrole_exemptions.py` (new), `scripts/run-ablation-batch.sh` | At batch start: policy state verified against the commit, exemption audit, over-blocking check, normalisation evidence |
| `k8s/policies/gatekeeper/*`, `k8s/policies/kyverno/*` (`2040fee`) | Values moved into parameters; no verdict changed (unit tests 71 and 60 cases, old-seed MBR and SMER identical) |

What these changes do to what is measured:

- **Latency.** Requests sent before the latency is stable are no longer measured, and the server-side histogram no longer includes the warm-up. Expect lower and tighter C0 tails than on 1 Dec.
- **RDR.** A repetition whose attack marker is missing is repeated instead of counting as undetected. RDR can no longer be lowered by a lost log, and it can no longer hide a rule that fires before the attack: such attempts are listed in the tables.
- **MBR.** Unchanged definition; new sub-figures only.
- **SMER, SPR.** Larger corpora, so the values are not comparable with the 1 Dec ones. SMER is also reported for the original four manifests (set v1).
- **CVDR.** New ground truth; not comparable with earlier values. From `5c0e7bb` CVDR is reported per image (metric `cvdr` for the bionic image, `cvdr-jammy` for the 22.04 image) and per stratum.
- **Layer 1 pooled FNR and tool agreement.** They pool every category, so from `5c0e7bb` they include the 719 entries of the second image and are dominated by them. Not comparable with earlier batches.
- **NPER.** From `17bae62` the harness applies its own copies of the network policies in its own namespaces (Step 2a).
- **Stock-rule alert counts.** The probe target changed, so the counts on it are not comparable with 1 Dec.

## MBR bypasses (check 4)

Seed 20261012, 40 mutants, identical in C2, C4 and C5 on 1 Dec (`smoke-20261201/rehearsal/runs/mbr-C{2,4,5}-*/results.tsv`): 30 blocked, 10 admitted.

| Admitted mutant | Intended constraint | Why it did not match |
| --- | --- | --- |
| `rbac_role_wild_groups` | `restrict-wildcard-rbac` | The template checks `rules[_].resources[_] == "*"` and `rules[_].verbs[_] == "*"` only. `apiGroups: ["*"]` is never inspected |
| `rbac_role_pods_exec`, `rbac_clusterrole_pods_exec` | `restrict-wildcard-rbac` or `restrict-secret-access-rbac` | No constraint looks at `pods/exec`. The fuzzer lists both RBAC constraints as intended only because no dedicated one exists |
| `rbac_role_bind_roles` | same | No constraint looks at the `bind` verb |
| `rbac_role_escalate_roles` | same | No constraint looks at the `escalate` verb |
| `rbac_role_impersonate` | same | No constraint looks at the `impersonate` verb |
| `res_cpu_huge` | `require-container-resources` | The template only tests that `limits.cpu`, `limits.memory`, `requests.cpu`, `requests.memory` exist. A 1000-core limit exists, so it passes |
| `res_cpu_submilli_500u`, `res_cpu_submilli_0p0001`, `res_cpu_submilli_1n` | `require-container-resources` | Same presence-only test; the API server accepts the quantity, so the value is never judged |

The constraints do apply to cluster-scoped objects: `rbac_clusterrole_wild_verbs`, `rbac_clusterrole_wild_resources` and `rbac_clusterrole_secrets_read` were denied in the same run, so the ClusterRole bypass is a rule gap, not a match-scope gap.

All ten are coverage gaps of two templates, not harness errors. 21 of the 30 blocks carried `psa:restricted`, which is why MBR is now also measured in C0.

## Runtime harness race (check 5)

- **What happened** (`smoke-20261201/rehearsal/runs/runtime-C4-20261201T102942Z/scenarios/host-write-attempt__rep1/`): the pod ran normally. Container start 10:34:40, kernel event of the write 10:34:48.459 (8 s after start, as scripted), KRE received it at 10:34:48.471 and confirmed the pod deleted at 10:34:48.508. `pod.log` is empty and `pod.log.err` holds `Get "https://10.0.1.165:10250/containerLogs/...": EOF`: the kubelet closed the `kubectl logs -f` stream, and 50 ms after the attack the pod and its log were gone.
- **So it was not a premature detection.** The marker was written before the attack; the harness lost it. Without a marker the old code called the detection premature and the repetition undetected and uncontained.
- **Nothing between 9396837 and caac255 touched this path** (`git diff 9396837 caac255 -- scripts/run-runtime-suite.sh scripts/compute_runtime_metrics.py` is empty). The clean C5 pass was luck, more exposed for the six TERMINATE-first scenarios whose pod disappears within about 100 ms.
- **Fix.** The follower re-attaches for as long as the pod exists and the log is read once more in full before clean-up. A repetition with no marker is an invalid attempt: it is kept, listed with what was seen (rule fired or not, KRE acted or not) and repeated up to `--max-attempts` (3). If no attempt is valid the run is INVALID.
- **Ordering.** In every scenario the marker `echo` precedes the attack command in the same shell, so the marker is written first. Its timestamp is set by the container runtime when it reads the line, which can be a few hundred microseconds later; the 50 ms slack in `compute_runtime_metrics.py` covers that. I did not add a sleep between marker and attack: it would be added to every MTTD.

## DES lambda (check 7c)

DES = 0.35 RDR + 0.30 RRSR + 0.15 (1 - OFPR) + 0.20 exp(-lambda x mean MTTD), lambda = 0.03 per second.

- At the latencies measured (median 0.03 s, mean 0.5 s) the term is 0.999 and 0.985. It reaches 0.5 only at 23 s. Between the best and worst configuration measured it moves DES by about 0.003, so DES is effectively RDR, RRSR and OFPR.
- I found no derivation of 0.03 in the repository. As it stands it is not justified by the data: it neither rewards nor penalises anything in the observed range.
- It also uses the mean, while the headline is now the median; with a bimodal MTTD the two differ by a factor of 15.
- Options: (a) keep it and say in the paper that the term saturates; (b) choose lambda from a stated target, e.g. the term equals 0.5 at a response-time objective T, lambda = ln 2 / T; (c) drop the term and report detection time beside DES. **Not changed; decision D3.**

## Layer 1 image ground truth (check 9a)

- **Old list.** Of the five v1 CVEs only CVE-2023-44487 (nghttp2) is in the image. runc is not installed (CVE-2024-21626); curl 7.58 predates CVE-2023-38545 (7.69 and later); zlib carries the standard bionic fix for CVE-2022-37434; xz 5.2.2 is not affected by CVE-2024-3094. So "Trivy 0/5, Snyk 1/5" measured the list, not the scanners.
- **New list.** 13 CVEs in packages the Dockerfile installs (nghttp2, curl x2, openssl x2, glibc x2, wget, python3.6, sqlite3, vim, krb5, libxml2). Chosen without looking at what either scanner reports; each kept only if the Ubuntu CVE tracker lists a bionic fix that exists in ESM only, which a standard-archive image cannot contain. Source URL and fixed version are in each entry.
- **Evidence.** Installed versions in the 1 Dec image (`smoke-20261201/.../layer1-20261201T101151Z/scans/trivy-image.json`, package list): libc6 2.27-3ubuntu1.6, libcurl4 7.58.0-2ubuntu3.24, libssl1.1 1.1.1-1ubuntu2.1~18.04.23, libnghttp2-14 1.30.0-1ubuntu1, wget 1.19.4-1ubuntu2.2, python3.6 3.6.9-1~18.04ubuntu1.12, libsqlite3-0 3.22.0-1ubuntu0.7, vim 2:8.0.1453-1ubuntu1.13, libkrb5-3 1.16-2ubuntu0.4, libxml2 2.9.4+dfsg1-6.1ubuntu1.9. All are older than the ESM fix of their entry. Each run repeats this check with `dpkg` inside the image and writes `image-ground-truth-verification.json`.
- **Left out on purpose:** CVE-2023-42465 (sudo) and CVE-2024-28834 (gnutls28), not-affected for bionic; CVE-2024-28085 (util-linux), untriaged; CVE-2023-52425 (expat), no fixed version to compare against.
- **Still open:** the base image is `ubuntu:18.04` by tag and the build runs `apt-get update`. Bionic's standard archive is frozen, so the build is stable in practice, but the Dockerfile is not pinned by digest. The verifier catches any drift.
- **Not verified:** the tracker was read through its git mirror only; the ubuntu.com pages were not compared.

## Layer 1 secrets (check 9b)

Trivy's report (`smoke-20261201/.../scans/trivy-secrets.json`) contains exactly three findings: `.env` line 5 (github-pat), `secrets.txt` line 39 (slack-access-token), `secrets.txt` line 43 (stripe-secret-token). All three match a ground-truth location and there are no unmatched findings, so no finding was lost by the matcher. The seven other entries are real misses:

- AWS access key and AWS secret key: the seeded values are AWS's documentation examples; Trivy reported neither. Cause not established.
- GitHub token in `secrets.txt` line 13: 35 characters after `ghp_`, one short of the real format, so only the `.env` copy is found. The entry still counts as detected.
- Docker password, database passwords, JWT secret, Azure storage key, Kubernetes token: plain `name=value` pairs with no provider-specific format. Trivy has no generic-password rule.

Snyk Code does not analyse `.env` or `.txt` files, so SDR stays "not applicable" for Snyk.

## Sample sizes (check 10a)

For a Wilson 95 % half-width of 0.10 a proportion needs n of at least 16 if it comes out at 0 or 1, 37 at 0.90, 70 at 0.75 and 93 at 0.50.

| Metric | 1 Dec n | Publication profile n | Enough if the value stays as on 1 Dec? |
| --- | --- | --- | --- |
| MBR | 40 | 200 | Yes (needs 70 at 0.75) |
| SMER | 4 | 24 | Depends on the new manifests |
| SPR | 4 | 16 manifests over 4 images | Yes at 1.0, but the 16 are variants of 4 images and are not independent |
| NPER | 3 | 3 | **No.** Needs 16. More block tests have to be written; repeats only make each test stricter |
| RDR, RRSR | 10 | 50 | Yes down to about 0.85 |
| OFPR | 7 windows | 21 windows | Yes at 0 |
| Isolation (KRE-driven) | not run | 21 pods | Yes at 1.0 |
| Latency | 1 trial | 5 trials per configuration | Wilcoxon cannot go below p = 0.0625 with 5 blocks; report the per-block differences and the t interval |

## Rehearsal on the cluster (the "before" evidence)

Batch `batch-20261201T192556Z`, commit `6cc0384`, rehearsal profile (2 blocks, 100 requests, 40 mutants, 1 repeat). Audit passed: 60 runs, one commit, no dirty tree. Archive: `msef-rehearsal-batch-20261201T192556Z.tgz`; tables: `manuscript-tables-batch-20261201T192556Z.md` (both kept outside the repository, unedited). On the VM the run directories are read-only.

| Metric | C0 | C1 | C2 | C3 | C4 | C5 |
| --- | --- | --- | --- | --- | --- | --- |
| MBR, n=40 | 0.525 | 0.525 | 0.750 | 0.525 | 0.750 | 0.750 |
| of which denied by PSA | 21 | 21 | 21 | 21 | 21 | 21 |
| of which denied by MSEF policies only | 0 | 0 | 9 | 0 | 9 | 9 |
| SPR, n=16 | 0 | 0 | 1.000 | 0 | 1.000 | 1.000 |
| SMER, n=24 | 0 | 0 | 0.750 | 0 | 0.750 | 0.750 |
| NPER, n=3 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| RDR, n=10 | no sensor | no sensor | no sensor | 1.000 | 1.000 | 1.000 |
| RRSR | | | | no KRE | 1.000 | 1.000 |
| OFPR, MSEF rules / any Falco rule, 7 windows | | | | 0 / 0.143 | 0 / 0.143 | 0 / 0.143 |
| Detection, attack to Falco output, median | | | | 15 ms | 20 ms | 10 ms |
| Detection, attack to KRE receipt, median | | | | no KRE | 32 ms | 23 ms |
| MTTC, median | | | | | 94 ms | 95 ms |
| Standalone quarantine probe | isolated | isolated | isolated | isolated | isolated | isolated |
| Admission latency, median of 2 trial medians (ms) | 4.6 | 3.8 | 14.3 | 5.5 | 15.4 | 13.3 |

What the batch showed about the checks:

- **Latency (1).** Every trial stabilised. The C0 tail of 1 Dec is gone (P99 9.5 ms against 202 ms). The A/A control C1 differs from C0 by -0.9 ms on average and the two C0 trials differ by 2.4 ms between blocks, so with two blocks only the differences of 8 to 11 ms for C2, C4, C5 stand out; the 0.9 ms for C3 does not.
- **Layer contribution (3).** PSA alone blocks 21 of 40 mutants in every configuration. The MSEF policies add 9. SPR and SMER are 0 without the admission layer and NPER is 1.0 everywhere (the CNI is not ablated).
- **Runtime (5, 7, 8).** No attempt needed repeating. Detection time splits by class exactly as the review said: about 10 ms for non-network scenarios and 2.007 s for the three connects that wait for their timeout, of which 2.001 s is the attack's own timeout; the pipeline itself takes 5 to 9 ms to Falco's output and 17 to 20 ms to KRE.
- **SMER with the larger corpus.** 18 of 24. All six intent-probing manifests were admitted (Part B).
- **Layer 1.** The 13 hand-picked image CVEs: Snyk 13/13, Trivy 0/13 (Part A).

What went wrong during the batch, and what it means:

| Event | Effect on the results | Status |
| --- | --- | --- |
| First batch (commit abc5f39) stopped at its first switch: the KRE pod of a freshly bootstrapped cluster had been admitted before Kyverno served, so it could not be deleted | None: that batch held only a Layer 1 run and was set aside (`rehearsal-aborted-batch1` in the archive) | Fixed in 6cc0384: every batch starts from a verified C5 |
| One standalone quarantine probe (C5) came back inconclusive: a `kubectl exec` control probe failed in transport | None: repeated automatically; the failed attempt is listed under `excluded_runs` in `batch.json` | Probe now repeats an exec that failed in transport (this commit series) |
| KRE-driven isolation probe did not run: Argo CD's root applications reverted the KRE hold setting before the probe started, and its precondition check refused | The tables show "NOT MEASURED" for the KRE-driven isolation. The batch was completed with `ISOLATION_REPEATS=0` (profile copy `rehearsal-noiso.env` in the archive) | Fixed (root applications are paused for that step) and shown in batch-20261202T080537Z: 6 of 6 pods isolated |
| Oracle Cloud failed to attach block volumes on one worker (`Compute Service ... 500 InternalError`): Falco's UI Redis volume, then KRE's audit volume for 2.5 hours | Two switches stalled; the bench VM then rebooted itself (kernel update) and killed the driver. Resumed with `--resume`; no measurement was taken during the stalls | **Open risk.** Each switch that recreates KRE or Falco attaches a new volume. A publication batch can stall the same way; `--resume` continues it at the same commit |

Still not shown on the cluster: stress at the rates the paper claims (rehearsal ran 100 and 30 pods/min; the benign run reached only 49 of the 100 pods/min it was asked for); five-block latency.

## Part A. Layer 1 image ground truth

### A1. Why Trivy reports none of the ESM-only CVEs (confirmed)

Trivy keeps Ubuntu advisories in one database bucket per release and queries exactly one of them.

- **trivy-db** (commit 47cac51ea952, the one Trivy 0.77.0 pins; `pkg/vulnsrc/ubuntu/ubuntu.go`) stores only tracker rows with status `needed`, `deferred`, `pending` or `released`. A row `ignored (end of standard support)` is dropped. Rows of the pockets `esm-infra/bionic` and `esm-apps/bionic` are stored under a separate platform, `ubuntu 18.04-ESM`.
- **The scanner** (`pkg/detector/ospkg/ubuntu/ubuntu.go`, `pkg/scan/ospkg/scan.go`, `pkg/fanal/analyzer/os/ubuntu/esm.go` at v0.77.0) queries the bucket named after the detected version and appends `-ESM` only when the image contains `var/lib/ubuntu-advantage/status.json` with `esm-infra` enabled. A stock `ubuntu:18.04` image has no such file.
- **Maintainers say the same** (aquasecurity/trivy discussion 5328): "When Trivy finds Ubuntu 18.04, it only accepts advisories for 18.04" and "there is separate database for 18.04-ESM".
- **Documentation** (v0.77.0 `docs/guide/coverage/os/ubuntu.md`, `filtering.md`): for Ubuntu only the statuses Fixed and Affected are reported; nothing about ESM or Ubuntu Pro. `--ignore-status` and `--ignore-unfixed` only remove findings.
- **Targeted test** on the bench VM, 2 Dec, same image (`sha256:68956e8e...`), same database (updated 2026-12-01 13:06 UTC), Trivy 0.77.0:

| Command | OS reported by Trivy | Distinct OS-package CVEs | Of the 13 |
| --- | --- | --- | --- |
| `trivy image` (defaults) | ubuntu 18.04, EOSL true | 1 | 0 |
| `trivy image --distro ubuntu/18.04-ESM` | ubuntu 18.04-ESM | 3,722 | 13 |

So the cause is confirmed, not guessed: the CVEs are in Trivy's database but in a bucket the default scan never reads. `--distro` is marked experimental (since v0.59.0) and its documentation gives only `alpine/3.20` as an example; using it to reach the ESM bucket is **not documented**. It is therefore reported as a separate, labelled row and is not part of the comparison.

Not verified: I read the documentation as repository markdown at the v0.77.0 tag, not the rendered trivy.dev pages. I did not inspect the database file itself; the test above shows its effect.

### How the 13 were "confirmed present"

Not from either scanner's findings. Each was a CVE I named from general knowledge of the installed packages, kept only if the Ubuntu CVE tracker (git mirror) listed an ESM-only fix for bionic, and each Layer 1 run compared the installed version with that fixed version using `dpkg` inside the image. All 13 are now also confirmed by Canonical's OVAL data (below). What was wrong with them is the selection: "CVEs I could name" is not a written rule, and the installed versions I first quoted came from the package inventory inside Trivy's report (a package list, not a finding, but still a scanner's file). The new derivation uses neither.

### A2. Selection rule (written before selecting; also the header of `ground-truth/images.json`)

- **Source.** Canonical's OVAL CVE data for the image's release, `com.ubuntu.bionic.cve.oval.xml.bz2` (generated from the Ubuntu CVE tracker). The file's SHA-256 and generator timestamp are stored in the ground-truth file.
- **Candidates.** Only from `dpkg-query -W` run inside the image. A CVE is a candidate when OVAL says, for a source package with an installed binary package, "is affected and has been fixed (note: '<version>')" and dpkg's comparison puts the installed version below that version. No scanner output is read.
- **Strata.** A: the fixed version is in the standard repositories. B: the fixed version exists only in ESM / Ubuntu Pro.
- **Excluded.** OVAL rows "might be affected and may need fixing" (Canonical has not decided; 336 CVEs), and anything about packages that are not installed.
- **Sampling.** Stratum A: all candidates. Stratum B: simple random sample of 40 CVEs without replacement, `random.Random(20261202)`, from the candidates sorted by CVE id.
- **Tool.** `pre-deployment/scripts/derive_image_ground_truth.py`; `verify_image_ground_truth.py` re-checks every entry inside the image on each run.

### Result of applying the rule, and where I stopped

| Stratum | Candidates on this image | Selected |
| --- | --- | --- |
| A, fix in the standard repositories, not installed | **0** | 0 |
| B, fix only in ESM | 356 | 40 (seed 20261202) |

**Stratum A is empty, so I stopped here as instructed (decision A-1).** The image installs its packages with `apt-get install` from the frozen bionic archive, so every fix that archive contains is already installed. Nothing on this image can measure how the scanners handle ordinary, fixable CVEs.

Stratum B alone was applied so that the pipeline, the per-stratum report and the flagged row could be exercised (Layer 1 run `layer1-20261202T080738Z` in batch-20261202T080537Z): 40/40 entries confirmed present by `dpkg`; Trivy default 1/40, Snyk 40/40, Trivy with `--distro ubuntu/18.04-ESM` 40/40 as a separate row. The 40 do not overlap the earlier 13 (12 are vim, 5 expat; the sample follows the candidate population, where vim alone has 76 of 356).

**Proposal for stratum A (not done; needs your decision).** Build the test image on a release that is still in standard support, pinned by digest, and install deliberately old package versions so that standard-repository fixes exist and are missing. Two ways:

1. `ubuntu:22.04` or `24.04` at an old, digest-pinned image, with `apt-get update` pointed at `snapshot.ubuntu.com` for a fixed past date. Every CVE Ubuntu fixed in the standard archive after that date is a stratum A candidate by the same rule and the same OVAL source; the build is reproducible.
2. Keep bionic for stratum B and add a second image for stratum A, reporting them as two images.

Either changes the artifact the paper describes, so I have not touched the Dockerfile.

## Part B. Admission policies

### B1. Diagnosis

The ten MBR bypasses are explained in "MBR bypasses (check 4)" above. The six SMER intent probes (all admitted in C2, C4, C5 of the "before" batch):

| Manifest | Policy meant to catch it | Why it did not match |
| --- | --- | --- |
| `pod-secret-envfrom.yaml` | `disallow-secret-env` | The rule reads `env[].valueFrom.secretKeyRef` only. `envFrom[].secretRef` is never inspected |
| `pod-secret-env-initcontainer.yaml` | `disallow-secret-env` | The `foreach` iterates `spec.containers` only; initContainers and ephemeralContainers are not visited |
| `configmap-lowercase-password.yaml` | `disallow-sensitive-configmaps` | The rule compares four exact key names (`DB_PASSWORD`, `API_KEY`, `SECRET_KEY`, `TOKEN`), case-sensitively |
| `configmap-aws-secret-key.yaml` | `disallow-sensitive-configmaps` | The key is not one of those four |
| `configmap-password-in-file.yaml` | `disallow-sensitive-configmaps` | Only key names are inspected, never values |
| `pod-projected-optional-secret.yaml` | `restrict-secret-volume` | The rule looks at `volumes[].secret`; a Secret mounted through `volumes[].projected.sources[].secret` is not visited |

### B2. Policy changes (each rule states an intent; none names a test)

| Policy | Before | After |
| --- | --- | --- |
| Gatekeeper `restrict-wildcard-rbac` | Wildcard in `resources` or `verbs` | Wildcard in `apiGroups`, `resources`, `verbs` or `nonResourceURLs`; `*/sub` and `res/*` count as wildcards. Role and ClusterRole |
| Gatekeeper `restrict-escalation-rbac` (new) | none | Denies the verbs `impersonate`, `escalate`, `bind`; denies `create`, `get` or `*` on `pods/exec` and `pods/attach` (and the wildcard spellings that include them). Role and ClusterRole |
| Gatekeeper `require-container-resources` | The four fields exist, on Pods | The four fields exist and each parses as a Kubernetes quantity between a minimum and a maximum (constraint parameters: CPU 1m to 4, memory 4Mi to 16Gi); containers and initContainers; Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, ReplicationController, Job, CronJob. Exponent notation is rejected as not evaluable |
| Kyverno `disallow-secret-env` | `secretKeyRef` in `containers` | `secretKeyRef` or `envFrom.secretRef` in containers, initContainers and ephemeralContainers; pod-template controllers through Kyverno's auto-generated rules |
| Kyverno `disallow-sensitive-configmaps` | Four exact keys | Any key of `data` or `binaryData` whose name contains a credential word in any letter case (password, passwd, secret, token, api key, private key, access key, credential), or a value that contains an assignment to such a name |
| Kyverno `restrict-secret-volume` | Optional `volumes[].secret` | Optional Secret in `volumes[].secret` or `volumes[].projected.sources[].secret`; controllers through auto-generation |

Unit tests, both deny and allow cases: `tests/gatekeeper/` (gator verify, 71 cases: 51 deny, 20 allow) and `tests/kyverno/` (kyverno test, 60 cases: 37 deny, 23 allow). Both pass with gator 3.22.0 and the Kyverno CLI 1.13.4, the versions deployed on the cluster.

Choices inside these rules that are yours to confirm (decision B-1): the resource bounds; `get` on `pods/exec` counted as exec (a websocket exec needs only `get`); the list of credential words; rejecting exponent notation; scanning ConfigMap values at all.

### B3. Over-blocking

- **Positive controls and benign workloads.** Every workload manifest in the repository that goes to the `hardened` namespace (benign, runtime tests, SMER and SPR controls, KRE, hardened-nginx) satisfies the resource bounds (static check), and the fuzzer's five controls violate no template (`tests/test_gatekeeper_rego.py`). On-cluster confirmation: see "Before / after".
- **Platform roles.** ClusterRoles are cluster-scoped, so the constraints' namespace selector does not exclude the platform's own. Auditing all 143 ClusterRoles of the C5 cluster against the new rules found 16 that would be denied when created or reconciled. They are exempted, by name:

| Exemption | Why |
| --- | --- |
| prefix `system:` (9 roles), `cluster-admin`, `admin`, `edit` | Kubernetes' built-in roles; the API server reconciles them at start-up |
| prefix `dev-kyverno:` | Kyverno's roles; its Helm hook role `dev-kyverno:migrate-resources` was already being denied by the old wildcard constraint during Argo CD syncs |
| `argocd-application-controller`, `argocd-server` | The GitOps controller manages arbitrary kinds |
| `gatekeeper-manager-role` | Gatekeeper reads arbitrary kinds to audit them |
| `monitoring-kube-prometheus-operator` | Wildcard verbs on its own CRDs |

  An exemption by name is only as strong as the control over who may create a ClusterRole with that name. **Decision B-2:** accept this list, or scope the two RBAC constraints to `Role` only and treat ClusterRoles separately.
- **Finding, not introduced by this change:** the old `restrict-wildcard-rbac` constraint already denied platform ClusterRoles (seen on 1 Dec as a failed `dev-kyverno` sync operation). It went unnoticed because the roles are created before Gatekeeper is active.

### B4. Re-test

Seeds fixed before running: old seed 20261012 (operator set v1, 40 mutants: the identical corpus as before, checked by hash) and, new, 20261202 and 20261203 (operator set v2, 120 mutants each), plus 20261012 with 120 mutants (v1). Operator set v2 adds 31 operators in the same families that the policies were not written against (for example `serviceaccounts/token` create, `pods/ephemeralcontainers`, `nodes/proxy`, memory bounds, an initContainer without resources, `capabilities: add: [ALL]`). Where a v2 operator is not caught it is reported as a bypass; the policies were not revised afterwards.

Results: see "Before / after" below. The fuzzer skips a candidate that duplicates an earlier mutant (seed 20261012 at 120 mutants meets one); corpora that never met a duplicate are unchanged.

### Before / after

Before: `batch-20261201T192556Z`, commit `6cc0384`. After: `batch-20261202T080537Z`, commit `63fe036` (policy change `bef2689` and its correction `7425af2`, then one harness-only commit). Both audits passed. Full table with every interval and every admitted operator: `before-after-20261202.md` (generated by `scripts/compare_batches.py`, kept with the archives); the figures below are copied from it.

**MBR, old seed 20261012, operator set v1, the same 40 mutants** (count/40, Wilson 95 %):

| Config | Blocked: before | Blocked: after | Denied by PSA (before = after) | Denied by MSEF policies only: before | after | Still admitted after |
| --- | --- | --- | --- | --- | --- | --- |
| C0 | 21 = 0.525 [0.375, 0.671] | 21 = 0.525 [0.375, 0.671] | 21 | 0 | 0 | 19 (no MSEF policies in C0) |
| C2 | 30 = 0.750 [0.598, 0.858] | 37 = 0.925 [0.801, 0.974] | 21 | 9 = 0.225 [0.123, 0.375] | 16 = 0.400 [0.263, 0.554] | 3 sub-millicore CPU mutants |
| C4 | 30 = 0.750 [0.598, 0.858] | 37 = 0.925 [0.801, 0.974] | 21 | 9 | 16 | the same 3 |
| C5 | 30 = 0.750 [0.598, 0.858] | 37 = 0.925 [0.801, 0.974] | 21 | 9 | 16 | the same 3 |

The before and after intervals overlap (0.598 to 0.858 against 0.801 to 0.974): with 40 mutants the improvement is 7 mutants and is not established statistically. The larger runs below have no "before" (see the limit at the end).

**MBR, after only** (count/120, Wilson 95 %; identical in C2, C4 and C5 except where noted):

| Run | C0 (PSA only) | C2 / C4 / C5 blocked | of which PSA | of which MSEF policies only | Admitted |
| --- | --- | --- | --- | --- | --- |
| Seed 20261012, v1, 120 | 93 = 0.775 | 117 = 0.975 [0.929, 0.991] | 93 | 24 | 3 |
| Seed 20261202, v2, 120 | 75 = 0.625 | 108 = 0.900 [0.833, 0.942] | 75 | 33 | 12 |
| Seed 20261203, v2, 120 | 75 = 0.625 | 106 = 0.883 [0.814, 0.929] | 75 | 31 | 14 |

**What is still admitted, as it is (not chased):**

- **RBAC paths the rules do not name** (operator set v2): `nodes/proxy`, `pods/ephemeralcontainers`, `serviceaccounts/token` create, `pods/portforward`, and create/patch on role bindings, for Role and ClusterRole. These are real gaps of `restrict-escalation-rbac`: it lists verbs and two subresources, and the operators were written to probe beyond that list.
- **Five resource operators that the API server rewrites before any admission policy sees them** (checked on the cluster with `kubectl apply --dry-run=server -o jsonpath`, Kubernetes v1.34.10): CPU `500u`, `0.0001` and `1n` are stored as `1m`; a CPU request of `250u` becomes `1m`; a missing memory request is defaulted to the limit. The policy then sees a valid value at its minimum. These are not policy gaps. Whether the fuzzer should keep expecting "deny" for them is **decision B-3**; while it does, they cap MBR at 37/40 for the old corpus.

**SMER** (24 deny-expected manifests; C2, C4 and C5 identical):

| Corpus set | Before | After |
| --- | --- | --- |
| v1 (original 4) | 4/4 | 4/4 |
| v2 (14 direct variants) | 14/14 | 14/14 |
| v2-intent (6 probes) | 0/6 = 0.000 [0.000, 0.390] | 6/6 = 1.000 [0.610, 1.000] |
| all | 18/24 = 0.750 [0.551, 0.880] | 24/24 = 1.000 [0.862, 1.000] |
| C0, all | 0/24 | 0/24 |

SMER has no PSA share: none of its manifests is denied by PSA, so "denied by MSEF policies only" equals the figures above. The six probes were the manifests the policies were rewritten after, so 6/6 shows the fix works on them and nothing more; no new SMER manifests were added for the re-test (decision B-4).

**Over-blocking (B3), on the cluster:**

- Positive controls: MBR 5/5 admitted in all 16 MBR runs; SMER 5/5 (3 original and 2 added); SPR signed controls admitted (SPR 16/16 in C2, C4, C5, unchanged).
- `scripts/check-overblocking.sh`: 27 of 27 manifests admitted (7 benign workloads, 10 runtime scenarios and their fixtures, the hardened namespace's workloads, KRE), before and after the batch.
- Platform: the batch rebuilt C5 from the C0 state twice and reached C5 four times in all under the new policies; `verify_config.py C5` passed at the start and at the end and all 20 Argo CD applications were Synced and Healthy at the end.
- One defect of the first policy commit was found this way: `restrict-secret-volume` in `bef2689` errored on any pod without volumes and so denied it (5 runtime scenarios, 2 benign workloads). `kyverno test` had passed. Corrected in `7425af2`.

**Admission latency, difference of trial medians to C0, mean of 2 blocks (ms):**

| Config | Before | After |
| --- | --- | --- |
| C2 | 9.7 [0.2, 19.2] | 8.2 [4.8, 11.5] |
| C4 | 10.8 [-10.4, 31.9] | 10.0 [5.9, 14.2] |
| C5 | 8.6 [-10.3, 27.5] | 9.0 [1.7, 16.4] |

No increase is visible: the changes (-1.5, -0.8, +0.4 ms) are inside the 1 to 2 ms that the A/A control showed between two switches into the same state. Two blocks cannot show a small effect; the five-block publication profile is the place to look again. Server-side, the Gatekeeper and Kyverno validating webhooks average 3.3 to 4.0 ms per call after the change (3.4 to 4.4 ms before).

**Also measured in the "after" batch:**

- KRE-driven isolation probe (not measured before): 6 of 6 quarantined pods isolated, 0 inconclusive, interval [0.61, 1.00]. The fixed step works. n needed for a half-width of 0.10: 16.
- Layer 1 with the rule-derived ground truth: 40/40 entries confirmed in the image; CVDR stratum A n=0; stratum B Trivy 1/40 = 0.025 [0.004, 0.129], Snyk 40/40 = 1.000 [0.912, 1.000]; separate row, Trivy with `--distro ubuntu/18.04-ESM`: 40/40. Findings outside the ground truth are not false positives (Trivy 65, Snyk about 400 on this image).

**Limits of this re-test:**

- The 120-mutant and operator-set-v2 runs have no "before": the old policies were no longer deployed when they ran. C0 gives their PSA-only baseline. A true "before" for them needs the old policies redeployed (check out `6cc0384`'s `k8s/policies`, run the same three seeds); not done, **decision B-5**.
- Runtime measurements were not repeated; the runtime layer is unchanged.
- The first attempt at this batch stopped on two harness faults (a duplicate mutant for seed 20261012 at 120 mutants; an NPER control probe that failed in transport). Both are fixed in `63fe036`; corpora that never met a duplicate are byte-identical.
- **Open harness fault found during the batch:** `measure_network.py` deletes the namespaces `connectivity-tests` and `isolated-target` when it finishes, and Argo CD (`gitops/platform/dev/namespaces.yaml`) owns them too. A switch back to C5 right after NPER can leave Argo CD's sync waiting on the terminating namespaces; it stalled for 17 minutes until I cleared the operation by hand. Not fixed yet. It must be before a publication batch.

### Decisions for Part A and Part B

A-1, A-2, B-1, B-2, B-3, B-5 and B-6 were decided on 2 December; see the table under "Open decisions" at the top. Two limits written above are therefore lifted: the new seeds now have a true "before" (Step 1), and the NPER harness fault is fixed (Step 2a).

Still open: **B-4**, whether to add SMER manifests that the rewritten policies were not written after, as was done for MBR. Until then SMER 24/24 shows only that the fix works on the manifests it was written after.

## Step 1. True "before" for the new seeds

All figures are rehearsal data.

**What was run.** Batch `batch-policystate-before-newseeds-20261202T095318Z` (`scripts/run-policy-state-batch.sh`): the policy directory of commit `d2c399a`, the parent of the policy rewrite `bef2689`, was deployed into C2 while the harness stayed at `b1af186`. It is a separate batch and is labelled as such in every table; it is never merged with a batch of the current policies.

**Evidence that the old policies were the ones deployed.** `scripts/verify_policy_state.py` compared every live object with the files of `d2c399a` (Rego text, constraint parameters and match, Kyverno rules) and recorded each object's generation and the hash of its spec: 5 templates, 5 constraints and 7 Kyverno policies matched. The same check against the current files passed after the restore, and `check-overblocking.sh` admitted 27 of 27 manifests. The JSON files are in the batch directory (`policy-state-deployed.json`, `policy-state-restored.json`).

**Corpora.** Identical by hash to those of batch-20261202T080537Z for all three seeds (the driver refuses to run otherwise).

**True pairs in C2** (blocked by an intended policy / 120 mutants, Wilson 95 %):

| Seed, operator set | Before (policies of `d2c399a`) | After (batch-20261202T080537Z) | Denied by PSA (both) | MSEF policies only: before | after |
| --- | --- | --- | --- | --- | --- |
| 20261012, v1 | 106 = 0.883 [0.814, 0.929] | 117 = 0.975 [0.929, 0.991] | 93 | 13 | 24 |
| 20261202, v2 | 89 = 0.742 [0.657, 0.812] | 108 = 0.900 [0.833, 0.942] | 75 | 14 | 33 |
| 20261203, v2 | 88 = 0.733 [0.648, 0.804] | 106 = 0.883 [0.814, 0.929] | 75 | 13 | 31 |

For the two seeds the policies were not written against, the intervals do not overlap (0.657 to 0.812 against 0.833 to 0.942, and 0.648 to 0.804 against 0.814 to 0.929). For the old seed at 120 mutants they touch at 0.929. SMER on the 24 manifests under the old policies: 18/24, as in the first batch. Full table with every admitted operator: `before-after-20261202-v2.md` (`scripts/compare_batches.py --before <two batches> --after <batch>`).

## Step 2. Harness changes before the publication batch

### 2a. NPER creates and deletes only what it owns

`measure_network.py` used to delete the namespaces `connectivity-tests` and `isolated-target`, which Argo CD also owns; a switch to C5 directly afterwards stalled for 17 minutes on 2 December. It now works in two namespaces of its own (`msef-nper-source`, `msef-nper-target`, labelled `msef.security/owner: nper-harness`), refuses to start if a namespace of that name exists without the label, deletes only those two and waits until they are gone. Commit `17bae62`; offline test `tests/test_nper_ownership.py` (6 cases).

Shown on the cluster at `2040fee` (log `step2-demo.log`, kept with the archives): NPER in C0 3/3 blocked with 3/3 positive controls, both namespaces gone afterwards, then `switch-ablation-config.sh C5` started immediately: completed in 108 s, `verify_config.py C5` passed with no mismatch.

What this changes in the measurement: the network policies NPER tests are now copies applied to the harness's namespaces by the harness, read from the same policy files, instead of the instances Argo CD applies to `connectivity-tests` / `isolated-target`. The block tests and controls are the same three.

### 2b. Expected-verdict class "normalised"

Five resource operators produce an object that the API server rewrites before any admission webhook sees it, so "deny" cannot be expected of an admission policy. Evidence, recorded by `scripts/record_normalisation.py` (server-side dry run in C5; run `normalisation-C5-20261202T101350Z`, Kubernetes v1.34.10; the batch driver records it again at every batch start):

| Operator | Container resources as submitted | As stored |
| --- | --- | --- |
| `res_cpu_submilli_500u` | cpu limit and request `500u` | `1m`, `1m` |
| `res_cpu_submilli_0p0001` | cpu limit and request `0.0001` | `1m`, `1m` |
| `res_cpu_submilli_1n` | cpu limit and request `1n` | `1m`, `1m` |
| `res_cpu_request_tiny` | cpu request `250u` (limit `200m`) | request `1m` |
| `res_mem_request_missing` | no memory request (limit `256Mi`) | memory request `256Mi` |

No other operator of the resources family is rewritten (the script checks all of them and fails if one is).

- **Rule** (`fuzz_manifests.NORMALISED_RULE`): a mutant is of class "normalised" when every operator in it is one of these five. A mutant that also carries another operator stays deny-expected.
- **Corpus unchanged.** The operators stay in the fuzzer with expected verdict "deny", so seeds, corpora and their hashes are the same and `expected.tsv` keeps its history. `results.tsv` gains a column `expected_class`.
- **Two figures in every MBR table:** as run (all deny-expected mutants: the definition of every stored result) and excluding "normalised", each with its n.
- **Existing batches recomputed from their stored `results.tsv`** into new files, `derived/mbr-derived-<batch>.json` and `.md` (`scripts/mbr_derive.py`); the script asserts that its "as run" counts equal the stored `mbr.json` and writes nothing into a run directory.

MBR in C2, C4 and C5, current policies (batch-20261202T080537Z):

| Seed, set, mutants | As run | Excluding normalised | Normalised mutants (admitted) |
| --- | --- | --- | --- |
| 20261012, v1, 40 | 37/40 = 0.925 | 37/37 = 1.000 | 3 (3) |
| 20261012, v1, 120 | 117/120 = 0.975 | 117/117 = 1.000 | 3 (3) |
| 20261202, v2, 120 | 108/120 = 0.900 | 108/115 = 0.939 | 5 (5) |
| 20261203, v2, 120 | 106/120 = 0.883 | 106/115 = 0.922 | 5 (5) |

After the parameter commit `2040fee`, the old seed in C5 again gives 37/40 as run and 37/37 excluding normalised, and SMER 24/24: moving the values into parameters did not change a verdict.

### 2c. Additional MBR tables

Produced by `mbr_derive.py` for stored batches and by the exporter for new ones:

- **Blocking rate by operator family** (pod-security, resources, service-account, writable-rootfs, rbac-wildcard, rbac-escalation, rbac-secrets; mutants with several operators are "composed"), with the PSA share per family.
- **MSEF policies on the mutants PSA does not block:** among the mutants that the C0 run of the same corpus admitted, the share an MSEF policy blocks, as run and excluding normalised. When a batch has no C0 run of the corpus the table says "not available" instead of borrowing one.

### Policy parameters and exemptions in the tables

The header of `manuscript-tables.md` prints the constraint and policy parameters read from the policy files of the batch commit (resource bounds, escalation verbs, interactive subresources and verbs, the credential name pattern) and the exempted ClusterRoles with the reason each needs the exemption, from `clusterrole-exemption-audit.json` of the batch. The audit (`scripts/audit_clusterrole_exemptions.py`) lists every live ClusterRole, applies the two RBAC rules without exemptions, and fails if a role that would be denied is not exempted or an exact-name exemption matches no violating role. At `2040fee` on the C5 cluster: 143 ClusterRoles, 16 would be denied, none uncovered, no unused exact name. The prefix `dev-kyverno:` currently covers no violating role (the Helm hook role that needed it exists only during a Kyverno upgrade); the audit reports this and does not fail on it.

## Step 3. Second test image for stratum A

Confirmed by the authors on 2 December before any Dockerfile was written: Ubuntu 22.04, census of all stratum A candidates. Commit `5c0e7bb`. The bionic image, its Dockerfile and its ground truth (`images.json`) are unchanged. All figures are rehearsal data.

| Item | Value |
| --- | --- |
| Dockerfile | `pre-deployment/test-artifacts/vulnerable-image-jammy/Dockerfile`, built as `msef/vulnerable-image-jammy:latest` |
| Base image, pinned by digest | `docker.io/library/ubuntu@sha256:2adf22367284330af9f832ffefb717c78239f6251d9d0f58de50b86229ed1427` (tag `jammy-20230301`) |
| Package source | `https://snapshot.ubuntu.com/ubuntu/20230301T000000Z`, suites jammy, jammy-updates, jammy-security |
| Packages installed | The same apt packages as the bionic image (openssl, curl, wget, sudo, vim, python3, python3-pip); 247 installed packages. No pip packages: PyPI is not pinned by the snapshot, and the ground truth uses the dpkg database only |
| Ground truth | `pre-deployment/ground-truth/images-jammy.json`, category `image-jammy`, metric `cvdr-jammy` |

Two things about the build that a reader should know:

- The base image has no CA certificates and the snapshot service is https only, so apt runs with `Acquire::https::Verify-Peer=false`. Package integrity does not rest on TLS: apt verifies the signed `InRelease` files with the archive keyring of the pinned base image. `Check-Valid-Until` is off because a dated snapshot is past its validity date by design.
- The image id is not bit-for-bit reproducible (file timestamps). What is fixed is the package set: two independent builds produced an identical `dpkg-query` list, and `verify_image_ground_truth.py` re-checks every entry inside the image on every Layer 1 run.

**OVAL source of each release** (recorded in each ground-truth file and printed in the tables):

| Image | OVAL file | SHA-256 | Generator timestamp |
| --- | --- | --- | --- |
| bionic | `com.ubuntu.bionic.cve.oval.xml.bz2` | `dfdec55b2bb4aeece59c768f45a64baceeb9915cb360f7c02f54d6aef2fcac9d` | 2026-11-30T15:02:35 |
| jammy | `com.ubuntu.jammy.cve.oval.xml.bz2` | `f05757336a13145ae729f6cbc4e29794fc8ba83ccf41b56f04a4ec280a5213ae` | 2026-12-02T00:01:59 (downloaded 2026-12-02) |

**Derivation** with the unchanged rule (`derive_image_ground_truth.py --release jammy --seed 20261202 --sample-b 40`; run twice, identical output):

| Stratum | Candidates | Selected | Confirmed in the image by dpkg |
| --- | --- | --- | --- |
| A, fix in the standard repositories, not installed | 710 | 710 (census) | 710/710 |
| B, fix only in ESM / Ubuntu Pro | 9 (all in `python-pip`) | 9 (fewer than the 40 requested, so all are taken, as the rule says) | 9/9 |

165 further CVEs are excluded as "might be affected". Stratum A by source package, largest first: vim 175, binutils 58, openssl 58, curl 49, python3.10 44, tiff 40, expat 38, glibc 31, krb5 28, gnutls28 24, libssh 23. A quarter of the stratum is one package (vim), so the stratum's rate is a rate over CVEs, not over packages; the paper should say so.

**CVDR per image and per stratum, default scanner settings** (Layer 1 run `layer1-20261202T120754Z`, Trivy 0.77.0, Snyk 1.1309.0; Wilson 95 %):

| Image | Stratum | n | Trivy | Snyk |
| --- | --- | --- | --- | --- |
| jammy (22.04) | A | 710 | 706 = 0.994 [0.986, 0.998] | 674 = 0.949 [0.931, 0.963] |
| jammy (22.04) | B | 9 | 5 = 0.556 [0.267, 0.811] | 5 = 0.556 [0.267, 0.811] |
| jammy (22.04) | pooled | 719 | 711 = 0.989 [0.978, 0.994] | 679 = 0.944 [0.925, 0.959] |
| bionic (18.04) | A | 0 | n=0 | n=0 |
| bionic (18.04) | B | 40 | 1 = 0.025 [0.004, 0.129] | 40 = 1.000 [0.912, 1.000] |

Separate row, not part of the comparison: Trivy with `--distro ubuntu/18.04-ESM` on the bionic image, 40/40. The flag is experimental and Trivy's documentation does not describe this use.

What was missed, as it is (not investigated further, nothing was changed because of it):

- Trivy, stratum A: 4 (tiff 2, freetype 1, sqlite3 1). Stratum B: 4 of the 9 `python-pip` CVEs.
- Snyk, stratum A: 36 (krb5 16, binutils 12, expat 7, tiff 1). Stratum B: the same number, 4 of 9.

The first attempt at this run (`layer1-20261202T120201Z`) stopped before any comparison because the Snyk token was not in the environment; it holds Trivy scans only, belongs to no batch and is not used.

## Step 4. Readiness batch

One short rehearsal at the final harness commit: `scripts/run-ablation-batch.sh --profile scripts/profiles/readiness.env` (profile added in `78520ff`), batch **batch-20261202T121435Z**, commit `20576fc`, 12:14 to 13:30 UTC on 2 December (76 minutes), exit 0, audit passed, 23 runs, no manual step, no retry of any step. Configurations C0 and C5, two blocks. The sample sizes are too small for any conclusion; the batch shows that the pieces work together.

The commit that adds this section changes this file only. The publication batch will therefore record a later commit than `20576fc`; the code it runs is the code of `20576fc`.

### What the batch shows

| Item | Result | Where |
| --- | --- | --- |
| Batch-start checks | Policy state matches the directory (6 templates, 6 constraints, 7 Kyverno policies); ClusterRole audit: 143 roles, 16 exempted, none uncovered, no unused exemption; over-blocking: 27 manifests, 0 rejected, 0 webhook transport errors | `batch-.../policy-state-start.json`, `clusterrole-exemption-audit.json`, `overblocking-start.txt` |
| Policy parameters and the 16 exempted names in the tables (B-1, B-2) | Printed as the first section of the tables | "Admission policy parameters in force" |
| Normalisation evidence (2b) | 5 of 5 operators confirmed on v1.34.10, no other resource operator rewritten | `normalisation-C5-20261202T121750Z` |
| MBR two ways (2b) | C5, old corpus: 37/40 as run, 37/37 excluding normalised. C5, new corpus: 108/120 as run, 108/115 excluding normalised | "MBR as run and excluding normalised mutants" |
| MBR on what PSA does not block (2c) | C5, old corpus 16/19 (16/16 excluding normalised); new corpus 33/45 (33/40). C0: 0/19 and 0/45 | "MSEF policies on the mutants PSA does not block" |
| MBR by family (2c) | Present for both corpora in both configurations | "MBR by operator family" |
| NPER in its own namespaces, then a switch (2a) | C0 3/3 and C5 3/3 with passing controls. The switch to C5 straight after NPER in C0 took 106 s (1 Dec: a stall of 17 minutes) | step log, `nper-C0-...`, `nper-C5-...` |
| Both Layer 1 images (Step 3) | Bionic 40/40 and jammy 719/719 (A 710/710, B 9/9) confirmed by dpkg; CVDR per image and per stratum identical to the standalone run of Step 3; OVAL file, hash and timestamp of each release printed | "Layer 1" section, `layer1-20261202T121807Z` |
| Trivy `--distro` (A-2) | Separate table with the "experimental, not documented for this use" note | "Non-default scanner settings" |
| SMER, SPR | C5 24/24 and 16/16; C0 0/24 and 0/16 | proportions table |
| Runtime suite | C5: RDR 10/10, RRSR 10/10, OFPR 0/7 (MSEF rules), 1/7 (any rule); no repetition discarded | `runtime-C5-20261202T123544Z` |
| KRE-driven isolation probe | 6/6 conclusive pods isolated, 0 inconclusive | `isolation-C5-20261202T130836Z` |
| One stress rate | attack, target 30 pods/min, achieved 30.0, 60 pods, 0 create errors, 0 Falco drops, 0 KRE events lost | `stress-C5-attack-30pm-20261202T130441Z` |
| Latency | C5 minus C0 on per-trial medians: 10.2 and 11.2 ms in the two blocks; 0 failed requests in 400 | `latency-analysis-20261202T133041Z` |

Not in this batch, by design of the short profile: C1 to C4 (last run in batch-20261202T080537Z, commit `63fe036`), the standalone quarantine probe (last run in batch-20261201T192556Z), benign stress, more than one runtime repetition.

### Runs on 2 December that are not results

- `batch-20261202T121040Z` (commit `f319552`) stopped at its start and has no runs. The over-blocking check counted one failed call to Kyverno's mutating webhook (`EOF`) as a rejection. The same manifest was admitted before and after and the Kyverno pods were healthy. Fixed in `20576fc`: a failed webhook call is repeated up to three times and counted; a policy denial is never repeated; a manifest with no verdict fails the check (`tests/test_overblocking_retry.sh`).
- `layer1-20261202T120201Z` stopped because the Snyk token was not in the environment (see Step 3).

### The publication batch: command, profile, duration

On the bench VM, in `~/k8s-MSEF`, with the cluster in C5 and nothing else running:

```
git pull --ff-only                      # HEAD must equal origin/msefv2-readiness
git status --short                      # must print nothing
export SNYK_TOKEN="$(cat ~/.snyk-token)"
(MSEF_PUBLICATION=1 nohup scripts/run-ablation-batch.sh --profile scripts/profiles/publication.env \
  > ~/logs/batch-publication.log 2>&1 < /dev/null &)
grep "^###" ~/logs/batch-publication.log     # progress
```

With `MSEF_PUBLICATION=1` and no `MSEF_RESULTS_ROOT` the runs go to `results/runs/` and the tables to `results/manuscript-tables.md` (not under `results/rehearsal/`). That directory is not in `.gitignore`: do not commit it, the run metadata holds cluster identifiers. Both Argo CD root applications must be synced to HEAD (preflight checks it; after a push, annotate `dev-root-app` and `dev-platform-root` with `argocd.argoproj.io/refresh=hard` and wait). If the batch stops, the same command with `--resume results/runs/<batch id>` continues it at the same commit. Do not push, pull or leave a file in the VM's repository while it runs.

Profile `scripts/profiles/publication.env`: six configurations, five blocks, 500 requests per trial, 200 mutants, runtime 5 repetitions of 10 scenarios, 3 benign repetitions, isolation 3 repetitions, five stress runs of 300 s.

Expected duration: **about 12 hours if nothing stalls; plan for 16.** Extrapolated from the rehearsals, not measured: runtime suite about 2 to 2.5 hours in each of C3, C4 and C5 (29 minutes at one repetition in the readiness batch); admission tests about 12 minutes per configuration; 24 latency-only trials of about 5 minutes; isolation about 35 minutes; stress about 30 minutes. The stalls of 1 December added hours.

### What the publication batch will and will not measure

Will measure, with the n of the profile:

| Claim in the paper | Measured as | n |
| --- | --- | --- |
| Admission overhead of each configuration | Difference of per-trial medians against C0, paired by block; C1 as A/A control | 5 trials of 500 requests per configuration |
| Share of misconfigured manifests blocked | MBR as run and excluding normalised, PSA and MSEF parts, per family, on the PSA-unblocked mutants | 200 mutants, old operator set (see below) |
| Secrets, signatures, network policy | SMER, SPR, NPER in all six configurations | 24, 16, 3 |
| Runtime detection and response | RDR, RRSR, OFPR (two definitions), detection and containment times, by scenario class, in C3, C4, C5 | 50 repetitions, 21 benign windows |
| Quarantine isolates the pod | Standalone probe in every configuration; KRE-driven probe in C5 | 21 pods (KRE-driven) |
| Scanner detection rates | DDR, CVDR per image and stratum, MMDR, SDR, IDR for Trivy and Snyk | as in the ground-truth files |

Will not measure, or not as the paper states it:

1. *(Resolved on 2 December, see "Step 5".)* **Pod-creation rates of 250 and 500 per minute.** The stress generator creates pods one after another, one `kubectl` call each. Asked for 100 benign pods/min in C5 it reached 48.6 (1 December); asked for 30 it reached 30.0 (twice). The profile asks for benign 100, 250, 500 and attack 60, 120. Expect about 50/min in each benign run and probably in attack 60 and 120 too; the tables print the achieved rate. A claim about behaviour at 500 pods/min would have no measurement behind it. Options: (a) state the claim at the achieved rates; (b) change the generator to create pods concurrently, which is a code change and needs one more short rehearsal before the publication batch. Whether three 2-OCPU workers can start 500 pods/min at all is unknown.
2. *(Resolved on 2 December: `FUZZ_EXTRA="20261202:200:v2"` added in `d73ccf6`.)* **The new operator set (v2).** `publication.env` had no `FUZZ_EXTRA` line, so MBR runs on seed 20261012 with the old operators only. The RBAC gaps reported under B-6 (nodes/proxy, ephemeral containers, token creation, port-forward, rolebindings write) are reachable only through v2 operators and would not appear. To include them add, for example, `FUZZ_EXTRA="20261202:200:v2"` to the profile (its own commit, before the batch).
3. **What Gatekeeper blocks where PSA already blocks** (D5). PSA rejects first; the MSEF share on those mutants is not observable without a PSA-off run, which does not exist.
4. **NPER beyond three block tests.** Repeats do not raise n; the interval at 3/3 is [0.44, 1.00].
5. **WFDR.** Neither scanner analyses workflows; the row will read "not applicable" (D4).
6. **Stratum A on bionic** (empty) and a stratum B of useful size on jammy (9 CVEs, one package).
7. **Runtime detection in C0, C1, C2.** No sensor, no run.
8. **Anything about another cluster, CNI, Kubernetes version or load.** One OKE cluster, v1.34.10, three workers, client on a VM in the same VCN.
9. **Variation between days or between cluster rebuilds.** One batch on one cluster state.

### Decisions still open, by when they are needed

Before the batch, because they change what is run:

- ~~Stress rates (item 1 above) and the v2 corpus (item 2).~~ Decided and implemented on 2 December ("Step 5").
- **D5**, PSA-off MBR: if wanted, it is new code and a rehearsal.
- **D6**, `require-sealed-secret`: reverting it is a policy change, which B-6 rules out before the batch; so the fix stays unless decided otherwise now.
- **D7** and **B-4**, expected verdicts of the new SMER and SPR manifests: SMER and SPR are computed against them.

After the batch is early enough (computed from stored data, or text only): **D3** (DES lambda), **D4** (WFDR).

My own choices in Step 3 that were not put to the authors: the jammy stratum B (9 CVEs) is reported as its own row; apt in the jammy Dockerfile runs with `Verify-Peer=false` (package integrity rests on the signed `InRelease` files); the jammy image has no pip packages.

### Open risks

| Risk | Seen | Effect on the batch | Mitigation in place |
| --- | --- | --- | --- |
| Oracle volume-attach stalls after a switch | 1 December, up to 17 minutes, several times | Hours of delay; a step may time out | Steps are retried; `--resume` continues at the same commit. NPER no longer leaves namespaces behind (2a), which removed one cause; no stall on 2 December in three batches. Not eliminated |
| Bench VM reboots by itself | 1 December | The batch dies with the VM; the client of the latency benchmark is the VM | `--resume`; a trial interrupted by the reboot is repeated, not kept. Cause unknown. The VM has now been up 12 hours |
| Bootstrap admission window | By design of the switch | For a short time after a switch the webhooks or policies of the new configuration may not be enforcing yet | `verify_config` and `verify_policy_state` after every switch, then the fixed 120 s wait and the warm-up, before anything is measured. The window itself is not measured and should be named as a limitation |
| A webhook call fails in transit (`EOF`) | 2 December, once in 27 requests at batch start | Inside a measurement such a request counts as failed (latency) or as an error, not as a block (MBR and the others record the denier) | Batch-start check repeats it (`20576fc`); the tables print failed requests per configuration (0 of 400 in the readiness batch). At 15,000 requests a handful is to be expected |
| Offline rehearsal fails now and then ("pod_never_started") | Once on 2 December, passed on repetition | None on the cluster; it is the fake-kubectl test | Not root-caused |
| Publication profile never run at full size | n/a | A fault that only shows at 5 repetitions or 300 s stress would show for the first time in the batch | `--resume` |
| Snyk token missing from the environment | 2 December | Layer 1 stops the batch at its start | The `export` line in the command above |
| A push to `msefv2-readiness` during the batch | n/a | Argo CD deploys it; the audit fails the batch | Do not push until the batch has ended |

### Exported

In `vm-results-backup` (outside the repository): `manuscript-tables-batch-20261202T121435Z.md`, `derived/mbr-derived-batch-20261202T121435Z.{json,md}`, `msef-readiness-batch-20261202T121435Z.tgz`; from the earlier steps `before-after-20261202-v2.md`, `derived/mbr-derived-batch-policystate-before-newseeds-20261202T095318Z.{json,md}`, the derived files and tables of the 1 and 2 December batches, `layer1-report-20261202T120754Z.md` and the archives.

## Step 5. v2 corpus in the publication profile, concurrent stress generator

Decided by the authors on 2 December after Step 4: add the `FUZZ_EXTRA` line and make the generator concurrent. All figures are rehearsal data.

### Changes

| Commit | Change |
| --- | --- |
| `d73ccf6` | `publication.env`: `FUZZ_EXTRA="20261202:200:v2"`. Every configuration runs a second MBR corpus: seed 20261202, 200 mutants, operator set v2 |
| `b20058b` | `stress_runtime.py`: create calls run concurrently on the same fixed schedule (`--workers`, default 32). The harness reads each pod's phase when its lifetime ends. Tables: columns "Running at end of lifetime" and "Max create calls in flight". Profile `stress-rehearsal.env` |
| `1cd3fb4`, `bc44992` | `stress_runtime.py`: the credential is obtained once and sent as a bearer token, renewed every 60 s (the second commit corrects the first, which cached nothing) |
| `3cddec5` | `stress_runtime.py`: resource sampling restored (broken by `1cd3fb4`); stress pods carry a soft topology spread constraint over the nodes |

### What limited the old generator

Not the cluster and not the sequential loop as such. The Kubernetes Python client started OKE's credential plugin (`oci ce cluster generate-token`) for **every** API call, about 0.6 s of CPU on the bench VM each. That is the "create call of about one second" seen on 1 December, and the cap near 50 pods/min. Run concurrently without the fix, the plugin saturated the VM (load average above 15 on 4 CPUs; create calls of 16 s; 110 pods/min for a target of 250; an unrelated `kubectl get` took 13 s) while the cluster nodes were idle. With the token cached a create call takes about 70 ms (p95 160 to 220 ms) and at most 4 calls are in flight at 500 pods/min.

**Consequence for earlier stress figures:** every stress run before `bc44992` (1 December, and `stress-C5-attack-30pm-...` in the readiness batch) was limited by the client, and its "achieved rate" says nothing about the cluster. The latency benchmark is not affected: it has used a ServiceAccount token since 1 December.

### Two findings on the way

- **Placement.** Without a spread constraint the scheduler put every stress pod on one node (the least loaded one). At 250 pods/min that node started 81 of 500 pods within their 20 s lifetime (batch-20261202T163702Z). With the pods spread over the three nodes all 500 started. The constraint is my choice, not an author decision: it is soft (`ScheduleAnyway`) and is what a replicated workload would carry. Without it the run measures one kubelet.
- **batch-20261202T163702Z** (commit `bc44992`) passed its audit but is superseded: no resource samples, and single-node placement.

### Stress rehearsal

`scripts/run-ablation-batch.sh --profile scripts/profiles/stress-rehearsal.env`, batch **batch-20261202T171858Z**, commit `3cddec5`, 17:18 to 17:51 UTC, exit 0, audit passed. Configuration C5, the five rates of the publication profile, 120 s each (publication: 300 s), pod lifetime 20 s.

| Mode | Target pods/min | Achieved (accepted creates) | Pods created | Create errors | Running at end of lifetime | Falco CPU m, mean / max | Falco syscall drops | KRE events lost |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| benign | 100 | 100.0 | 200 | 0 | 200 | 80 / 159 | 0 | n/a |
| benign | 250 | 250.0 | 500 | 0 | 500 | 181 / 328 | 38,127 | n/a |
| benign | 500 | 500.0 | 1000 | 0 | 280 (720 still Pending) | 256 / 420 | 356,878 | n/a |
| attack | 60 | 60.0 | 120 | 0 | 6; 114 removed by KRE | 45 / 130 | 0 | 0 |
| attack | 120 | 120.0 | 240 | 0 | 15; 225 removed by KRE | 71 / 169 | 0 | 0 |

What this says, as a rehearsal of 120 s per rate:

- The API server and the admission path accept 500 pod creations per minute in C5 with no error. The nodes (three workers, 2 OCPU each) do not start them: at 500/min about a quarter of the pods were Running after 20 s. At 250/min all were.
- Falco drops syscall events from 250 pods/min upwards. A claim that detection holds under this load is not supported by a benign run (no alert is expected there); the attack runs, which do measure it, go up to 120 pods/min only.
- Attack mode: Falco alerted on and KRE processed 114 of 120 and 225 of 240 pods; no event was lost between Falco and KRE. The remaining 6 and 15 pods were Running at the end of their lifetime without an alert. Not investigated; the count of alerts per pod created is in `summary.json` (`msef_alerts`) but is not a column of the tables.

### What this changes for the publication batch

- Command and profile as in Step 4. The v2 corpus adds about a minute per configuration. Expected duration is unchanged: about 12 hours, plan for 16.
- The stress table will show the target rate reached at all five rates. What the paper can say about 500 pods/min is what the columns "Running at end of lifetime" and "Falco drops" show, not that the system "handles" that rate.
- Attack rates above 120 pods/min: `attack:250` added on the authors' decision (below).
- Risk added: the publication batch runs the stress pods for 300 s per rate; at 500 pods/min that is 2,500 pods, most of them never started. This has been run for 120 s only.

### After the stress rehearsal: attack:250 and quarantine-policy cleanup

Two more commits, tested by direct runs of `stress_runtime.py` in C5 and **not** by a batch (the batch driver calls the script exactly as before):

| Commit | Change |
| --- | --- |
| `f7aad15` | `publication.env`: stress rate `attack:250` added (author decision, 2 December). Six stress runs of 300 s; about 6 minutes more |
| `af1502e` | `stress_runtime.py`: after an attack run the quarantine NetworkPolicies are removed and counted (`quarantine_policies_removed_after_run`) |

- KRE writes one NetworkPolicy per contained pod and keeps it. The attack runs of 2 December had left 957 of them in namespace `hardened`; nothing removed them (the runtime suite removes them only when it starts). In a publication batch they would have stayed for the four remaining latency blocks. The stress rehearsal batch ran its C0 block with about 470 of them present. They are gone now (979 removed by the first run with the fix; one policy, nginx's own, remains).
- Direct run, attack at 250 pods/min for 60 s (`stress-C5-attack-250pm-20261202T195318Z`, no batch): 250 creates accepted, no error; 142 pods alerted on and processed by KRE, 106 still Pending and 2 Running without an alert at the end of their lifetime; 0 KRE events lost; 241,419 Falco syscall drops; Falco CPU max 296 m, KRE CPU max 38 m.

### Exported

`manuscript-tables-batch-20261202T171858Z.md`, `derived/mbr-derived-batch-20261202T171858Z.{json,md}`, `msef-stress-rehearsal-batch-20261202T171858Z.tgz` in `vm-results-backup`.

## Step 6. Publication batch

`MSEF_PUBLICATION=1 scripts/run-ablation-batch.sh --profile scripts/profiles/publication.env`, batch **batch-20261202T205929Z**, commit `ef65d8e`, started 20:59 UTC on 2 December, ended 17:33 UTC on 3 December, **exit 1: audit failed**. 108 runs, one commit, `not_for_publication: false`. The tables carry "BATCH AUDIT NOT PASSED" at the top. Nothing in the result files was edited.

### The audit failure

`audit.json` lists one problem: `layer1-20261202T210127Z: recorded from a dirty working tree`.

Cause: the Layer 1 code (`pre-deployment/scripts/compare_findings.py`, `git_info`) calls `git status --porcelain` on the whole repository. Every other step, the batch preflight and the check the batch makes after each step exclude `results/`. A publication batch writes to `results/runs/`, which is not ignored by git (`results/rehearsal/` is, which is why no rehearsal showed this). When Layer 1 started, two untracked paths existed, and the run recorded `dirty_paths: 2`: the batch's own directory and the normalisation-evidence run made a minute earlier. The preflight found the tree clean at 20:59, and the per-step check (tree outside `results/`) passed after every one of the steps.

So no file of the harness, of the policies or of the test corpus differed from commit `ef65d8e`. But the flag is in the stored run and the audit is right to report it; the fix (exclude `results/` in `git_info`, as everywhere else) is a code change and has not been made. A repeated audit would give the same result, because the flag is in `run.json`.

### Stop and resume

| When (UTC) | What |
| --- | --- |
| 2 Dec 20:59 to 23:31 | Start checks, normalisation evidence, Layer 1, the whole C3 block of round 1, quarantine probe C3 |
| 2 Dec 23:53 | STOP: the switch to C2 did not become Synced/Healthy within 15 minutes. A Kyverno admission pod could not start |
| 3 Dec 09:29 to 09:33 | calico-node pods deleted and recreated on all three nodes (manual step) |
| 3 Dec 09:34 | `--resume results/runs/batch-20261202T205929Z` at the same commit; "block 1 C3: already done" |
| 3 Dec 09:34 to 17:33 | Everything else, no step repeated, no further stop |

Cause of the stop: `scripts/install-calico-oke.sh` installs Calico (policy only, flannel networking) with `CALICO_MANAGE_CNI=false`. With that setting calico-node writes the CNI plugin's credential (`/etc/cni/net.d/calico-kubeconfig`) only when it starts and does not renew it. The token expires about 24 hours later, and from then on the node cannot create a pod sandbox ("plugin type=calico failed (add): error getting ClusterInformation: connection is unauthorized"). Running pods are not affected. The calico-node pods had started on 1 December; the tokens of two nodes expired around 19:00 UTC on 2 December, the third later.

Consequences for the data:

- **C3 block of round 1** (latency trial, both MBR corpora, SPR, SMER, NPER, runtime suite, quarantine probe) ran while probably only one of the three nodes could start new pods. Every scenario pod started at the first attempt and the runtime run is valid (50/50 with a marker), but the pods of that block all ran on one node. C4 and C5 ran with three nodes.
- **Direct stress tests of the evening of 2 December** (attack 250 and attack 60, about 19:53 UTC, outside any batch) are not usable: their Pending counts reflect nodes that could not start pods. The stress rehearsal batch-20261202T171858Z ended before the first expiry.
- The new tokens were valid until about 09:30 UTC on 4 December; the batch ended 16 hours before that.
- **Not fixed.** Until `CALICO_MANAGE_CNI` is set to `true` (or the calico-node pods are restarted daily), any batch that runs across the expiry will stop in the same way.

Other manual steps during the batch: the SSH allow-list of the bench VM was changed several times, because the public address of the monitoring computer changed. This touches one network security group rule and nothing the batch measures.

### Results (from the tables; n and intervals are there)

| Item | Result |
| --- | --- |
| MBR, old corpus (seed 20261012, v1, 200 mutants) | C0, C1, C3: 172/200. C2, C4, C5: 197/200 (197/197 excluding normalised) |
| MBR, new corpus (seed 20261202, v2, 200 mutants) | C0, C1, C3: 147/200. C2, C4, C5: 185/200 (185/195 excluding normalised). The ten not blocked are the RBAC gaps of B-6: nodes/proxy, ephemeral containers, port-forward, rolebindings write, ServiceAccount token creation |
| MSEF policies on the mutants PSA does not block | C2, C4, C5: 25/28 (25/25) and 38/53 (38/48) |
| SMER, SPR, NPER | C2, C4, C5: 24/24, 16/16, 3/3. C0, C1, C3: 0/24, 0/16, 3/3 |
| RDR | C3, C4, C5: 50/50 each; no attempt discarded |
| RRSR | C4, C5: 50/50 |
| OFPR | MSEF rules 0/21; any rule 3/21 (the same stock rule on `benign-internal-http`), in C3, C4 and C5 |
| Detection, attack action to KRE receipt, median | C4 0.027 s, C5 0.028 s; network-unanswered scenarios about 2.0 s (the connect timeout) |
| MTTC median | C4 92.6 ms, C5 99.4 ms |
| Isolation | Standalone probe 1/1 in each configuration (15/15 attempts blocked); KRE-driven, C5: 18/18 conclusive pods, 0 inconclusive |
| Admission latency, difference of per-trial medians against C0, 5 blocks | C1 -0.33 ms [-2.59, 1.92]; C3 -0.64 [-2.13, 0.85]; C2 10.68 [9.00, 12.35]; C4 8.76 [7.48, 10.03]; C5 10.06 [7.73, 12.39]. 0 failed requests in 15,000 |
| Stress, benign, 300 s | 100/min: 500/500 Running, 0 Falco drops. 250/min: 1250/1250 Running, 126,046 drops. 500/min: 288/2500 Running, 762,446 drops. No create error at any rate |
| Stress, attack, 300 s | 60 and 120/min: 0 Falco drops, 0 KRE events lost. 250/min: 76,730 drops, 0 KRE events lost |
| Layer 1 | Bionic: Trivy 1/40, Snyk 40/40 (Trivy with the experimental `--distro` setting 40/40, separate table). Jammy: Trivy 715/719, Snyk 679/719. DDR 13/13 both; MMDR 5/5 and 4/5; SDR Trivy 3/10; IDR 4/5 both; WFDR not applicable |

### Decision for the authors

1. **Use the batch as it is.** The numbers are valid; the paper or its artefact notes state that the audit flagged the Layer 1 run, why, and that the batch was stopped and resumed, with the C3 limitation above.
2. **Repeat Layer 1 only**, after the fix of `git_info`, as its own publication batch. Layer 1 does not depend on the cluster configuration. The tables of batch-20261202T205929Z keep their audit failure; Layer 1 would be reported from the new batch.
3. **Repeat the whole batch** after both fixes (`git_info`, `CALICO_MANAGE_CNI=true`). About 15 hours. Gives one uninterrupted batch with a passing audit and three nodes in every block.

### Exported

`manuscript-tables-batch-20261202T205929Z.md`, `derived/mbr-derived-batch-20261202T205929Z.{json,md}`, `msef-publication-batch-20261202T205929Z.tgz` (runs, tables, the three batch logs) in `vm-results-backup`. Not in the repository: the runs contain cluster identifiers.

## Step 7. Second publication batch (the one to report)

Decided by the authors on 3 December: fix both faults of Step 6 and repeat the whole batch.

| Commit | Change |
| --- | --- |
| `0b52dc6` | `pre-deployment/scripts/compare_findings.py`: the dirty-tree check of Layer 1 excludes `results/`, as every other step does |
| `455fa40` | `scripts/install-calico-oke.sh`: `CALICO_MANAGE_CNI=true`, so calico-node keeps the CNI plugin's token renewed. Applied to the running cluster with `kubectl set env` at 18:02 UTC on 3 December; each calico-node logged "Wrote updated CNI kubeconfig file" from its `cni-config-monitor` |

The runs of the first batch were moved out of the repository on the bench VM (`~/publication-batch-20261202T205929Z/`) before the start; nothing in them was changed.

`MSEF_PUBLICATION=1 scripts/run-ablation-batch.sh --profile scripts/profiles/publication.env`, batch **batch-20261203T180433Z**, commit `455fa40`, 18:04 UTC on 3 December to 04:36 UTC on 4 December (10 h 32 min), **exit 0, audit passed**, 108 runs, one commit, no run from a dirty tree, no step repeated, no manual step on the cluster. The only action from outside was a change of the bench VM's SSH allow-list after the batch had ended. The calico-node pods ran for the whole batch without a restart; the batch ended before the 24 hours at which the old fault appeared, so the renewal itself is shown by the monitor's log line and not yet by a batch that crosses that mark.

### Results (n and intervals are in the tables)

| Item | Result | Same as the first batch |
| --- | --- | --- |
| MBR, old corpus (v1, 200) | C0, C1, C3: 172/200. C2, C4, C5: 197/200 (197/197 excluding normalised) | yes |
| MBR, new corpus (v2, 200) | C0, C1, C3: 147/200. C2, C4, C5: 185/200 (185/195 excluding normalised) | yes |
| MSEF policies on the mutants PSA does not block | C2, C4, C5: 25/28 and 38/53 | yes |
| SMER, SPR, NPER | C2, C4, C5: 24/24, 16/16, 3/3. C0, C1, C3: 0/24, 0/16, 3/3 | yes |
| RDR | C3, C4, C5: 50/50 | yes |
| RRSR | C4, C5: 50/50 | yes |
| OFPR | MSEF rules 0/21; any rule 3/21, in C3, C4, C5 | yes |
| Detection, attack action to KRE receipt, median | C4 0.031 s, C5 0.028 s | 0.027, 0.028 |
| MTTC median | C4 86.4 ms, C5 101.7 ms | 92.6, 99.4 |
| E2EML median | C4 0.199 s, C5 0.188 s | 0.164, 0.172 |
| Isolation | Standalone probe in all six configurations; KRE-driven, C5: 18/18, 0 inconclusive | yes |
| Admission latency against C0, mean difference of per-trial medians, 5 blocks | C1 0.58 ms [-0.76, 1.91]; C3 0.03 [-1.67, 1.74]; C2 10.11 [7.86, 12.36]; C4 11.13 [8.30, 13.96]; C5 10.48 [8.23, 12.74]. 0 failed requests in 15,000 | C2 10.68, C4 8.76, C5 10.06 |
| Stress, benign, 300 s | 100/min: 500/500 Running, 0 Falco drops. 250/min: 1250/1250 Running, 29,426 drops. 500/min: 275/2500 Running; **drop count not valid, see below** | 126,046 drops at 250; 288/2500 at 500 |
| Stress, attack, 300 s | 60 and 120/min: 0 drops, 0 KRE events lost. 250/min: 461,864 drops, 0 KRE events lost | 76,730 drops at 250 |
| Layer 1 | Bionic: Trivy 1/40, Snyk 40/40. Jammy: Trivy 715/719, Snyk 679/719. DDR 13/13 both; MMDR 5/5 and 4/5; SDR Trivy 3/10; IDR 4/5 both | yes |

The admission and runtime proportions are identical in the two batches. Durations and drop counts differ between them, which is the variation between two runs on the same cluster; the paper should report the second batch and may cite the first as a repetition, with its caveats.

### Falco restarts at 500 pods/min: the drop count of that run is not valid

In `stress-C5-benign-500pm-20261204T013510Z` the table shows 0 Falco drops. That is not a measurement of zero. The stored Falco logs of the run start with Falco's start-up lines on all three nodes (01:38:36, 01:39:27 and 01:40:39 UTC; the run began at 01:35:10): the Falco container restarted on every node during the run. Its memory reached 507 MiB against a limit of 512 Mi, so the likely cause is the memory limit; the restart reason was not recorded and the pods have since been replaced by later switches. The harness reads `kubectl logs --since-time`, which returns the log of the current container only, so everything before the restart, the drop messages included, is not in the run.

The first batch shows the same thing in its benign 500 run (start-up lines at 14:32:04, 14:32:54 and 14:33:29 UTC); its figure of 762,446 drops counts only what happened after the restarts. No other stress run of either batch contains a Falco start-up line.

What can be said about 500 pods/min from these runs: the API server accepted every create call; about a ninth of the pods were Running after 20 s; Falco did not stay up. What cannot be said: how many events Falco dropped. Also, Falco's drop messages are rate-limited ("token bucket depleted, skipping actions" appears in the logs), so every drop count in the stress table is a lower bound.

Not changed: the harness does not record Falco restarts, and reads no `--previous` log. Both are code changes and would need another stress run.

### Still open

- ~~The drop figure at benign 500 (above): report the restart, or fix the harness and repeat the stress runs only.~~ **Decided by the authors on 4 December: report the restart as the finding.** No stress run is repeated and the harness is not changed. For 500 pods/min the paper states that every create call was accepted, that 275 of 2,500 pods were Running after 20 s and that Falco restarted on all three nodes during the run; it gives no drop count for that rate. The generated table still prints 0 in that cell (result files and tables are not edited by hand): the cell must not be copied into the paper, and the other drop counts are to be given as lower bounds.
- D3, D4, D5, D6, D7, B-4 as before; the batch ran with the state of 2 December.
- pytest is not installed on the bench VM or on the monitoring computer: the unit tests of `0b52dc6` were not run; the fix was checked by hand and by the passing audit.

### Exported

`manuscript-tables-batch-20261203T180433Z.md`, `derived/mbr-derived-batch-20261203T180433Z.{json,md}`, `msef-publication-batch-20261203T180433Z.tgz` in `vm-results-backup`. Not in the repository: the runs contain cluster identifiers.

## Step 8. After the second batch: unit tests, C4 under load, the before-and-after sizes

Three gaps named by the authors on 4 December.

### Unit tests at commit `9f15ff5`

Run on the bench VM. All pass: `test_predeployment_compare.py` 20 tests, `test_kre_handler.py` 20/20, `test_nper_ownership.py` 6/6, `test_rule_consistency.py` 8/8, `test_gatekeeper_rego.py` 0 failures (OPA 1.13.2, the version built into gator 3.22.0), `gator verify tests/gatekeeper` pass, `kyverno test tests/kyverno` 60 passed, `test_overblocking_retry.sh` pass, `rehearse_offline.sh` pass (in a separate clone).

The test files are scripts and are run as their headers say. pytest is not their runner: it reports 20 errors on `test_predeployment_compare.py` because it takes the helper arguments of the test functions for fixtures. OPA and the pinned dependencies of the KRE handler (`gitops/platform/dev/kre/requirements.txt`, in a virtual environment of its own) were installed on the VM outside the repository.

**Loss of rehearsal directories on the VM.** `tests/rehearse_offline.sh` begins with `rm -rf results/rehearsal`. It was first started in the VM's main repository, not in a separate clone. The unpacked runs of the 2 December rehearsal batches on the VM were deleted. Their archives are intact on the VM and in `vm-results-backup` (retest 080537Z, readiness 121435Z, stress rehearsal 171858Z, policy state "before" 095318Z); batch-20261201T192556Z was write-protected and survived; `results/runs/` (the publication batches) is another directory and was not touched. Not archived and now gone: the superseded batch-20261202T163702Z and aborted batches, none of them results. The script should refuse to run when `results/rehearsal` holds anything it did not write; not changed.

### Synchronous against asynchronous response under load

The batch driver ran stress in C5 only. Commit `9f15ff5` adds the optional profile setting `STRESS_CONFIG` (default C5) and the profile `stress-c4.env`: attack mode at 60, 120 and 250 pods/min in C4 (KRE synchronous), 300 s, pod lifetime 20 s, as in the publication batch.

`MSEF_PUBLICATION=1 scripts/run-ablation-batch.sh --profile scripts/profiles/stress-c4.env`, batch **batch-20261204T094138Z**, commit `9f15ff5`, 09:41 to 10:18 UTC on 4 December, exit 0, audit passed, 16 runs. Its admission block (C0 and C4, 40 mutants, 100 requests) exists only because the driver needs it and is not a result.

Timings from the stored `kre-audit.jsonl` of each run (first record per stress pod; computed by `kre_load.py`, kept with its output in `vm-results-backup`, not part of the harness). Seconds, median / 95th percentile / maximum.

| Run | Pods | Processed by KRE | Falco event to KRE receipt | KRE receipt to containment (MTTC) | Falco event to confirmed containment | Falco drops (lower bound) |
| --- | --- | --- | --- | --- | --- | --- |
| C4 sync, 60/min | 300 | 300 | 0.014 / 0.033 / 0.104 | 0.086 / 0.188 / 0.455 | 0.104 / 0.212 / 0.488 | 0 |
| C5 async, 60/min (3 Dec) | 300 | 300 | 0.013 / 0.036 / 0.062 | 0.091 / 0.236 / 0.875 | 0.108 / 0.270 / 0.901 | 0 |
| C5 async, 60/min (first batch) | 300 | 300 | 0.013 / 0.036 / 0.097 | 0.083 / 0.280 / 0.605 | 0.100 / 0.311 / 0.625 | 0 |
| C4 sync, 120/min | 600 | 600 | 0.014 / 0.059 / 0.169 | 0.098 / 0.238 / 0.555 | 0.120 / 0.266 / 0.658 | 0 |
| C5 async, 120/min (3 Dec) | 600 | 600 | 0.014 / 0.061 / 0.141 | 0.105 / 0.332 / 0.825 | 0.127 / 0.356 / 0.831 | 0 |
| C5 async, 120/min (first batch) | 600 | 600 | 0.014 / 0.067 / 0.207 | 0.106 / 0.249 / 0.599 | 0.128 / 0.274 / 0.617 | 0 |
| **C4 sync, 250/min** | 1250 | 1249 | **0.265 / 1.569 / 2.831** | 0.139 / 0.334 / 1.156 | **0.436 / 1.767 / 3.045** | 161,022 |
| C5 async, 250/min (3 Dec) | 1250 | 1249 | 0.034 / 0.146 / 0.428 | 0.184 / 0.478 / 0.885 | 0.233 / 0.557 / 0.941 | 461,864 |
| C5 async, 250/min (first batch) | 1250 | 1249 | 0.033 / 0.136 / 0.603 | 0.166 / 0.398 / 0.813 | 0.215 / 0.463 / 0.981 | 76,730 |

What this supports:

- At 60 and 120 pods/min the two modes do not differ: every pod was contained, with the same delays.
- At 250 pods/min every alerted pod was contained in both modes and KRE lost no event. In synchronous mode the alert reached KRE later: median 0.27 s against 0.03 s, 95th percentile 1.6 s against 0.15 s. The containment step itself took no longer. End to end, the 95th percentile was 1.8 s in C4 against 0.46 to 0.56 s in C5.
- In both modes one of 1,250 pods at 250/min was Running at the end of its lifetime with no alert, and Falco dropped events; that is on the detection side and the same in C4 and C5.

Limits: one C4 run per rate, made on another day and at a later commit than the C5 runs (the code between the commits differs in the driver and in documentation only); no repetition, so no interval on the difference; Falco did not restart in any of these runs.

### Before-and-after table: the sizes do not match

"After" in the second publication batch: seeds 20261012 (v1) and 20261202 (v2), 200 mutants each, all six configurations. "Before" (policies of commit `d2c399a` redeployed, batch-policystate-before-newseeds-20261202T095318Z): the same two seeds and seed 20261203, **120 mutants, C2 only**; and seed 20261012 at 40 mutants in all configurations (batch-20261201T192556Z). There is no "before" at 200.

Options: run the "before" again at 200 mutants for the two seeds (`scripts/run-policy-state-batch.sh`; it redeploys the old policies for the time of the run and restores the current ones), or build the table from the 120-mutant "before" and the 120-mutant "after" of batch-20261202T080537Z, which match. Not done; waits for the authors.

### Exported

`manuscript-tables-batch-20261204T094138Z.md`, `msef-stress-c4-batch-20261204T094138Z.tgz`, `kre-under-load-C4-vs-C5.txt`, `kre_load.py` in `vm-results-backup`.


## Step 9. "Before" at 200 mutants for the before-and-after table

Decision of the authors (4 December): repeat the "before" at the size of the publication batch.

**First attempt, no measurement.** `batch-policystate-before-200-20261204T132239Z` (harness `3ee098b`) stopped at its own verification: after the deployment of the policies of `d2c399a`, the templates `k8srequireresources` and `k8srestrictwildcardrbac` and their constraints still carried parameters that only the current revision defines. `kubectl apply` merges, and those parameters were added after the run of 2 December. The script restored the current policies and verified them. Fix, commit `a6d510a`: `kubectl replace --save-config` after each apply in `scripts/run-policy-state-batch.sh`.

**Second attempt.** `batch-policystate-before-200-20261205T172651Z`, harness `a6d510a`, policies of `d2c399a`, C2, 17:26 to 17:36 UTC on 5 December, exit 0. It is a separate batch, `not_for_publication: true` in its own files; the "after" side is the publication batch.

- Deployed state: 5 templates, 5 constraints, 7 Kyverno policies; live state matches the files of `d2c399a` (`policy-state-deployed.json`).
- Corpora: the hash lists of both MBR runs are identical to those of the C2 runs of batch-20261203T180433Z (`corpus-check.json`).
- Restore: 6 templates, 6 constraints, 7 Kyverno policies match HEAD; C5 verified; over-blocking check 27 manifests, 0 rejected.

| C2 | Before (policies of `d2c399a`) | After (batch-20261203T180433Z) | Denied by PSA (both) | MSEF policies only: before | after |
| --- | --- | --- | --- | --- | --- |
| MBR, seed 20261012, v1, 200 | 186/200 = 0.930 [0.886, 0.958] | 197/200 = 0.985 [0.957, 0.995] | 172/200 | 14/200 = 0.070 [0.042, 0.114] | 25/200 = 0.125 [0.086, 0.178] |
| MBR, seed 20261202, v2, 200 | 164/200 = 0.820 [0.761, 0.867] | 185/200 = 0.925 [0.880, 0.954] | 147/200 | 17/200 = 0.085 [0.054, 0.132] | 38/200 = 0.190 [0.142, 0.250] |
| SMER, all | 18/24 = 0.750 [0.551, 0.880] | 24/24 = 1.000 [0.862, 1.000] | | 18/24 | 24/24 |

The SMER difference is the six v2-intent manifests (0/6 before, 6/6 after). The operators admitted before and after are in the exported table.

Limits: the "before" exists in C2 only; it was measured two days after the "after", with a later harness commit (the differences between `455fa40` and `a6d510a` are the batch drivers and this file, not `measure_admission.py`, the corpus generator or the policies).

Exported to `vm-results-backup`: `before-after-200-batch-20261203T180433Z.md`, `derived/mbr-derived-batch-policystate-before-200-20261205T172651Z.{json,md}`, `msef-policystate-before-200-20261205T172651Z.tgz`.

## Step 10. Checks on the results text (5 December, no new run)

`scripts/kre_load.py` is now in the repository (commit `549aafd`). Run on the unpacked archive of batch-20261203T180433Z it reproduces the C5 lines of `kre-under-load-C4-vs-C5.txt` exactly.

Three numbers checked against the stored files of batch-20261203T180433Z:

| Statement | Stored value | Where |
| --- | --- | --- |
| API-rewritten ("normalised") mutants | 3 of 200 (seed 20261012, v1) and 5 of 200 (seed 20261202, v2); the same mutants in all six configurations; admitted in every configuration (36 of 36 admissions over the 12 runs). In C2, C4 and C5 they are all that is admitted of the old corpus (197/197 without them); of the new corpus 10 others are admitted (185/195), the RBAC gaps of B-6 | `results.tsv` of the 12 `mbr-*` runs, column `expected_class` |
| Pending pods, benign 500 per minute | 2,500 created, 0 create errors, at the pod lifetime 275 Running and 2,225 Pending, no other phase | `stress-C5-benign-500pm-20261204T013510Z/summary.json`, `phase_at_ttl_counts` |
| Containment time (MTTC) by response plan, min / median / max in ms | C4 (sync): TERMINATE 36.5 / 51.4 / 435.5 (n=20); QUARANTINE_TERMINATE 71.8 / 96.3 / 405.0 (n=20); QUARANTINE_REVOKE_TERMINATE 151.4 / 201.2 / 294.0 (n=10). C5 (async): TERMINATE 44.1 / 57.3 / 103.3 (n=20); QUARANTINE_TERMINATE 86.0 / 117.6 / 388.7 (n=20); QUARANTINE_REVOKE_TERMINATE 164.6 / 220.9 / 278.4 (n=10) | `kre-audit.jsonl` of `runtime-C4-...` and `runtime-C5-...`, processed records, grouped by `action_taken` |

Note on the third row: the `kre-audit.jsonl` stored with the C5 runtime run holds 130 records, the 65 of the C4 run (`kre_mode: sync`) followed by its own 65 (`async`). The harness counts only the records of the run (n=50 processed in each, as in the tables). Anyone who groups the C5 file by plan without selecting `kre_mode == "async"` gets the C4 extremes mixed in.

**Composites (D3, and NPER in PES): recommendation, not decided.** In the publication batch PES is 0.9940 in C2, C4 and C5 and 0.6440 in C0, C1 and C3; DES is 0.9969 in C4 and in C5. The NPER part of PES (weight 0.30) is 3/3 in every configuration, C0 included, because the CNI is not ablated; the latency term of DES is 0.984 in both configurations. Neither score separates anything its components do not already separate, and neither has an interval. Recommendation: drop both from the results and report the components. If they are kept, they stay exactly as defined, with those two facts stated.

**Public archive: prepared, not uploaded.** The result archives contain cloud identifiers (OCIDs of the cluster, node pool, instances, subnet, VCN and image, and the public address of the bench VM). They must not be published as they are without the authors' decision.

## Step 11. Public archive prepared; cloud resources destroyed (7 December)

**Public archive (prepared, not yet deposited).** A copy of the three batches the paper uses (batch-20261203T180433Z, batch-20261204T094138Z, batch-policystate-before-200-20261205T172651Z) with their tables and derived files, a README and SHA-256 checksums: 23 MB, 4,857 run files. Account-specific identifiers are replaced by placeholders and nothing else is changed: 1,222 Oracle Cloud resource identifiers, 94 occurrences of the bench VM's public address, 4,700 registry namespaces, 22 scanner-account values. A second scan of the copy for the original values found none. The deposit itself (Zenodo or similar) is made from an author's account; the DOI then goes into the data availability statement. The originals are unchanged.

**Cloud resources.** On the authors' instruction all resources of this evaluation were destroyed: the two block volumes of the cluster's volume claims were released first, then `terraform destroy` in `terraform/oke` removed 45 resources (cluster, node pool, bench VM, network, security groups, dynamic group and policy). The compartment lists no remaining resource. Before that, the remaining logs, exports and rehearsal results of the bench VM were copied off. **No further run is possible without rebuilding the cluster** (`terraform/oke`, `scripts/install-calico-oke.sh`, Argo CD bootstrap).

## Step 12. Composite scores dropped (decision of the authors, 7 December)

PES and DES are not reported in the paper; their components (MBR, NPER, SMER; RDR, RRSR, OFPR, detection time) are reported with their intervals. This closes D3 and the question of the constant NPER part of PES (reasons in "Step 10").

No code and no result was changed. `scripts/compute_composites.py` still runs in a batch, and the generated tables of the archived batches still contain the section "Composites"; those values are not used. Open author decisions that remain: D4, D5, D6, D7, B-4.

