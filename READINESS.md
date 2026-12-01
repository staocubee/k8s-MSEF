# MSEFv2 readiness for a publication run

Status of the checks raised by the review of the 1 December 2026 rehearsal on
OKE. One row per check: what is required, where it stands, and the evidence.

**Verdict: NOT READY.** See "Open decisions" and every row whose status is not PASS.

Status values: PASS (implemented and shown on the cluster), IMPLEMENTED
(code in place and tested offline, cluster evidence pending), OPEN (needs an
author decision), FAIL.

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
| 1a | Settle step after every switch: fixed wait (`--settle-seconds`, default 120), then warm-up until the rolling median over 20 requests is stable within 10 %, hard cap, recorded in `run.json`, trial fails if never stable | IMPLEMENTED | `bench_admission.py` (`is_stable`, `settle` in `run.json`); offline test in `tests/rehearse_offline.sh` (bimodal warm-up rejected, flat accepted). Cluster evidence: see "Rehearsal" below |
| 1b | Several trials per configuration in randomised blocks, compared on per-trial medians | IMPLEMENTED | `run-ablation-batch.sh` (blocks, order from `SCHEDULE_SEED`), `analyze_latency.py` `per_trial_vs_baseline` (paired by block, t interval, exact Wilcoxon). Profile default: 5 blocks (publication), 2 (rehearsal) |
| 1c | OKE's own webhook reported separately in every configuration | IMPLEMENTED | `analyze_latency.py` `platform_webhooks`; separate table in `manuscript-tables.md` |
| 2a | Analysis selects trials explicitly, lists every input with run id and commit, refuses mixed commits unless forced | IMPLEMENTED | `analyze_latency.py --batch / --ablation-runs / explicit dirs`; `inputs` and `mixed_commits` in `analysis.json`. Cause on 1 Dec: I restored two superseded trials by hand to get a single-commit set |
| 2b | Exporter refuses or warns loudly on mixed commits | IMPLEMENTED | `export_results_tables.py`: refusal by default, warning banner with `--allow-mixed-commits`; offline test "exporter refuses runs from more than one commit" |
| 3a | MBR, SPR, SMER, NPER at C0 (and every other configuration); runtime where meaningful | IMPLEMENTED | `benchmark-ablation.sh` runs the four admission-side measurements in every configuration. Runtime runs in C3, C4, C5 only: C0, C1, C2 have no Falco, so there is no sensor and no run (stated in the tables) |
| 3b | MBR per denier, and "blocked by MSEF policy only" versus "blocked by PSA", per configuration | IMPLEMENTED, with a limit | `measure_admission.py` `blocked_by`, `blocked_by_psa`, `blocked_by_msef_policy_only`; denier matrix in the tables. Limit: the API server returns the first rejection and PodSecurity runs before the webhooks, so a mutant PSA rejects does not show whether Gatekeeper would also reject it. The clean measure of the MSEF contribution is MBR(C2/C4/C5) minus MBR(C0). A PSA-off MBR run would remove the masking; it is not implemented (decision D5) |
| 3c | C1: run it or remove it | OPEN (D1) | C1 has the same cluster state as C0 (it adds only the Layer 1 scan, which runs outside the cluster). The batch now runs it as an A/A control: C1 minus C0 latency estimates the noise between two switches into the same state. Either describe it that way in the paper or drop C1 from `CONFIGS` in the profile |
| 4 | MBR bypasses explained, not fixed | PASS (report) / OPEN (D2) | Section "MBR bypasses". No policy was changed |
| 5 | Runtime harness: cause found, marker strictly before the attack, premature detection is an invalid repetition that is retried | IMPLEMENTED | Section "Runtime harness race". `run-runtime-suite.sh` (`run_attempt`, `--max-attempts`), `compute_runtime_metrics.py` (`invalid_repetition`, `invalid_attempts_repeated`). The stored C4 run recomputed with the new code is INVALID ("repetitions without an attack-start marker"), no longer RDR 0.9 |
| 6a | Exporter reads probe runs, reports isolated / conclusive with a Wilson interval, tied to configuration and commit | IMPLEMENTED | `probe_quarantine.py --config`, `probe.json` carries config, commit, batch; "Quarantine isolation" tables (standalone probe and KRE-driven) |
| 6b | Nothing under rehearsal can be publishable; the 08:23 probe corrected or deleted | IMPLEMENTED | Cause: `quarantine-probe-20261201T082300Z` was run without `MSEF_RESULTS_ROOT`, so it was written to `results/` (flag false) and later moved into `results/rehearsal/` by hand. New rule above; audit check "stored under a rehearsal directory but flagged not_for_publication=false". The run was deleted from the unpacked 1 Dec results (it remains only inside the raw archive) |
| 7a | Median as headline, breakdown by scenario class with n, mean secondary | IMPLEMENTED | `scenarios.tsv` column `class`; `by_class` in `metrics.json`; table order in the exporter |
| 7b | Falco-output latency for C3, C4, C5; KRE-receipt figure labelled separately | IMPLEMENTED | Duration tables have one row per endpoint and one column per configuration. Added: pipeline latency (kernel event to Falco output / KRE receipt), which excludes the simulated attack's own connect timeout |
| 7c | DES lambda justified or changed | OPEN (D3) | Section "DES lambda". Not changed |
| 8a | Both OFPR figures in the tables | IMPLEMENTED | Runtime table: "OFPR, MSEF rules only" and "OFPR, any Falco rule"; stock-rule alerts per benign workload listed |
| 8b | Probe target no longer triggers "Redirect STDOUT/STDIN to Network Connection in Container" | IMPLEMENTED | `k8s/runtime-tests/_probe-target.yaml` is now nginx (busybox httpd dup2()s each accepted socket onto stdin/stdout, which is what the rule matches). `probe_target_stock_rule_alerts` in `metrics.json` and in the tables. Cluster evidence: see "Rehearsal" |
| 9a | Each image ground-truth CVE verified present; ground truth fixed; evidence recorded | IMPLEMENTED | Section "Layer 1 image ground truth". New `ground-truth/images.json` (13 CVEs), `verify_image_ground_truth.py` runs in every Layer 1 run and stops it if a CVE is not in the image |
| 9b | Seven missed secrets: real misses or matching problem | PASS | Section "Layer 1 secrets": real scanner misses, not a matching problem |
| 9c | Workflows: add a tool or remove WFDR | OPEN (D4) | Recommendation: remove WFDR from the paper. Neither Trivy nor Snyk analyses GitHub Actions workflows; the comparison keeps reporting "not applicable" |
| 10a | Publication profile with larger samples; n needed for a half-width of 0.10 printed for each proportion | IMPLEMENTED | `scripts/profiles/publication.env`; column "n for +/-0.10" in every proportion table. SMER 4 -> 24 deny manifests, SPR 4 -> 16 (over the same 4 test images). NPER stays at 3 block tests: repeats do not raise n (see "Sample sizes") |
| 10b | Stress run, or remove the claim | IMPLEMENTED | `stress_runtime.py` is part of the batch (C5; rates in the profile). Cluster evidence: see "Rehearsal" |
| 11 | Preflight refuses a publication run unless the tree is clean and every run records the same commit | IMPLEMENTED | `check_batch.py preflight` and `audit`, called by `run-ablation-batch.sh`; offline tests |

## Open decisions (authors)

- **D1, C1.** Keep C1 as an A/A control of the latency benchmark, or remove it from the design and the paper.
- **D2, MBR bypasses.** Whether to tighten the policies. If yes: keep the current results as "before", put the policy change in its own commit, and re-run MBR with the old seed (20261012) and a new one.
- **D3, DES lambda.** Keep 0.03, change it, or drop the latency term.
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

What these changes do to what is measured:

- **Latency.** Requests sent before the latency is stable are no longer measured, and the server-side histogram no longer includes the warm-up. Expect lower and tighter C0 tails than on 1 Dec.
- **RDR.** A repetition whose attack marker is missing is repeated instead of counting as undetected. RDR can no longer be lowered by a lost log, and it can no longer hide a rule that fires before the attack: such attempts are listed in the tables.
- **MBR.** Unchanged definition; new sub-figures only.
- **SMER, SPR.** Larger corpora, so the values are not comparable with the 1 Dec ones. SMER is also reported for the original four manifests (set v1).
- **CVDR.** New ground truth; not comparable with earlier values.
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

## Rehearsal on the cluster

Pending: the batch has not been run yet at the time of this commit. This section is completed after it.
