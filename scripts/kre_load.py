#!/usr/bin/env python3
"""
Response-engine timings of the attack-mode stress runs (synchronous against
asynchronous KRE under load). Reads stored run directories only and changes
nothing.

  kre_load.py <runs dir> [<runs dir> ...]

For every stress-C?-attack-* run under each directory, one line: pods created,
KRE records (first record per created pod; of which processed), alerts, pods
still Running at the pod lifetime, then p50/p95/max in seconds of
  Falco event time -> KRE receipt     (t_received - falco_time)
  queue wait                          (queue_wait_seconds)
  MTTC                                (mttc_seconds)
  Falco event time -> confirmed       (t_confirmed - falco_time)
and the Falco drop count and Falco restarts seen in the stored Falco logs.
Percentile p is the value at index int(p * n) of the sorted sample. Records are
matched to a run by pod name, so records of other runs in the same audit file
are not counted.
"""
import json, csv, glob, os, sys, statistics as st
from datetime import datetime, timezone
def ft(s):
    s = s.rstrip('Z'); a, _, f = s.partition('.')
    return datetime.strptime(a, '%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc).timestamp() + float('0.' + (f or '0'))
def q(v, p):
    v = sorted(v); return v[min(len(v) - 1, int(p * len(v)))] if v else float('nan')
print('run | created | KRE records (processed) | alerts | Running at TTL | falco->KRE receipt s p50/p95/max | queue wait s p50/p95/max | MTTC s p50/p95/max | falco->confirmed s p50/p95/max | Falco drops | Falco restarts')
for root in sys.argv[1:]:
    for d in sorted(glob.glob(os.path.join(root, 'stress-C?-attack-*'))):
        s = json.load(open(os.path.join(d, 'summary.json')))
        pods = {r['pod'] for r in csv.DictReader(open(os.path.join(d, 'creations.csv'))) if r['ok'] == 'True'}
        recs = {}
        for l in open(os.path.join(d, 'kre-audit.jsonl')):
            try: e = json.loads(l)
            except Exception: continue
            if e.get('target_pod') in pods: recs.setdefault(e['target_pod'], e)   # first record per pod
        R = [e for e in recs.values() if e.get('status') == 'processed']
        lag = [e['t_received'] - ft(e['falco_time']) for e in R if e.get('falco_time') and e.get('t_received')]
        qw = [e['queue_wait_seconds'] for e in R if e.get('queue_wait_seconds') is not None]
        mt = [e['mttc_seconds'] for e in R if e.get('mttc_seconds') is not None]
        e2 = [e['t_confirmed'] - ft(e['falco_time']) for e in R if e.get('falco_time') and e.get('t_confirmed')]
        rst = sum(open(f).read().count('Falco version') for f in glob.glob(os.path.join(d, 'falco', '*.log')))
        f3 = lambda v: f"{q(v,.5):.3f}/{q(v,.95):.3f}/{max(v):.3f}" if v else 'n/a'
        print(f"{os.path.basename(d)} | {s['pods_created']} | {len(recs)} ({len(R)}) | {s.get('msef_alerts')} | {s.get('pods_running_at_ttl')} | {f3(lag)} | {f3(qw)} | {f3(mt)} | {f3(e2)} | {s.get('falco_drops')} | {rst}")
