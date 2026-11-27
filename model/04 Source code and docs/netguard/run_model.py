"""Train on one CSV, score another, and export the NETGUARD graph contract.

Feature definitions match the supplied prototype: directed pair/cross-zone
aggregates over each whole file. These are observations, not session counts.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import ipaddress
import json
import math
import re
from collections import Counter
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest

HIGH_RISK = {3389, 445, 22, 5985, 5986, 23, 135, 139}
PORT_RISK = {3389: .95, 445: .9, 5985: .85, 5986: .85, 22: .8,
             23: .8, 135: .75, 139: .7, 1433: .65, 3306: .65,
             5432: .65, 1521: .65, 389: .6, 636: .6, 88: .5,
             0: .2, 80: .3, 443: .3, 53: .1, 123: .05}
BLOCKED = {'deny', 'denied', 'block', 'blocked', 'drop', 'dropped', 'close-block'}
FEATURES = ['is_cross_zone', 'conn_count', 'unique_ports',
            'high_risk_port_hits', 'duration_span']


def clean(value):
    return re.sub(r'^[a-z_][a-z0-9_]*\s*=\s*', '', str(value or '').strip(),
                  flags=re.I).strip('"').strip()


def pick(row, *names):
    return next((clean(row.get(n)) for n in names if clean(row.get(n))), '')


def number(value):
    try:
        n = float(clean(value))
        return n if math.isfinite(n) else None
    except (ValueError, TypeError):
        return None


def zone(host):
    if host.startswith('Zone_') and '.' in host:
        return host.split('.')[0]
    try:
        ip = ipaddress.ip_address(host)
        prefix = 24 if ip.version == 4 else 64
        return str(ipaddress.ip_network(f'{host}/{prefix}', strict=False))
    except ValueError:
        return 'Unknown'


def aggregate(path):
    pairs, edges, nodes = {}, {}, {}
    audit = Counter()
    with path.open(newline='', encoding='utf-8-sig') as f:
        reader = csv.reader(f)
        head = [h.strip().lower() for h in next(reader)]
        if not any(k in head for k in ('masked_src_ip', 'src_ip', 'srcip', 'src')):
            raise ValueError(f'{path.name}: missing source IP column')
        if not any(k in head for k in ('masked_dst_ip', 'dst_ip', 'dstip', 'dst')):
            raise ValueError(f'{path.name}: missing destination IP column')
        for cells in reader:
            if not cells:
                continue
            audit['rows'] += 1
            row = {k: v for k, v in zip(head, cells) if k}
            s = pick(row, 'masked_src_ip', 'src_ip', 'srcip', 'src')
            t = pick(row, 'masked_dst_ip', 'dst_ip', 'dstip', 'dst')
            stamp = number(pick(row, 'clean_timestamp', 'data_timestamp', 'itime'))
            proto = pick(row, 'net_proto', 'proto', 'protocol').lower()
            port = 0 if proto in ('1', '58', 'icmp', 'icmpv6') else number(
                pick(row, 'clean_dst_port', 'dst_port', 'dstport', 'dpt'))
            if not s or not t or stamp is None or port is None or not 0 <= port <= 65535 or int(port) != port:
                audit['skipped_invalid'] += 1
                continue
            p = int(port)
            sz = pick(row, 'src_zone', 'src_intf', 'srcintf') or zone(s)
            tz = pick(row, 'dst_zone', 'dst_intf', 'dstintf') or zone(t)
            cross_field = pick(row, 'is_cross_zone')
            cross = cross_field.lower() in ('1', 'true', 'yes', 't') if cross_field else sz != tz
            key = (s, t, cross)
            pair = pairs.setdefault(key, {'n': 0, 'ports': set(), 'risk': 0,
                                         'start': stamp, 'end': stamp})
            pair['n'] += 1
            pair['ports'].add(p)
            pair['risk'] += p in HIGH_RISK
            pair['start'], pair['end'] = min(pair['start'], stamp), max(pair['end'], stamp)
            action = pick(row, 'event_action', 'action').lower()
            blocked = action in BLOCKED
            e = edges.setdefault((s, t, p), {'s': s, 't': t, 'p': p, 'n': 0,
                'bytes': 0, 'pair_keys': set(), 'traversable': False, 'action': action})
            e['n'] += 1
            e['pair_keys'].add(key)
            e['traversable'] |= not blocked
            if not blocked:
                e['action'] = action
            total = sum(max(0, number(pick(row, *keys)) or 0) for keys in (
                ('net_sentbytes', 'sentbyte', 'bytes_out'), ('net_recvbytes', 'rcvdbyte', 'bytes_in')))
            e['bytes'] += total
            for host, z in ((s, sz), (t, tz)):
                n = nodes.setdefault(host, {'id': host, 'zone': z, 'score': 0,
                                           'bytes': 0, 'crit': False, 'reasons': set()})
                n['bytes'] += total
            audit['valid_rows'] += 1
            audit['blocked_rows'] += blocked
            audit['missing_action_rows'] += not bool(action)
    if not pairs:
        raise ValueError(f'{path.name}: no valid observations')
    keys = list(pairs)
    matrix = np.array([[int(k[2]), v['n'], len(v['ports']), v['risk'], v['end'] - v['start']]
                       for k, v in pairs.items()], dtype=float)
    return nodes, edges, keys, matrix, dict(audit)


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def run(train, test, output, contamination=.05):
    _, _, _, training, train_audit = aggregate(train)
    if len(training) < 2:
        raise ValueError('Training needs at least two directed pairs')
    nodes, edges, keys, testing, test_audit = aggregate(test)
    model = IsolationForest(n_estimators=100, contamination=contamination, random_state=42)
    model.fit(training)
    raw = -model.score_samples(testing)
    labels = model.predict(testing)
    scores = {k: (float(v), int(label)) for k, v, label in zip(keys, raw, labels)}
    alerts = []
    for e in edges.values():
        score, label = max((scores[k] for k in e.pop('pair_keys')), key=lambda x: x[0])
        e['score'] = round(score, 6)
        e['is_anomaly'] = label == -1
        e['cross'] = nodes[e['s']]['zone'] != nodes[e['t']]['zone']
        e['reason'] = 'isolation_forest' if label == -1 else ''
        e['w'] = round(PORT_RISK.get(e['p'], .4) * (.6 + .4 * score), 6) if e['traversable'] else 0
        for endpoint in (e['s'], e['t']):
            nodes[endpoint]['score'] = max(nodes[endpoint]['score'], e['score'])
        if e['reason']:
            nodes[e['s']]['reasons'].add(e['reason'])
            alerts.append({k: e[k] for k in ('s', 't', 'p', 'score', 'reason')})
    for n in nodes.values():
        n['reasons'] = sorted(n['reasons'])
    alerts.sort(key=lambda a: (-a['score'], a['s'], a['t'], a['p']))
    result = {'nodes': list(nodes.values()), 'edges': list(edges.values()), 'alerts': alerts,
        'meta': {'input_file': test.name, 'input_sha256': sha256(test), 'audit': test_audit,
                 'training_audit': train_audit,
                 'model': {'name': 'IsolationForest', 'training_file': train.name,
                           'training_sha256': sha256(train), 'training_pairs': len(training),
                           'test_pairs': len(testing), 'anomalous_pairs': int((labels == -1).sum()),
                           'features': FEATURES, 'contamination': contamination, 'random_state': 42,
                           'threshold': round(float(-model.offset_), 6)},
                 'limitations': [
                     'No ground-truth attack labels; precision, recall and F1 are unavailable.',
                     'Whole-file pair aggregates match the prototype; no time-window detection.',
                     'Training host identifiers are masked; test interface zones are not authoritative VLAN mappings.',
                     'Anomaly scores and propagation weights are not calibrated probabilities.',
                     'Missing actions are traversable observations, not proof of accepted sessions.',
                     'Critical asset status requires an authoritative inventory; not inferred here.',
                     'Duplicate observations and repeated byte counters are retained; counts are not unique sessions.']}}
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, allow_nan=False, separators=(',', ':')))
    summary = {'training_pairs': len(training), 'test_pairs': len(testing),
               'nodes': len(nodes), 'edges': len(edges), 'alerts': len(alerts), **test_audit}
    print(json.dumps(summary, indent=2))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--train', required=True, type=Path)
    parser.add_argument('--test', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--contamination', default=.05, type=float)
    args = parser.parse_args()
    if args.train.resolve() == args.test.resolve():
        parser.error('Use separate training and test files')
    if not 0 < args.contamination <= .5:
        parser.error('contamination must be in (0, 0.5]')
    run(args.train, args.test, args.output, args.contamination)
