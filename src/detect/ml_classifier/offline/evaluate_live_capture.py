"""Evaluate captured campaign flows with complete model bundles; never fit or relabel."""
import argparse
import json
import pickle
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / 'src'))
from detect.ml_classifier.offline.prepare_dataset import extract_flows, flow_fingerprint
from detect.ml_classifier.offline.audit_ssh import sha
from detect.live_monitor.feature_extractor import FEATURES, compute_features


def verified_campaign(manifest, directory):
    """Never turn a successful honeypot login into a failed-guessing label."""
    if manifest['attack_type'] == 'Benign':
        path = Path(directory) / 'authentication.json'
        if not path.exists():
            return False
        record = json.loads(path.read_text())
        attempts = record.get('attempts', [])
        return (record.get('ground_truth_status') == 'verified_benign_key_logins' and bool(attempts)
                and all(a.get('result') == 'authenticated_key_login' for a in attempts))
    if manifest['attack_type'] == 'Brute Force':
        path = Path(directory) / 'authentication.json'
        if not path.exists():
            return False
        record = json.loads(path.read_text())
        attempts = record.get('attempts', [])
        return (record.get('ground_truth_status') == 'verified_failed_attempts' and len(attempts) >= 3
                and all(a.get('result') == 'authentication_failed' for a in attempts))
    if manifest['attack_type'] == 'PortScan':
        import xml.etree.ElementTree as ET
        path = Path(directory) / 'scan.xml'
        if not path.exists():
            return False
        scan = ET.parse(path).getroot()
        finished = scan.find('runstats/finished')
        addresses = [x.get('addr') for x in scan.findall('host/address')]
        return (finished is not None and finished.get('exit') == 'success'
                and manifest['ec2_public_ip'] in addresses and bool(scan.findall('host/ports/port')))
    return False


def run(directory):
    directory = Path(directory)
    manifest = json.loads((directory / 'manifest.json').read_text())
    capture = directory / 'traffic.pcap'
    if sha(capture) != manifest['pcap_sha256']:
        raise ValueError('Capture hash mismatch')
    destination = directory / 'evaluation'
    destination.mkdir(exist_ok=False)
    rows = []
    control_ports = None
    if manifest['attack_type'] == 'Benign' and verified_campaign(manifest, directory):
        authentication = json.loads((directory / 'authentication.json').read_text())
        control_ports = {int(a['ssh_connection'].split()[1]) for a in authentication['attempts']}
    for flow in extract_flows(capture):
        rows.append({**compute_features(flow), 'flow_fingerprint': flow_fingerprint(flow),
                     'src_ip': flow.src, 'dst_ip': flow.dst, 'src_port': flow.sport, 'dst_port': flow.dport,
                     'protocol': flow.proto, 'flow_start': flow.first, 'flow_end': flow.last,
                     'monitor_scope': not (flow.proto == 6 and (flow.sport == 5000 or flow.dport == 5000)),
                     'remote_initiated': flow.src == manifest['source_public_ip'],
                     'campaign_attributed': control_ports is None or flow.sport in control_ports,
                     'campaign_id': manifest['campaign_id'], 'split': manifest['split']})
    features = pd.DataFrame(rows)
    if features.empty:
        raise ValueError('Capture contains no supported flows; no detection claim is possible')
    features.to_csv(destination / 'flow_features.csv', index=False)
    X = features[FEATURES].to_numpy(float)
    bundles = {'production': ROOT / 'src/detect/ml_classifier/models',
               'candidate': ROOT / 'models/experiments/ssh_audited_candidate_20261114'}
    summary = {'campaign_id': manifest['campaign_id'], 'campaign_attack_type': manifest['attack_type'],
               'pcap_sha256': manifest['pcap_sha256'], 'captured_flows': len(features),
               'in_scope_remote_flows': int((features.monitor_scope & features.remote_initiated & features.campaign_attributed).sum()),
               'scope': 'Offline replay of a real Kali-to-EC2 campaign; does not assert dashboard detection.',
               'label_caveat': 'Campaign intent is known; individual flows have no independent application-level attack labels.',
               'bundles': {}}
    label_validated = verified_campaign(manifest, directory)
    summary['campaign_evidence_validated'] = label_validated
    predictions = []
    for name, path in bundles.items():
        files = {n: path / (n + '.pkl') for n in ['classifier', 'scaler', 'attack_classifier']}
        hashes = {n: sha(p) for n, p in files.items()}
        loaded = {n: pickle.loads(p.read_bytes()) for n, p in files.items()}
        scaled = loaded['scaler'].transform(X)
        risk = loaded['classifier'].predict(scaled)
        attack = loaded['attack_classifier'].predict(scaled)
        probs = loaded['classifier'].predict_proba(scaled)
        relevant = features.monitor_scope & features.remote_initiated & features.campaign_attributed
        mask = relevant.to_numpy()
        gated = np.where(risk != 0, attack, 'Benign')
        summary['bundles'][name] = {'artifact_hashes': hashes,
            'in_scope_risk_counts': {str(c): int((risk[mask] == c).sum()) for c in [0, 1, 2]},
            'any_in_scope_flow_flagged': bool((risk[mask] != 0).any()),
            'any_in_scope_flow_correct_risk_and_type': bool(((risk[mask] == manifest['expected_risk']) & (gated[mask] == manifest['attack_type'])).any()) if label_validated else None,
            'in_scope_gated_types': pd.Series(gated[mask]).value_counts().to_dict()}
        for i, flow in features.iterrows():
            record = {'model': name, 'flow_fingerprint': flow.flow_fingerprint,
                      'src_port': int(flow.src_port), 'dst_port': int(flow.dst_port),
                      'monitor_scope': bool(flow.monitor_scope), 'remote_initiated': bool(flow.remote_initiated),
                      'campaign_attributed': bool(flow.campaign_attributed),
                      'risk': int(risk[i]), 'ungated_attack': str(attack[i]),
                      'gated_attack': str(gated[i]) if risk[i] else None}
            record.update({f'p_{int(c)}': float(probs[i, j]) for j, c in enumerate(loaded['classifier'].classes_)})
            predictions.append(record)
        if hashes != {n: sha(p) for n, p in files.items()}:
            raise AssertionError('Model artifacts changed during evaluation')
    pd.DataFrame(predictions).to_csv(destination / 'predictions.csv', index=False)
    (destination / 'summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory')
    run(parser.parse_args().directory)
