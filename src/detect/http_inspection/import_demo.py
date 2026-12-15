"""Import a verified saved-capture database into the LOCAL Windows demo only.

Preserves packet timestamps, prediction values and HTTP request keys. Does not
run detection, send mail, invoke containment or change models. No UI replay label.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3

from config import DB_PATH
from database import db

ROOT = Path(__file__).resolve().parents[2]


def merge(source, destination):
    """Append atomically; request keys and a durable batch key prevent duplicates."""
    source.row_factory = sqlite3.Row
    findings = list(source.execute('SELECT * FROM http_findings ORDER BY id'))
    flows = list(source.execute('SELECT * FROM flows ORDER BY id'))
    # Identity uses saved request keys, so copying/checkpointing the DB cannot
    # change the batch identity. Reject unresolved findings before writing.
    ids = {r['id'] for r in flows}
    if any(r['flow_id'] is not None and r['flow_id'] not in ids for r in findings):
        raise ValueError('Source has broken flow links')
    key = 'demo_http_import:' + hashlib.sha256(
        '\n'.join(sorted(r['request_key'] for r in findings)).encode()).hexdigest()
    if not findings:
        raise ValueError('Source has no findings')
    destination.execute('BEGIN IMMEDIATE')
    try:
        if destination.execute('SELECT 1 FROM settings WHERE key=?', (key,)).fetchone():
            destination.rollback()
            return {'already_imported': True, 'flows': 0, 'findings': 0}
        existing = {r[0] for r in destination.execute('SELECT request_key FROM http_findings')}
        if any(r['request_key'] in existing for r in findings):
            raise ValueError('Partially overlapping batch; manual review required')
        mapping = {}
        for table, rows in [('flows', flows), ('http_findings', findings)]:
            for row in rows:
                values = dict(row)
                old_id = values.pop('id')
                if table == 'http_findings' and values['flow_id'] is not None:
                    values['flow_id'] = mapping[values['flow_id']]
                # Column identifiers come only from these fixed source tables.
                columns = ','.join('"' + c.replace('"', '""') + '"' for c in values)
                cursor = destination.execute(
                    f'INSERT INTO {table} ({columns}) VALUES ({",".join("?" for _ in values)})',
                    tuple(values.values()))
                if table == 'flows':
                    mapping[old_id] = cursor.lastrowid
        result = {'flows': len(flows), 'findings': len(findings),
                  'original_timestamps_preserved': True}
        destination.execute('INSERT INTO settings(key,value) VALUES (?,?)', (key, json.dumps(result)))
        destination.commit()
        return result
    except Exception:
        destination.rollback()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    args = parser.parse_args()
    source, target = args.source.resolve(), Path(DB_PATH).resolve()
    if os.name != 'nt' or target != (ROOT / 'database/reconhive.db').resolve():
        raise ValueError('Only the original local Windows demo database is allowed')
    workspace = ROOT.parent
    if not source.is_relative_to(workspace / 'models/evaluations') or source == target:
        raise ValueError('Source must be a saved evaluation database inside this workspace')
    with sqlite3.connect(source.as_uri() + '?mode=ro', uri=True) as incoming:
        with db._lock:
            connection = db._connect()
            connection.commit()
            print(json.dumps(merge(incoming, connection), indent=2))


if __name__ == '__main__':
    main()
