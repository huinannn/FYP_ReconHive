"""Dedicated records. Never writes ML alerts, classifications or response actions."""
import json
from database import db


def save(finding):
    fields=('request_key','ts','src_ip','src_port','dst_ip','dst_port','method','endpoint',
            'source','severity','category','subtype','evidence','parser_version','request_evidence')
    values=[json.dumps(finding.get(field,[])) if field=='evidence' else
            json.dumps(finding[field]) if field=='request_evidence' and finding.get(field) is not None
            else finding.get(field) for field in fields]
    return db.execute('INSERT OR IGNORE INTO http_findings('+','.join(fields)+') VALUES('+','.join('?' for _ in fields)+')',values).rowcount==1


def link_flow(flow,flow_id):
    if flow.proto!=6:return
    db.execute('UPDATE http_findings SET flow_id=? WHERE flow_id IS NULL '
               'AND src_ip=? AND src_port=? AND dst_ip=? AND dst_port=? AND ts>=? AND ts<=?',
               (flow_id,flow.src,flow.sport,flow.dst,flow.dport,flow.first-.001,flow.last+.001))


def list_findings(limit=100,offset=0,source_ip=None):
    limit=max(1,min(500,int(limit)));offset=max(0,min(2**31-1,int(offset)))
    where=' WHERE h.src_ip=?' if source_ip else ''
    args=[source_ip] if source_ip else []
    rows=db.query('SELECT h.*,f.risk_level AS ml_risk,f.risk_score AS ml_score, '
                  'f.confidence AS ml_confidence,f.attack_type AS ml_attack_type '
                  'FROM http_findings h LEFT JOIN flows f ON f.id=h.flow_id'+where+
                  ' ORDER BY h.ts DESC,h.id DESC LIMIT ? OFFSET ?',args+[limit,offset])
    for row in rows:
        row['evidence']=json.loads(row['evidence'])
        row['request_evidence']=json.loads(row.get('request_evidence') or 'null')
        row['status']='suspected'
        row['ml_prediction_modified']=False
    total=db.query_one('SELECT COUNT(*) AS n FROM http_findings h'+where,args)['n']
    return {'rows':rows,'total':total,'limit':limit,'offset':offset}


def _period_filter(start,end,q=''):
    where=' WHERE h.ts>=? AND h.ts<?'
    args=[start,end]
    if q:
        where+=' AND (h.src_ip LIKE ? OR h.endpoint LIKE ? OR h.subtype LIKE ?)'
        args+=['%'+q+'%']*3
    return where,args


def between(start,end,limit=None,offset=0,q=''):
    where,args=_period_filter(start,end,q)
    sql=('SELECT h.*,f.risk_level AS ml_risk,f.risk_score AS ml_score,f.confidence AS ml_confidence,'
         'f.attack_type AS ml_attack_type FROM http_findings h LEFT JOIN flows f ON f.id=h.flow_id'+where+
         ' ORDER BY h.ts DESC,h.id DESC')
    if limit is not None:sql+=' LIMIT ? OFFSET ?';args+=[limit,offset]
    rows=db.query(sql,args)
    for row in rows:row['evidence']=json.loads(row['evidence'])
    return rows


def count_between(start,end,q=''):
    where,args=_period_filter(start,end,q)
    return db.query_one('SELECT COUNT(*) AS n FROM http_findings h'+where,args)['n']
