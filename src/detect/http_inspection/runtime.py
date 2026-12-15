"""Live adapter. Capture/parser failures never stop ML or cause containment."""
import threading
import config
from .stream import HTTPStreams
from .detector import SQLDetector
from . import store

_engine=None
_initialised=False
_failure=None
_lock=threading.RLock()


def _save_finding(finding):
    """Store the Web Attack finding, then fire the dashboard pop-up (via the DB) and a rate-limited
    email. Application-layer only: no honeypot redirect, no block, and the flow's ML risk is unchanged."""
    store.save(finding)
    try:
        from respond.alerts.email_sender import send_web_attack_email
        threading.Thread(target=send_web_attack_email,args=(finding,),daemon=True).start()
    except Exception as error:
        print(f"[HTTP] web-attack email not dispatched: {type(error).__name__}")


def engine():
    global _engine,_initialised,_failure
    with _lock:
        if not _initialised:
            _initialised=True
            if config.HTTP_INSPECTION_ENABLED:
                try:
                    _engine=HTTPStreams(SQLDetector(),_save_finding,config.HTTP_INSPECTION_PORTS-config.EXCLUDED_PORTS)
                except Exception as error:
                    _failure=type(error).__name__
        return _engine


def observe(ts,src,sport,dst,dport,proto,packet):
    if not config.HTTP_INSPECTION_ENABLED or not packet or proto!=6 or dport not in config.HTTP_INSPECTION_PORTS:return
    current=engine()
    if current:
        try:current.feed(ts,src,sport,dst,dport,proto,packet)
        except Exception:
            with current.lock:current.counts['errors']+=1


def link_flow(flow,flow_id):
    if (not config.HTTP_INSPECTION_ENABLED or flow.proto!=6
            or flow.dport not in config.HTTP_INSPECTION_PORTS-config.EXCLUDED_PORTS):return
    try:store.link_flow(flow,flow_id)
    except Exception:
        current=engine()
        if current:
            with current.lock:current.counts['errors']+=1


def expire(now):
    if _engine:_engine.expire(now)


def status():
    current=engine() if config.HTTP_INSPECTION_ENABLED else None
    return {'enabled':config.HTTP_INSPECTION_ENABLED,'available':current is not None,
            'state':'ready' if current else 'disabled' if not config.HTTP_INSPECTION_ENABLED else 'unavailable',
            'parser':'libinjection','version':current.detector.version if current else None,
            'source':'http_libinjection','ports':sorted(config.HTTP_INSPECTION_PORTS-config.EXCLUDED_PORTS),
            'coverage':'Plain HTTP query parameters on captured connections; HTTPS and request bodies are not inspected.',
            'severity_policy':'Suspected SQL injection is High severity; this is not an ML risk score or confidence.',
            'automatic_actions':False,'reason':_failure,'counters':current.snapshot() if current else {}}
