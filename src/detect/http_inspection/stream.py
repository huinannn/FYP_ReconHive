"""Bounded TCP header reassembly. Requires SYN; no TLS or HTTP body inspection."""
from collections import OrderedDict
import hashlib
import threading


class HTTPStreams:
    def __init__(self,detector,store,ports=(80,8080,8000,8888),max_connections=128,max_header=16384,idle_timeout=5.):
        self.detector,self.store=detector,store
        self.ports=frozenset(ports);self.max_connections=max_connections
        self.max_header=max_header;self.idle_timeout=idle_timeout
        self.states=OrderedDict();self.lock=threading.RLock()
        self.counts={'requests_inspected':0,'findings':0,'unsupported':0,'evicted':0,'errors':0}

    def expire(self,now):
        with self.lock:
            for key,state in list(self.states.items()):
                if now-state['last']>self.idle_timeout:self.states.pop(key,None)

    def snapshot(self):
        with self.lock:return {**self.counts,'active_connections':len(self.states),
                               'buffer_bytes':sum(len(s['data'])+len(s['seen']) for s in self.states.values())}

    def feed(self,ts,src,sport,dst,dport,proto,packet):
        if proto!=6 or dport not in self.ports or not packet:return
        data=bytes(packet)
        if len(data)<40 or data[0]>>4!=4:return
        ihl=(data[0]&15)*4
        total=int.from_bytes(data[2:4],'big')
        if ihl<20 or total>len(data) or total<ihl+20 or data[9]!=6:return
        if int.from_bytes(data[6:8],'big')&0x3fff:return
        tcp=data[ihl:total];offset=(tcp[12]>>4)*4
        if offset<20 or offset>len(tcp):return
        seq=int.from_bytes(tcp[4:8],'big');flags=tcp[13]
        payload=tcp[offset:];syn=bool(flags&2) and not bool(flags&16)
        key=(src,sport,dst,dport)
        with self.lock:
            self.expire(ts)
            state=self.states.get(key)
            if syn:
                if state and state['syn_seq']==seq:return  # SYN retransmission
                if len(self.states)>=self.max_connections:
                    self.states.popitem(last=False);self.counts['evicted']+=1
                state={'syn_seq':seq,'syn_time':ts,'base':(seq+1)&0xffffffff,'last':ts,
                       'data':bytearray(),'seen':bytearray(),'consumed':0,'stopped':False,'request_ts':None}
                self.states[key]=state
            if not state:
                if payload:self.counts['unsupported']+=1
                return
            self.states.move_to_end(key);state['last']=max(ts,state['last'])
            if state['stopped']:return
            if not payload:return
            actual_seq=(seq+1)&0xffffffff if syn else seq
            start=(actual_seq-state['base'])&0xffffffff
            if start>=0x80000000:
                # Retransmission entirely before the consumed request prefix.
                old=(state['base']-actual_seq)&0xffffffff
                if old>=len(payload):return
                payload=payload[old:];start=0
            end=start+len(payload)
            if end>self.max_header:
                state['stopped']=True;self.counts['unsupported']+=1;return
            extra=end-len(state['data'])
            if extra>0:state['data'].extend(b'\0'*extra);state['seen'].extend(b'\0'*extra)
            if state['request_ts'] is None:state['request_ts']=ts
            for index,value in enumerate(payload,start):
                if state['seen'][index] and state['data'][index]!=value:
                    state['stopped']=True;self.counts['unsupported']+=1;return
                state['data'][index]=value;state['seen'][index]=1
            while not state['stopped']:
                contiguous=state['seen'].find(0)
                if contiguous<0:contiguous=len(state['seen'])
                prefix=bytes(state['data'][:contiguous]);boundary=prefix.find(b'\r\n\r\n')
                if boundary<0:break
                length=boundary+4;raw=prefix[:length]
                try:
                    lines=raw.split(b'\r\n');method,uri,version=lines[0].split(b' ')
                    if method not in (b'GET',b'HEAD',b'POST',b'PUT',b'PATCH',b'DELETE',b'OPTIONS') or version not in (b'HTTP/1.0',b'HTTP/1.1'):
                        raise ValueError('Not supported plaintext HTTP')
                    headers=[]
                    for line in lines[1:-2]:
                        name,separator,value=line.partition(b':')
                        if not separator:raise ValueError('Malformed headers')
                        headers.append((name.strip().lower(),value.strip()))
                    sizes=[int(value) for name,value in headers if name==b'content-length']
                    if len(sizes)>1 or any(n<0 for n in sizes) or any(name==b'transfer-encoding' for name,_ in headers):
                        raise ValueError('Ambiguous/body framing is unsupported')
                    decision=self.detector.inspect(uri.decode('ascii'))
                except (ValueError,UnicodeDecodeError):
                    state['stopped']=True;self.counts['unsupported']+=1;break
                if decision['status']=='inspected':
                    self.counts['requests_inspected']+=1
                    if decision.get('findings'):
                        from .evidence import request_snapshot
                        snapshot=request_snapshot(uri.decode('ascii'),method.decode('ascii'),version.decode('ascii'))
                        by_subtype={}
                        for item in decision['findings']:
                            by_subtype.setdefault(item.get('subtype','SQL Injection'),[]).append(item)
                        for subtype,items in by_subtype.items():   # one stored finding per attack subtype
                            identity=(key,state['syn_seq'],round(state['syn_time'],6),state['consumed'],subtype)
                            finding={'request_key':hashlib.sha256(repr(identity).encode()).hexdigest(),
                                'ts':state['request_ts'],'src_ip':src,'src_port':sport,'dst_ip':dst,'dst_port':dport,
                                'method':method.decode('ascii'),'endpoint':decision['endpoint'],
                                'evidence':items,'source':'http_libinjection' if subtype=='SQL Injection' else 'http_pattern',
                                'severity':'high','category':'Web Attack','subtype':subtype,
                                'parser_version':decision.get('parser_version'),'request_evidence':snapshot}
                            self.store(finding);self.counts['findings']+=1
                else:self.counts['unsupported']+=1
                state['base']=(state['base']+length)&0xffffffff
                state['consumed']+=length
                del state['data'][:length];del state['seen'][:length]
                state['request_ts']=ts if state['data'] else None
                if (sizes and sizes[0]) or method not in (b'GET',b'HEAD'):
                    state['stopped']=True;self.counts['unsupported']+=1
