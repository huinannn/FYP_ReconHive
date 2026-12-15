// Downloads only the actual retained packets for one exact flow ID.
async function bindFlowPcap(button, flowId) {
  const token=button.dataset.pcapToken=String((Number(button.dataset.pcapToken)||0)+1);
  button.disabled=true;button.onclick=null;button.textContent='PCAP unavailable';
  button.title='No retained live packets. Older and demo flows cannot be reconstructed.';
  if(!flowId)return;
  try {
    const meta=await api(`/api/flows/${flowId}/pcap?info=1`);
    if(button.dataset.pcapToken!==token)return;
    if(!meta.available){button.title=meta.reason;return;}
    button.disabled=false;button.textContent=meta.partial?'Download partial PCAP':'Download PCAP';
    button.title=`${meta.packets} of ${meta.flow_packets} flow packets retained. Raw IPv4 capture. Expires ${new Date(meta.expires*1000).toLocaleString('en-GB')}.`;
    button.onclick=async()=>{
      button.disabled=true;
      try {
        const response=await fetch(`/api/flows/${flowId}/pcap`);
        if(!response.ok){const data=await response.json();throw new Error(data.error||'PCAP download unavailable');}
        const url=URL.createObjectURL(await response.blob()),link=document.createElement('a');
        link.href=url;link.download=`reconhive-flow-${flowId}.pcap`;document.body.append(link);link.click();link.remove();
        setTimeout(()=>URL.revokeObjectURL(url),1000);
      }catch(error){toast(error.message,'high');}
      finally{if(button.dataset.pcapToken===token)button.disabled=false;}
    };
  }catch(error){if(button.dataset.pcapToken===token)button.title='Unable to check retained packets. Reopen this flow to retry.';}
}
