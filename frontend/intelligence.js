"use strict";
let privateMode=true, analysisOffset=0, applied={};
const visitors=['Likely Human Visitors','Known Bots','Suspicious Automated Traffic','Unknown Traffic'];
function advancedPage(){return ['intel','visits','cases'].includes(page);}
function updatePrivacy(){
 $('user').textContent=privateMode?'Local account':sessionInfo.username;
 $('privacy').textContent=privateMode?'Privacy On':'Privacy Off';
 $('privacy').setAttribute('aria-pressed',String(privateMode));
 $('privacy').disabled=sessionInfo.role!=='Admin';
 $('ipLabel').hidden=privateMode;
 $('advanced').hidden=!advancedPage();
 $('periodLabel').hidden=advancedPage();
 if(privateMode){$('advanced').elements.ip.value='';delete applied.ip;}
}
function setupAnalysis(){
 const form=$('advanced');
 const options={visitor:visitors,device:['Mobile','Tablet','Desktop','Unknown'],
   severity:['Info','Low','Medium','High','Critical'],
   attack:['Git Repository Scanning','Environment File Scanning','API Credential Scanning',
   'WordPress Scanning','Automated Reconnaissance','Directory and File Probing','Brute Force Indicators',
   'Potential SQL Injection','Potential XSS','Potential Path Traversal']};
 for(const [k,values] of Object.entries(options)){
   form.elements[k].add(new Option('All',''));
   values.forEach(v=>form.elements[k].add(new Option(v,v)));
 }
 $('privacy').onclick=()=>{
   if(dirty&&!confirm('Discard unsaved case edits?'))return;
   privateMode=!privateMode;reset();
 };
 form.onsubmit=e=>{e.preventDefault();applied=Object.fromEntries(new FormData(form));reset();};
 $('clearFilters').onclick=()=>{form.reset();$('site').value='all';form.requestSubmit();};
 $('bloomWindow').onclick=()=>{
   form.reset();$('site').value='bloom';
   form.elements.visitor.value=visitors[0];form.requestSubmit();
 };
}
function loadAnalysis(){
 return api('intelligence',{method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({...applied,site:$('site').value,reveal:privateMode?'0':'1',offset:String(analysisOffset)})});
}
function investigation(c){
 if(sessionInfo.role!=='Admin')return c.state;
 const box=el('div'),select=el('select'),status=el('span');
 select.setAttribute('aria-label','Investigation '+c.id);
 for(const s of ['Open','Investigating','Resolved','False Positive','Closed'])
   select.add(new Option(s,s,false,s===c.state));
 select.onchange=async()=>{
   select.disabled=true;
   try{
    await api('investigate/'+c.id.slice(1),{method:'POST',
     headers:{'Content-Type':'application/json','X-CSRF-Token':sessionInfo.csrf_token},
     body:JSON.stringify({state:select.value})});
    c.state=select.value;status.textContent=' Saved';
   }catch(e){status.textContent=e.message;select.value=c.state;}
   finally{select.disabled=false;}
 };
 box.append(select,status);return box;
}
function renderAnalysis(r){
 content.replaceChildren();
 const cases=page==='cases';
 grid([['Requests',r.requests,'Matching HTTP records'],['Entry views',r.views,'Successful entry GETs'],
   ['Estimated sessions',r.sessions,'All traffic · 30 min inactivity'],['Investigations',r.caseCount,'Matching cases','warning']]);
 const info=panel('Selected history · KSA (UTC+3)','Synthetic traffic');
 info.append(el('p',(applied.from||'Earliest available')+' → '+(applied.to||'Latest available')+
   ' · Sessions are estimates, not people. Gaps in collection can affect totals. Classification uses surrounding activity.','empty'));
 if(page==='intel'){
   grid(visitors.map((v,i)=>[v,r.counts[v]||0,'Requests · '+(r.requests?((r.counts[v]||0)*100/r.requests).toFixed(1):'0')+'%',i===2?'warning':'']));
 }
 let p;
 if(cases){
   p=table('Incident management','Filtered evidence · scanning does not establish compromise',
    ['Incident ID','Source IP','Site','Severity','First seen','Last seen','Requests','Attack category','Evidence','Investigation status'],
    r.cases.map(c=>[c.id,c.ip,c.site,c.severity,date(c.first),date(c.last),c.hits,c.attack,
      Object.keys(c.evidence).join(', ')+' / '+Object.entries(c.codes).map(([code,n])=>'HTTP '+code+' × '+n).join(' · '),investigation(c)]));
 }else{
   p=table('Visitor analytics','One row per estimated session · crawler names are unverified',
    ['First seen','Last seen','Site','Requests','Entry views','Classification','Confidence','Reason','Device','OS','Browser','HTTP','Source IP','Origin'],
    r.visits.map(v=>[date(v.first),date(v.last),v.site,v.requests,v.views,v.visitor,v.confidence,v.reason,
       v.device,v.os,v.browser,v.http.join(', '),v.ip,v.origin]));
 }
 const total=cases?r.caseCount:r.sessions;
 function move(n){analysisOffset+=n;refresh();}
 if(analysisOffset)p.append(button('Previous',()=>move(-100)));
 if(analysisOffset+100<total)p.append(button('Next',()=>move(100)));
 p.append(button('Export page · masked JSON',()=>{
   const rows=(cases?r.cases:r.visits).map(({ip,...row})=>({...row,first:date(row.first),last:date(row.last)}));
   const url=URL.createObjectURL(new Blob([JSON.stringify({mode:'synthetic-demo',zone:'Asia/Riyadh',offset:analysisOffset,total,rows},null,2)],{type:'application/json'}));
   const a=el('a');a.href=url;a.download='AseelSoft-'+page+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
 }));
}
