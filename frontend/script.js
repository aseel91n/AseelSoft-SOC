"use strict";
const $=id=>document.getElementById(id), content=$('content');
let page='overview',sessionInfo,snapshot,seq=0,historyIds=[],dirty=false;
const date=t=>new Date(t*1000).toLocaleString('en-GB',{hour12:false,timeZone:'Asia/Riyadh'});
function tick(i){
 const d=new Date((snapshot.start+i*(snapshot.end-snapshot.start)/24)*1000);
 return ['7d','30d'].includes($('period').value)?d.toLocaleDateString('en-GB',{day:'2-digit',month:'short',timeZone:'Asia/Riyadh'}):d.toLocaleTimeString('en-GB',{timeZone:'Asia/Riyadh',hour:'2-digit',minute:'2-digit'});
}
function el(tag,text,cls){
 const node=document.createElement(tag);
 if(text!=null)node.textContent=text;
 if(cls)node.className=cls;
 return node;
}
function button(title,fn){
 const b=el('button',title,'action');b.onclick=fn;return b;
}
async function api(path,opts={}){
 const r=await fetch('/api/'+path,{cache:'no-store',signal:AbortSignal.timeout(10000),...opts});
 if(r.status===401)location.replace('/login');
 if(!r.ok)throw Error('Request failed · HTTP '+r.status);
 return r.json();
}
function panel(title,desc){
 const p=el('section',null,'panel'), h=el('div',null,'panel-header');
 h.append(el('h2',title),el('span',desc));p.append(h);content.append(p);return p;
}
function grid(rows){
 const g=el('section',null,'stats-grid');
 for(const [name,n,desc,css] of rows){
 const card=el('article',null,'stat-card '+(css||''));
 card.append(el('p',name),el('h2',n??'—'),el('span',desc));g.append(card);
 }
 content.append(g);
}
function table(title,desc,heads,rows){
 const p=panel(title,desc);
 if(!rows.length){p.append(el('p','No data in this period','empty'));return p;}
 const wrap=el('div',null,'table-wrapper'),t=el('table'),head=t.createTHead().insertRow(),body=t.createTBody();
 heads.forEach(x=>head.append(el('th',x)));
 for(const row of rows){
 const tr=body.insertRow();
 for(const x of row){
 const td=tr.insertCell();
 if(x instanceof Node)td.append(x);else td.textContent=x??'—';
 if(['Critical','High','Check failed'].includes(x))td.className='urgent';
 if(['Medium','Investigating','Stale'].includes(x))td.className='amber';
 }}
 wrap.append(t);p.append(wrap);return p;
}
function availability(){
 const rows=snapshot.health.map(h=>[h.site,h.state,h.ts?date(h.ts):'—',h.status===0?'Timeout':h.status,h.ms==null?'—':h.ms+' ms',h.samples?h.uptime+'%':'—',h.samples||'—']);
 table('Website availability','External checks disabled',['Site','State','Last check','HTTP','Latency','Uptime','Checks'],rows);
}
function incidents(){
 const rows=snapshot.incidents.map(i=>{
 const edit=el('details'),fields=el('div',null,'fields');
 edit.append(el('summary','#'+i.id+' · '+i.state),fields);
 fields.append(el('p','First observed '+date(i.first)+' · '+(privateMode?'Hidden':i.source)));
 if(sessionInfo.role==='Admin'){
 const select=el('select'),note=el('textarea'),status=el('span');
 select.setAttribute('aria-label','Incident status');
 for(const s of ['Open','Investigating','Resolved','False Positive','Closed'])select.add(new Option(s,s,false,i.state===s));
 note.maxLength=300;note.placeholder='Analyst notes · no personal data';note.value=i.note;note.hidden=privateMode;
 fields.append(select,note,button('Save changes',async()=>{
 try{
 await api('incidents/'+i.id,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':sessionInfo.csrf_token},body:JSON.stringify({state:select.value,note:note.value})});
 dirty=false;refresh();
 }catch(e){status.textContent=e.message;}
 }),status);
 }else if(!privateMode)fields.append(el('p',i.note));
 return [date(i.last),i.site,i.kind,i.severity,i.hits,edit];
 });
 table('Incident register','Latest 100 · select a case to review',['Last seen','Site','Reason','Severity','Alerts','Case'],rows);
}
function display(logs,audit){
 content.replaceChildren();
 const s=snapshot,has=s.sites.length>0;
 const sum=k=>has&&s.sites.every(x=>x[k]!=null)?s.sites.reduce((a,b)=>a+b[k],0):null;
 if(['overview','traffic','reports'].includes(page)){
 grid([['Total requests',sum('requests'),'All HTTP methods'],['Entry views',sum('views'),'Successful entry GETs'],['Flagged',sum('flagged'),'Potential threats','warning'],['Server errors',sum('errors'),'HTTP 5xx','danger']]);
 grid([['Source IDs',has?s.unique:null,'Per sample or session / UTC day'],['Forbidden',sum('forbidden'),'HTTP 403'],['Not found',sum('missing'),'HTTP 404'],['Internal errors',sum('error500'),'HTTP 500']]);
 if(page!=='reports'){
 const p=panel('Traffic activity','24 intervals · KSA (UTC+3)');
 if(has){const cv=el('canvas');cv.id='trafficChart';p.append(cv);drawChart();}
 else p.append(el('p','No records for the selected scope and time range.','empty'));
 }
 table('HTTP responses','Synthetic traffic',['Site','HTTP','Requests'],s.responses.map(r=>[r.site,r.status,r.n]));
 if(page==='overview')availability();
 if(page!=='overview'){
 const p=table('Site comparison','Aggregated on the server',['Site','Requests','Views','Flagged','5xx','Last event'],s.sites.map(r=>[r.site,r.requests,r.views,r.flagged,r.errors,date(r.latest)]));
 if(page==='reports')p.append(button('Export summary · JSON',()=>{
 const url=URL.createObjectURL(new Blob([JSON.stringify({mode:'synthetic-demo',start:s.start,end:s.end,sites:s.sites,health:s.health},null,2)],{type:'application/json'}));
 const a=el('a');a.href=url;a.download='AseelSoft-summary.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
 }));
 }}
 if(logs){
 const p=table(page==='logs'?'Server logs':'Security events & HTTP errors','Newest first · masked networks',['Time','Site','Network','Request','HTTP','Reason','Severity'],logs.rows.map(r=>[date(r.ts),r.site,privateMode?'Hidden':r.mask,r.method+' · '+r.category,r.status,r.kind,r.severity]));
 if(historyIds.length)p.append(button('Newer',()=>{historyIds.pop();refresh();}));
 if(logs.more)p.append(button('Older',()=>{historyIds.push(logs.rows.at(-1).id);refresh();}));
 }
 if(page==='health'){
 availability();
 table('Check history','Latest 20 per site',['Time','Site','HTTP','Latency'],s.health.flatMap(h=>h.recent.map(r=>[date(r.ts),h.site,r.status||'Timeout',r.ms+' ms'])));
 }
 if(page==='ip')table('IP analysis','Synthetic IDs · top 50',['Network','Pseudonym','Requests','Flagged'],s.sources.map(r=>[privateMode?'Hidden':r.mask,privateMode?'Hidden':r.source,r.requests,r.flagged]));
 if(page==='incidents')incidents();
 if(page==='audit')table('Access history','Dashboard-wide · latest 500',['KSA','Action','Account'],audit.map(a=>[date(Date.parse(a.timestamp)/1000),a.event,privateMode?'Hidden':a.username]));
 if(page==='settings'){
 const p=panel('Local preferences','This browser only');
 const input=el('select');
 for(const n of [15,30,60,0])input.add(new Option(n?n+' seconds':'Manual',n,false,n===interval));
 input.onchange=()=>{interval=Number(input.value);localStorage.setItem('soc3.interval',interval);schedule();};
 p.append(el('p','Dashboard refresh interval · reads the local database only','empty'),input,el('p','History resets on restart · Session: 30 minutes · No external notifications','empty'));
 }
}
function showSync(){
 $('banner').textContent='Demo · Synthetic events only · Local memory · '+(interval?'Refresh every '+interval+'s':'Manual refresh');
}
async function refresh(){
 const ticket=++seq,q=new URLSearchParams({site:$('site').value,period:$('period').value});
 const cursor=historyIds.length?'&before='+historyIds.at(-1):'';
 try{
 const [s,logs,audit,analysis]=await Promise.all([api('summary?'+q),['overview','events','logs'].includes(page)?api('logs?'+q+cursor+(page==='logs'?'':'&alerts=1')):null,page==='audit'?api('audit'):null,advancedPage()?loadAnalysis():null]);
 if(ticket!==seq)return;
 if(dirty||content.querySelector('details[open]')){showSync(s);return;}
 snapshot=s; if(analysis)renderAnalysis(analysis);else display(logs,audit);
 showSync(s);
 $('updated').textContent='Local refresh · '+new Date().toLocaleTimeString('en-GB',{timeZone:'Asia/Riyadh'})+' KSA';
 }catch(e){if(ticket===seq){content.replaceChildren();$('banner').textContent='Local data unavailable · '+e.message;$('updated').textContent='';}}
}
let interval=Number(localStorage.getItem('soc3.interval')??15),timer;
if(![0,15,30,60].includes(interval))interval=15;
function schedule(){
 clearInterval(timer);
 if(interval)timer=setInterval(()=>{if(!document.hidden)refresh();},interval*1000);
}
function reset(){
 dirty=false;historyIds=[];analysisOffset=0;updatePrivacy();content.replaceChildren();refresh();
}
async function start(){
 sessionInfo=await api('session');
 $('logoutToken').value=sessionInfo.csrf_token;$('logoutBtn').disabled=false;
 setupAnalysis();updatePrivacy();$('role').textContent=sessionInfo.role;
 for(const b of document.querySelectorAll('.nav-item')){
 if(b.dataset.page==='audit'&&sessionInfo.role!=='Admin')b.hidden=true;
 b.onclick=()=>{
 if(dirty&&!confirm('Discard unsaved case edits?'))return;
 document.querySelector('.nav-item.active').classList.remove('active');b.classList.add('active');
 page=b.dataset.page;$('title').textContent=page==='overview'?'Security Overview':b.textContent.trim();reset();
 };
 }
 for(const select of [$('site'),$('period')]){
 let previous=select.value;
 select.onchange=()=>{if(dirty&&!confirm('Discard unsaved case edits?')){select.value=previous;return;} previous=select.value;reset();};
 }
 $('refreshBtn').onclick=()=>{if(!dirty||confirm('Discard unsaved case edits?'))reset();};
 content.addEventListener('input',()=>{if(page==='incidents')dirty=true;});
 window.addEventListener('resize',()=>{if(snapshot)drawChart();});
 setTimeout(()=>location.replace('/login'),sessionInfo.remaining*1000);
 document.addEventListener('visibilitychange',()=>{if(!document.hidden&&interval)refresh();});
 await refresh();schedule();
}
start().catch(()=>{$('banner').textContent='Session unavailable. Sign in again.';});
