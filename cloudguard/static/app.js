const $ = id => document.getElementById(id);
const icons = {
  grid:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  shield:'M12 2 3 6v6q1 6 9 10 8-4 9-10V6zM12 8v4m0 4h.01',
  history:'M3 4v6h6M3 10a9 9 0 1 1 2 8M12 7v6l3 2',
  book:'M12 6Q7 3 2 5v14q5-2 10 1 5-3 10-1V5q-5-2-10 1v14',
  server:'M3 3h18v7H3zM3 14h18v7H3zM7 6v1m0 10v1',
  globe:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M2 12h20M12 2q-9 10 0 20 9-10 0-20',
  download:'M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5',down:'m6 9 6 6 6-6',
  play:'M6 4v16l13-8z',search:'M18 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0m-2 6 5 5',
  arrow:'M12 3v17m-6-6 6 6 6-6',left:'m15 6-6 6 6 6',right:'m9 6 6 6-6 6',x:'M6 6l12 12M6 18 18 6',
  S3:'M3 6a9 3 0 1 0 18 0A9 3 0 1 0 3 6l2 13q7 4 14 0l2-13M5 14q7 3 14 0',
  IAM:'M6 10h12q2 0 2 2v8H4v-8q0-2 2-2M8 10V7a4 4 0 0 1 8 0v3M12 14v2',
  EC2:'M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3'
};
const icon = name => `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${icons[name]}"/></svg>`;
document.querySelectorAll('[data-icon]').forEach(el => el.innerHTML = icon(el.dataset.icon));
const levels = ['Critical','High','Medium','Low'];
const services = ['S3','IAM','EC2'];
levels.forEach(l => $('severity').add(new Option(l,l)));
services.forEach(s => $('service').add(new Option(s,s)));
const escapeText = value => String(value).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const when = iso => new Date(iso).toLocaleString(undefined,{dateStyle:'medium',timeStyle:'medium'});
const dot = l => `<span class="dot" style="--color:var(--${l})"></span>`;
const pill = l => `<span class="pill ${l}">${dot(l)}${l}</span>`;
const service = s => `<span class="svc"><span class="tile ${s}">${icon(s)}</span>${s}</span>`;
const sum = obj => Object.values(obj).reduce((a,b) => a+b,0);
let current, meta, page=0, reverse=false, busy=false;
const pageSize=8;
const titles={overview:'Security overview',findings:'Findings',history:'Audit history',guide:'Audit guide'};
const section=()=>Object.hasOwn(titles,location.hash.slice(1)) ? location.hash.slice(1) : 'overview';

async function request(path='', options={}) {
  const res=await fetch('/api/scans'+path,options);
  if(!res.ok) {
    const problem=await res.json().catch(()=>({}));
    throw new Error(problem.detail || 'Unable to complete the request. Check the CloudGuard terminal.');
  }
  return res.json();
}

function statusText(message='') {
  $('status').hidden=!message;
  $('status').textContent=message;
}

function charts() {
  const total=current.findings.length;
  let cursor=0;
  const slices=[];
  $('total').textContent=total;
  $('legend').innerHTML=levels.map(l=>{
    const count=current.severity[l];
    if(count){
      const end=cursor+100*count/total;
      const gap=Math.min(.5,(end-cursor)/10);
      slices.push(`var(--${l}) ${cursor}% ${end-gap}%, white ${end-gap}% ${end}%`);
      cursor=end;
    }
    return `<button data-level="${l}">${dot(l)}${l}<b>${count}</b></button>`;
  }).join('');
  $('ring').style.background=total?'conic-gradient('+slices.join(',')+')':'#eef2f7';
  const groups=services.map(s=>({s,findings:current.findings.filter(f=>f.service===s)}));
  groups.sort((a,b)=>b.findings.length-a.findings.length);
  const max=Math.max(groups[0].findings.length,1);
  $('services').innerHTML=groups.map(({s,findings})=>{
    const bars=levels.map(l=>{
      const n=findings.filter(f=>f.severity===l).length;
      return n?`<span title="${n} ${l}" style="--color:var(--${l});width:${100*n/max}%"></span>`:'';
    }).join('');
    return `<button data-service="${s}" title="${current.counts[s]} resources inventoried">${service(s)}<span class="track">${bars}</span><b>${findings.length}</b></button>`;
  }).join('');
}

function showFinding(f){
  $('label').innerHTML=pill(f.severity)+' &nbsp; '+escapeText(f.code);
  $('content').innerHTML=`<h2>${escapeText(f.title)}</h2><code>${escapeText(f.resource)}</code>
    <h3>Evidence</h3><p>${escapeText(f.evidence)}</p>
    <h3>Risk</h3><p>${escapeText(f.risk)}</p>
    <h3>Recommended action</h3><p class="fix">${escapeText(f.remediation)}</p>`;
  $('detail').showModal();
}

function rows(){
  if(!current)return;
  const query=$('query').value.trim().toLowerCase();
  const list=current.findings.filter(f=>
    (!$('service').value || f.service===$('service').value) &&
    (!$('severity').value || f.severity===$('severity').value) &&
    [f.title,f.code,f.resource,f.service,f.evidence].join(' ').toLowerCase().includes(query));
  if(reverse)list.reverse();
  const start=page*pageSize, visible=list.slice(start,start+pageSize);
  $('matches').textContent=list.length;
  $('rows').innerHTML=visible.map(f=>`<tr><td>${pill(f.severity)}</td><td><button class="open">${escapeText(f.title)}</button></td>
    <td>${service(f.service)}</td><td><code>${escapeText(f.resource)}</code></td><td>${icon('right')}</td></tr>`).join('') ||
    '<tr><td colspan="5" class="empty">'+(current.findings.length?'No matching findings. Adjust the filters.':'No findings for evaluated resources.')+'</td></tr>';
  Array.from($('rows').rows).forEach((row,i)=>{if(visible[i])row.onclick=()=>showFinding(visible[i]);});
  $('prev').disabled=!page;
  $('next').disabled=start+visible.length>=list.length;
  $('range').textContent=list.length?`${start+1}–${start+visible.length} of ${list.length} findings`:'0 findings';
  $('sort').querySelector('svg').style.transform=reverse?'rotate(180deg)':'';
}

function showPage(){
  const view=section();
  const report=view==='overview'||view==='findings';
  $('title').textContent=titles[view];
  document.title=titles[view]+' · CloudGuard';
  document.querySelectorAll('nav a').forEach(a=>a.classList.toggle('active',a.hash==='#'+view));
  $('charts').hidden=view!=='overview'||!current;
  $('results').hidden=!report||!current;
  $('history').hidden=view!=='history';
  $('guide').hidden=view!=='guide';
  $('warnings').hidden=!report||!current?.warnings.length;
  $('export').parentElement.hidden=!report;
  $('stamp').textContent=view==='history'?'Select a saved audit to review its findings.':
    view==='guide'?'Scope, severity and account setup':current?
    `Audited ${when(current.timestamp)}  ·  ${sum(current.counts)} resources inventoried`:'';
  if(current)rows();
}

function selectAudit(report){
  current=report;
  $('account').textContent=report.account;
  $('mode').textContent=report.mode==='demo'?'Demo account':'Live AWS';
  $('mode').classList.toggle('live',report.mode==='aws');
  $('region').textContent='EC2 · '+report.region;
  $('badge').textContent=report.findings.length;
  $('warnings').querySelector('summary').textContent=`Incomplete audit · ${report.warnings.length} failed reads`;
  $('warnings').querySelector('div').textContent=report.warnings.join('\n');
  $('warnings').open=false;
  $('export').disabled=false;
  for(const format of ['json','html']){
    $(format).href='/api/scans/'+report.id+'/report/'+format;
    $(format).download='';
  }
  page=0;
  reverse=false;
  $('query').value=$('severity').value=$('service').value='';
  charts();
  showPage();
}

async function refresh(){
  meta=await request();
  const available=meta.live_enabled && meta.sdk_installed;
  $('config').elements.source[1].disabled=!available;
  $('liveHint').textContent=available?'Configured AWS credentials · EC2 in '+meta.region:
    'Start with live.cmd to enable live auditing.';
  $('audits').innerHTML=meta.scans.map(s=>`<tr><td><button class="open">${when(s.timestamp)}</button></td>
    <td>${s.mode==='aws'?'AWS':'Demo'}</td><td>${escapeText(s.account)} · ${escapeText(s.region)}</td>
    <td>${s.warnings.length?'Incomplete':'Complete'}</td><td>${sum(s.severity)}</td><td>${icon('right')}</td></tr>`).join('');
  Array.from($('audits').rows).forEach((row,i)=>row.onclick=async()=>{
    if(busy)return;
    try{
      const report=await request('/'+meta.scans[i].id);
      statusText();
      selectAudit(report);
      location.hash='overview';
    }catch(e){statusText(e.message);}
  });
}

async function run(mode,initial=false){
  if(busy)return;
  busy=true;
  $('run').disabled=true;
  statusText(mode==='aws'?'Reading AWS configuration. Large accounts can take several minutes…':'Evaluating demo data…');
  try{
    const report=await request('',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mode})});
    selectAudit(report);
    if(!initial)location.hash='overview';
    statusText();
    await refresh();
  }catch(e){statusText(e.message);}
  finally{busy=false;$('run').disabled=false;}
}

$('run').onclick=()=>{
  $('config').elements.source.value=current?.mode==='aws'&&!$('config').elements.source[1].disabled?'aws':'demo';
  $('setup').showModal();
};
$('config').onsubmit=event=>{
  event.preventDefault();
  $('setup').close();
  run($('config').elements.source.value);
};
document.querySelectorAll('.close').forEach(b=>b.onclick=()=>b.closest('dialog').close());
function toggleMenu(open){
  $('formats').hidden=!open;
  $('export').setAttribute('aria-expanded',String(open));
}
$('export').onclick=()=>toggleMenu($('formats').hidden);
document.addEventListener('click',e=>{if(!e.target.closest('#export'))toggleMenu(false);});
document.addEventListener('keydown',e=>{if(e.key==='Escape')toggleMenu(false);});
for(const id of ['query','service','severity'])$(id).oninput=()=>{page=0;rows();};
$('sort').onclick=()=>{page=0;reverse=!reverse;rows();};
$('prev').onclick=()=>{page--;rows();};
$('next').onclick=()=>{page++;rows();};
$('charts').onclick=e=>{
  const b=e.target.closest('button');
  if(!b)return;
  $('query').value='';
  $('severity').value=b.dataset.level||'';
  $('service').value=b.dataset.service||'';
  page=0;
  rows();
  $('results').scrollIntoView({block:'nearest'});
};
window.onhashchange=()=>{showPage();window.scrollTo(0,0);};
async function init(){
  showPage();
  await refresh();
  if(meta.scans.length)selectAudit(await request('/'+meta.scans[0].id));
  else await run('demo',true);
}
init().catch(e=>statusText(e.message));
