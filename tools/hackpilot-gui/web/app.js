'use strict';
// ---- estado local de la UI ----
const UI = { cwd: '~', ports: [], findings: [], ip: null, name: null, running: false };
const svcName = {};
const hasBackend = () => !!(window.pywebview && window.pywebview.api);
const api = () => window.pywebview.api;

const $ = s => document.querySelector(s);
const el = (h) => { const d = document.createElement('div'); d.innerHTML = h; return d.firstElementChild; };

// ---- terminal ----
const body = $('#termbody'), cmdIn = $('#cmd'), ps = $('#ps'), runEl = $('#running');
const esc = s => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
function termLine(cls, s){ const d=document.createElement('div'); d.className=cls; d.innerHTML=esc(s); body.appendChild(d); body.scrollTop=body.scrollHeight; }
function setRunning(v){ UI.running=v; runEl.classList.toggle('hide',!v); }

const history=[]; let hidx=0;
cmdIn.addEventListener('keydown', e=>{
  if(e.key==='Enter'){
    const v=cmdIn.value.trim(); if(!v) return;
    history.push(v); hidx=history.length;
    termLine('p', promptStr());
    termLine('cmd', '$ '+v);
    cmdIn.value='';
    runCmd(v);
  } else if(e.key==='ArrowUp'){ if(history.length){ hidx=Math.max(0,hidx-1); cmdIn.value=history[hidx]||''; e.preventDefault(); } }
  else if(e.key==='ArrowDown'){ if(history.length){ hidx=Math.min(history.length,hidx+1); cmdIn.value=history[hidx]||''; e.preventDefault(); } }
  else if(e.key==='c' && e.ctrlKey){ if(UI.running){ if(hasBackend()) api().cancel(); setRunning(false); termLine('m','^C'); } }
});
function promptStr(){ const base=UI.cwd.split('/').pop()||UI.cwd; return base+' ❯'; }

function launch(c){ history.push(c); hidx=history.length; termLine('p',promptStr()); termLine('cmd','$ '+c); runCmd(c); }
function runCmd(v){
  if(hasBackend()){
    if(v.split(' ')[0]==='ia'){ api().ask_ai(v.slice(3)); return; }
    setRunning(true); api().run_command(v); return;
  }
  // ---- fallback demo (sin backend, p. ej. en navegador) ----
  const k=v.split(' ')[0];
  if(k==='clear'){ body.innerHTML=''; return; }
  if(k==='nmap'){ termLine('out','Starting Nmap 7.95 ...'); termLine('out','22/tcp open ssh'); termLine('out','80/tcp open http'); hpOn('service',{port:'22',svc:'ssh'}); hpOn('service',{port:'80',svc:'http'}); termLine('m','— demo (sin backend) —'); return; }
  termLine('m', k+': demo de interfaz (ejecuta de verdad al abrir con python3 app.py)');
}

// ---- puente backend → UI ----
window.hpOn = function(event, p){
  if(event==='line'){ termLine(p.t==='cmd'?'cmd':(p.t==='err'?'err':'out'), p.t==='cmd'?('$ '+p.s):p.s); }
  else if(event==='done'){ setRunning(false); termLine('m','— fin (exit '+p.code+') —'); }
  else if(event==='cwd'){ UI.cwd=p; ps.textContent=promptStr(); }
  else if(event==='clear'){ body.innerHTML=''; }
  else if(event==='service'){ addService(p.port,p.svc); }
  else if(event==='finding'){ const d=(p.svc||'')+(p.cve?(' '+p.cve):'')+(p.cvss?(' · CVSS '+p.cvss):''); addFinding(p.sev,p.where,d); }
  else if(event==='toast'){ termLine('m','• '+p); }
  else if(event==='intel'){ UI.intel=p; termLine('m','• análisis listo — abre «Análisis inteligente»'); goSection('analisis'); }
  else if(event==='record'){ $('#rec-ind').classList.toggle('hide',!p.on); if(p.on&&p.path) termLine('m','● grabando en '+p.path); else if(!p.on) termLine('m','● grabación detenida'); }
  else if(event==='sysinfo'){ if(p.cpu!=null)$('#m-cpu').textContent=p.cpu+'%'; if(p.ram!=null)$('#m-ram').textContent=p.ram+'%'; }
};

// ---- servicios + fases ----
const SVCCOL={web:'var(--cyan)',ssh:'var(--amber)',smb:'var(--pink)',other:'var(--purple)'};
function svcCat(port){ const w=['80','443','8080','8000','8443','8888','8081','3000']; if(w.includes(port))return'web'; if(port==='22')return'ssh'; if(['139','445'].includes(port))return'smb'; return'other'; }
function addService(port,svc){
  if(UI.ports.includes(port))return; UI.ports.push(port); UI.ports.sort((a,b)=>a-b); svcName[port]=svc;
  const box=$('#svc'); if(box.querySelector('.muted'))box.innerHTML='';
  box.appendChild(el(`<div class="svc"><span class="dot" style="background:${SVCCOL[svcCat(port)]}"></span><span style="flex:1"><b>${port}</b>/tcp ${esc(svc)}</span></div>`));
  $('#s-ports').textContent=UI.ports.length; $('#s-ports2').textContent=UI.ports.length+' abiertos';
  refreshPhases(); refreshProgress();
}
function addFinding(sev,where,desc){
  UI.findings.push({sev,where,desc});
  const box=$('#findings'); if(box.querySelector('.muted'))box.innerHTML='';
  const cls=sev==='CRIT'?'crit':sev==='ALTO'?'alto':'medio';
  box.appendChild(el(`<div class="find"><span class="sev ${cls}">${sev}</span><span>${esc(where)} ${esc(desc)}</span></div>`));
  $('#s-find').textContent=UI.findings.length; refreshPhases(); refreshProgress();
}
function phaseState(){ if(!UI.ip||!UI.ports.length)return'recon'; if(!UI.findings.length)return'enum'; return'exp'; }
function refreshPhases(){
  const order=['recon','enum','exp','post','rep'], cur=phaseState(), ci=order.indexOf(cur);
  order.forEach((ph,i)=>{ const s=document.querySelector(`.step[data-ph="${ph}"]`); if(!s)return;
    s.classList.remove('done','cur','pend'); s.classList.add(i<ci?'done':i===ci?'cur':'pend');
    const ic=s.querySelector('.chk i'); ic.className='ti '+(i<ci?'ti-circle-check':i===ci?'ti-circle-dot':'ti-circle'); });
  const steps={recon:'Corre Reconocimiento (Nmap) para detectar puertos.',enum:'Enumera cada servicio detectado.',exp:'Revisa hallazgos y pasa a Explotación.'};
  $('#nextstep').textContent = !UI.ip ? 'Fija el objetivo (IP) arriba y pulsa FIJAR.' : steps[cur];
}
function refreshProgress(){
  const order=['recon','enum','exp','post','rep'], cur=phaseState(), ci=order.indexOf(cur);
  const pct=Math.round(100*(ci+ (cur==='exp'&&UI.findings.length?1:0.5))/5);
  const p=Math.min(100,pct); $('#s-pct').textContent=p+'%'; $('#s-ring').style.setProperty('--pct',p+'%');
}

// ---- fijar objetivo ----
$('#btn-fijar').onclick=()=>{
  const name=$('#in-name').value.trim(), ip=$('#in-ip').value.trim(), dom=$('#in-dom').value.trim();
  UI.ip=ip||null; UI.name=name||null;
  $('#s-ip').textContent=(ip||'—')+(dom?(' · '+dom):''); $('#s-name').textContent=name||'—';
  $('#st-ip').textContent=ip||'sin objetivo';
  if(hasBackend()) api().set_target(name,ip,dom).then(st=>{ if(st&&st.cwd){UI.cwd=st.cwd;ps.textContent=promptStr();} loadNotes(); });
  else { UI.cwd= name? ('~/hackpilot/'+name): '~'; ps.textContent=promptStr(); }
  refreshPhases(); refreshProgress();
};

// ---- acciones rápidas ----
document.querySelectorAll('.qtool').forEach(q=>q.onclick=()=>{
  let c=q.dataset.cmd.replace(/\{IP\}/g, UI.ip||'<IP>');
  if(c.includes('<IP>')){ termLine('err','Fija el objetivo (IP) arriba primero.'); return; }
  launch(c);
});

// ---- navegación ----
const VIEWS={
  proyectos:['ti-folders','Proyectos / Sesiones','Gestiona varios objetivos/campañas sin mezclar información.'],
  scanner:['ti-radar','Scanner inteligente','Descubrimiento de puertos y servicios con Nmap en segundo plano.'],
  analisis:['ti-brain','Análisis inteligente','HackPilot corre el recon e identifica por ti: puertos, versiones, exploits, shares, mounts y el siguiente paso.'],
  osint:['ti-world-search','OSINT','Subdominios, correos, metadatos y huella pública del objetivo.'],
  mapa:['ti-affiliate','Cartografía de red','Mapa de activos, IPs, puertos y relaciones.'],
  servicios:['ti-server-2','Servicios y versiones','Detalle por puerto: servicio, versión, banner y CVEs.'],
  vulns:['ti-bug','Vulnerabilidades','Análisis y validación priorizada por CVSS.'],
  exploit:['ti-crosshair','Explotación','Explotación controlada dentro del alcance autorizado.'],
  shells:['ti-terminal','Shells / Sesiones','Sesiones activas (reverse shells, Sliver, Meterpreter).'],
  privesc:['ti-arrow-big-up-lines','Escalada de privilegios','SUID, sudo, kernel, servicios mal configurados.'],
  lateral:['ti-arrows-shuffle','Movimiento lateral','Pivoting entre hosts e identidades.'],
  persist:['ti-anchor','Persistencia simulada','Mecanismos de persistencia para la simulación.'],
  informes:['ti-file-text','Informes','Informe técnico y ejecutivo con hallazgos y evidencias.'],
  evidencias:['ti-folder','Gestión de evidencias','Repositorio central con hash de integridad.'],
  tools:['ti-tools','Herramientas','Lanzadores e integraciones (Nmap, Burp, Metasploit, Sliver…).'],
  ref:['ti-book','Referencia','Base de conocimiento, cheatsheets y TTPs.'],
  doctor:['ti-stethoscope','Doctor','Estado de dependencias e instalación de faltantes.'],
};
const vDash=document.querySelector('[data-view="dashboard"]'), vGen=document.querySelector('[data-view="generic"]');
document.querySelectorAll('#nav a').forEach(a=>a.onclick=()=>{
  document.querySelectorAll('#nav a').forEach(x=>x.classList.remove('active')); a.classList.add('active');
  const v=a.dataset.v;
  if(v==='dashboard'){ vDash.classList.remove('hide'); vGen.classList.add('hide'); return; }
  vDash.classList.add('hide'); vGen.classList.remove('hide');
  const d=VIEWS[v]||['ti-home',a.textContent.trim(),''];
  $('#gv-ico').className='ti '+d[0]; $('#gv-title').textContent=d[1];
  if(v==='vulns'){ renderVulns(); }
  else if(v==='evidencias'){ renderEvidence(); }
  else if(v==='servicios'){ renderServices(); }
  else if(v==='analisis'){ renderIntel(); }
  else { $('#gv-desc').innerHTML=esc(d[2]); }
  if(v!=='analisis') renderActions(v);
});
function renderIntel(){
  const box=$('#gv-desc'); const p=UI.intel;
  if(!p){ box.innerHTML='<span class="muted">Aún no hay análisis. Fija el objetivo y pulsa <b style="color:var(--green)">⚡ Analizar</b> (arriba). HackPilot corre el recon y te identifica puertos, versiones, exploits, shares, mounts y el siguiente paso.</span>'; return; }
  const sect=(t,inner)=>`<div class="panel" style="margin-bottom:10px"><h3>${t}</h3>${inner}</div>`;
  let svc=p.services.length? '<table style="width:100%;font-size:12px;border-collapse:collapse"><tr style="color:var(--muted);text-align:left"><th style="padding:4px">Puerto</th><th>Servicio</th><th>Versión</th></tr>'+p.services.map(s=>`<tr style="border-top:1px solid #15202f"><td style="padding:4px"><b>${esc(s.port)}</b>/tcp</td><td>${esc(s.name)}</td><td>${esc((s.product+' '+s.version).trim())||'—'}</td></tr>`).join('')+'</table>' : '<span class="muted">sin servicios</span>';
  let exp=p.exploits.length? p.exploits.map(e=>`<div style="padding:5px 0;border-bottom:1px solid #15202f"><b style="color:var(--amber)">${esc(e.service)}</b> — ${e.count} exploit(s)<br><span class="muted" style="font-size:11px">${e.top.map(esc).join('<br>')}</span></div>`).join('') : '<span class="muted">sin exploits conocidos para las versiones detectadas</span>';
  let sh=p.shares.length? p.shares.map(s=>`<code>${esc(s)}</code>`).join(' · ') : '<span class="muted">—</span>';
  let mo=p.mounts.length? p.mounts.map(s=>`<code>${esc(s)}</code>`).join(' · ') : '<span class="muted">—</span>';
  let nx=p.next.map(n=>`<div style="padding:3px 0">→ ${esc(n)}</div>`).join('');
  box.innerHTML =
    sect(`<i class="ti ti-server-2"></i> Servicios y versiones · ${p.ports.length} puertos`, svc)+
    sect(`<i class="ti ti-bug" style="color:var(--amber)"></i> Exploits sugeridos (searchsploit)`, exp)+
    sect(`<i class="ti ti-folder-share"></i> Shares SMB`, sh)+
    sect(`<i class="ti ti-database-share"></i> Mounts NFS`, mo)+
    sect(`<i class="ti ti-arrow-guide" style="color:var(--green)"></i> Siguiente paso`, nx);
}
const anBtn=document.getElementById('btn-analyze');
if(anBtn) anBtn.onclick=()=>{
  if(!UI.ip){ termLine('err','Fija el objetivo (IP) arriba primero.'); return; }
  termLine('m','• analizando… (nmap + searchsploit + SMB/NFS), puede tardar un poco');
  setRunning(true);
  if(hasBackend()) api().analyze(); else { termLine('m','(demo) análisis solo con backend'); setRunning(false); }
};

// acciones reales por sección (lanzan el comando en la terminal)
const ACTIONS={
  scanner:[
    ['Ping (vivo?)','ping -c1 -W2 {IP}'],
    ['Nmap · todos los puertos TCP','nmap -sS -p- -T4 --min-rate 2000 -oA nmap/allports {IP}'],
    ['Nmap · versiones + scripts','nmap -sVC -oA nmap/serv {IP}'],
    ['Nmap · UDP top 100','sudo nmap -sU --top-ports 100 --open -oN nmap/udp.nmap {IP}'],
  ],
  osint:[
    ['whois','whois {IP}'],
    ['Subdominios (subfinder)','subfinder -d {DOM}'],
    ['DNS (dig ANY)','dig any {DOM}'],
  ],
  mapa:[
    ['Descubrir hosts (ping sweep)','nmap -sn {IP}/24 -oN nmap/hosts.nmap'],
    ['Traceroute','traceroute {IP}'],
  ],
  servicios:[
    ['Nmap versiones + scripts','nmap -sVC -oA nmap/serv {IP}'],
    ['Banners (whatweb)','whatweb http://{IP}'],
  ],
  vulns:[
    ['Nmap vuln scan (CVE/CVSS)','nmap -sV --script vuln -oA nmap/vuln {IP}'],
    ['Searchsploit (desde serv.nmap)','searchsploit --nmap nmap/serv.nmap'],
  ],
  exploit:[
    ['Metasploit','msfconsole'],
    ['SQLMap','sqlmap -u http://{IP}'],
  ],
  shells:[
    ['Listener (nc)','nc -lvnp 4444'],
    ['Servir archivos (http.server)','python3 -m http.server 8000'],
  ],
  privesc:[
    ['Descargar linpeas','wget https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh -O loot/linpeas.sh'],
    ['Buscar SUID','find / -perm -4000 -type f 2>/dev/null'],
  ],
  tools:[
    ['Nmap','nmap -sCV {IP}'],['Gobuster','gobuster dir -u http://{IP} -w /usr/share/wordlists/dirb/common.txt -t 40'],
    ['Nikto','nikto -h http://{IP}'],['enum4linux','enum4linux-ng -A {IP}'],
    ['smbclient','smbclient -L //{IP}/ -N'],['ffuf','ffuf -u http://{IP}/FUZZ -w /usr/share/wordlists/dirb/common.txt'],
  ],
  doctor:[
    ['Ver herramientas instaladas','for t in nmap gobuster ffuf nikto hydra enum4linux-ng smbclient searchsploit; do command -v $t >/dev/null && echo "[ok] $t" || echo "[falta] $t"; done'],
  ],
};
function renderActions(v){
  const acts=ACTIONS[v]; if(!acts) return;
  const box=$('#gv-desc');
  let h='<div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:14px">';
  acts.forEach((a,i)=>{ h+=`<button class="btn act-btn" data-i="${i}" style="border-color:var(--line);color:var(--cyan)"><i class="ti ti-player-play" style="font-size:13px;vertical-align:-1px"></i> ${esc(a[0])}</button> <button class="btn act-edit" data-i="${i}" title="editar antes de ejecutar" style="border-color:var(--line);color:var(--muted);padding:6px 8px"><i class="ti ti-pencil"></i></button>`; });
  h+='</div><p class="muted" style="margin-top:10px;font-size:11px">▶ ejecuta al instante · ✎ lo carga en la terminal para editarlo antes.</p>';
  box.insertAdjacentHTML('beforeend',h);
  const sub=c=>c.replace(/\{IP\}/g,UI.ip||'<IP>').replace(/\{DOM\}/g,($('#in-dom').value.trim()||'<DOM>'));
  box.querySelectorAll('.act-btn').forEach(b=>b.onclick=()=>{ if(!UI.ip&&acts[+b.dataset.i][1].includes('{IP}')){termLine('err','Fija el objetivo (IP) arriba primero.');return;} launch(sub(acts[+b.dataset.i][1])); });
  box.querySelectorAll('.act-edit').forEach(b=>b.onclick=()=>{ cmdIn.value=sub(acts[+b.dataset.i][1]); cmdIn.focus(); });
}
function renderVulns(){
  const box=$('#gv-desc');
  if(!UI.findings.length){ box.innerHTML='<span class="muted">Sin vulnerabilidades aún. Corre <b>nmap -sV --script vuln -oA nmap/vuln {IP}</b> y se llenan solas.</span>'; return; }
  let h='<table style="width:100%;border-collapse:collapse;font-size:12px">';
  h+='<tr style="color:var(--muted);text-align:left"><th style="padding:6px">Sev</th><th>Dónde</th><th>Servicio</th><th>CVE</th><th>CVSS</th></tr>';
  UI.findings.slice().sort((a,b)=>sevRank(a.sev)-sevRank(b.sev)).forEach(f=>{
    const cls=f.sev==='CRIT'?'crit':f.sev==='ALTO'?'alto':'medio';
    h+=`<tr style="border-top:1px solid #15202f"><td style="padding:6px"><span class="sev ${cls}">${f.sev}</span></td><td>${esc(f.where)}</td><td>${esc(f.svc||'')}</td><td>${esc(f.cve||'—')}</td><td>${f.cvss||'—'}</td></tr>`;
  });
  box.innerHTML=h+'</table>';
}
function renderServices(){
  const box=$('#gv-desc');
  if(!UI.ports.length){ box.innerHTML='<span class="muted">Sin servicios. Corre un escaneo de puertos.</span>'; return; }
  box.innerHTML=UI.ports.map(p=>`<div class="svc"><span class="dot" style="background:${SVCCOL[svcCat(p)]}"></span><span><b>${p}</b>/tcp ${esc(svcName[p]||'')}</span></div>`).join('');
}
function renderEvidence(){
  const box=$('#gv-desc');
  box.innerHTML='<span class="muted">cargando…</span>';
  const show=list=>{
    if(!list||!list.length){ box.innerHTML='<span class="muted">Sin evidencias aún. Capturas, scans de nmap y logs aparecerán aquí con su hash de integridad.</span>'; return; }
    let h='<table style="width:100%;border-collapse:collapse;font-size:12px">';
    h+='<tr style="color:var(--muted);text-align:left"><th style="padding:6px">Archivo</th><th>Tamaño</th><th>sha256</th><th>Hora</th></tr>';
    list.forEach(f=>{ h+=`<tr style="border-top:1px solid #15202f"><td style="padding:6px">${esc(f.name)}</td><td>${f.kb} KB</td><td style="font-family:monospace;color:var(--green)">${esc(f.sha256||'—')}</td><td>${esc(f.mtime||'')}</td></tr>`; });
    box.innerHTML=h+'</table>';
  };
  if(hasBackend()) api().list_evidence().then(show); else show([]);
}
function sevRank(s){ return s==='CRIT'?0:s==='ALTO'?1:s==='MEDIO'?2:3; }
function goSection(v){ const a=document.querySelector(`#nav a[data-v="${v}"]`); if(a)a.click(); }
document.querySelectorAll('[data-go]').forEach(t=>t.onclick=()=>goSection(t.dataset.go));
document.querySelectorAll('#tabs .tab').forEach(t=>t.onclick=()=>{ document.querySelectorAll('#tabs .tab').forEach(x=>x.classList.remove('active')); t.classList.add('active'); if(t.dataset.go) goSection(t.dataset.go); });
document.querySelectorAll('.termtab').forEach(t=>t.onclick=()=>{ if(t.id==='tt-clear'){ body.innerHTML=''; return; } if(t.dataset.go){ goSection(t.dataset.go); return; } document.querySelectorAll('.termtab').forEach(x=>x.classList.remove('active')); t.classList.add('active'); });
// refrescar: sysinfo + re-parsear nmap
const rbtn=document.getElementById('btn-refresh');
if(rbtn) rbtn.onclick=()=>{ if(hasBackend()){ api().sysinfo().then(p=>window.hpOn('sysinfo',p)); api().parse_nmap(false); api().get_findings().then(fs=>{(fs||[]).forEach(f=>window.hpOn('finding',f));}); } termLine('m','• actualizado'); };

// ---- reloj ----
let s=0; setInterval(()=>{ s++; const h=String(Math.floor(s/3600)).padStart(2,'0'),m=String(Math.floor(s%3600/60)).padStart(2,'0'),x=String(s%60).padStart(2,'0'); $('#t-clock').textContent=`${h}:${m}:${x}`; },1000);

// ---- grabar, notas, atajos ----
function toggleRecord(){ if(hasBackend()) api().toggle_record(); else { const on=!$('#rec-ind').classList.contains('hide')?false:true; $('#rec-ind').classList.toggle('hide',!on); termLine('m', on?'● (demo) grabando':'● grabación detenida'); } }
const recBtn=document.getElementById('btn-record'); if(recBtn) recBtn.onclick=toggleRecord;
const notesTA=document.getElementById('notes-ta');
function saveNotes(){ if(hasBackend()) api().save_notes(notesTA.value).then(r=>{ termLine('m', r&&r.ok?('• notas guardadas en '+r.path):'• no se pudieron guardar las notas'); }); else termLine('m','• (demo) notas guardadas'); }
const snBtn=document.getElementById('btn-savenotes'); if(snBtn) snBtn.onclick=saveNotes;
function loadNotes(){ if(hasBackend()) api().load_notes().then(t=>{ if(t) notesTA.value=t; }); }

document.addEventListener('keydown', e=>{
  if(!e.ctrlKey) return;
  const k=e.key.toLowerCase();
  if(k==='k'){ cmdIn.focus(); e.preventDefault(); }
  else if(k==='l'){ body.innerHTML=''; e.preventDefault(); }
  else if(k==='g'){ toggleRecord(); e.preventDefault(); }
  else if(k==='s'){ saveNotes(); e.preventDefault(); }
});

// ---- zoom (Ctrl + / Ctrl - / Ctrl 0, y Ctrl+rueda) ----
let _zoom = parseFloat(localStorage.getItem('hp_zoom')) || 1;
function applyZoom(){ _zoom=Math.min(2,Math.max(0.6,_zoom)); document.body.style.zoom=_zoom; localStorage.setItem('hp_zoom',_zoom); }
applyZoom();
document.addEventListener('keydown', e=>{
  if(!e.ctrlKey) return;
  if(e.key==='+'||e.key==='='){ _zoom+=0.1; applyZoom(); e.preventDefault(); }
  else if(e.key==='-'||e.key==='_'){ _zoom-=0.1; applyZoom(); e.preventDefault(); }
  else if(e.key==='0'){ _zoom=1; applyZoom(); e.preventDefault(); }
});
document.addEventListener('wheel', e=>{ if(e.ctrlKey){ _zoom+=(e.deltaY<0?0.1:-0.1); applyZoom(); e.preventDefault(); } }, {passive:false});

// init
refreshPhases(); refreshProgress();
window.addEventListener('pywebviewready', ()=>{ api().get_state().then(st=>{ if(st){ if(st.cwd){UI.cwd=st.cwd;ps.textContent=promptStr();} } }); loadNotes(); });
