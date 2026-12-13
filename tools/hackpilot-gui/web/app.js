'use strict';
// ---- estado local de la UI ----
const UI = { cwd: '~', ports: [], findings: [], ip: null, name: null, running: false };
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

function runCmd(v){
  if(hasBackend()){ setRunning(true); api().run_command(v); return; }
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
  else if(event==='sysinfo'){ if(p.cpu!=null)$('#m-cpu').textContent=p.cpu+'%'; if(p.ram!=null)$('#m-ram').textContent=p.ram+'%'; }
};

// ---- servicios + fases ----
const SVCCOL={web:'var(--cyan)',ssh:'var(--amber)',smb:'var(--pink)',other:'var(--purple)'};
function svcCat(port){ const w=['80','443','8080','8000','8443','8888','8081','3000']; if(w.includes(port))return'web'; if(port==='22')return'ssh'; if(['139','445'].includes(port))return'smb'; return'other'; }
function addService(port,svc){
  if(UI.ports.includes(port))return; UI.ports.push(port); UI.ports.sort((a,b)=>a-b);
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
  if(hasBackend()) api().set_target(name,ip,dom).then(st=>{ if(st&&st.cwd){UI.cwd=st.cwd;ps.textContent=promptStr();} });
  else { UI.cwd= name? ('~/hackpilot/'+name): '~'; ps.textContent=promptStr(); }
  refreshPhases(); refreshProgress();
};

// ---- acciones rápidas ----
document.querySelectorAll('.qtool').forEach(q=>q.onclick=()=>{
  let c=q.dataset.cmd.replace(/\{IP\}/g, UI.ip||'<IP>'); cmdIn.value=c; cmdIn.focus();
});

// ---- navegación ----
const VIEWS={
  proyectos:['ti-folders','Proyectos / Sesiones','Gestiona varios objetivos/campañas sin mezclar información.'],
  scanner:['ti-radar','Scanner inteligente','Descubrimiento de puertos y servicios con Nmap en segundo plano.'],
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
  $('#gv-ico').className='ti '+d[0]; $('#gv-title').textContent=d[1]; $('#gv-desc').textContent=d[2];
});
document.querySelectorAll('.ttl-r[data-go]').forEach(t=>t.onclick=()=>{ const a=document.querySelector(`#nav a[data-v="${t.dataset.go}"]`); if(a)a.click(); });
document.querySelectorAll('#tabs .tab').forEach(t=>t.onclick=()=>{document.querySelectorAll('#tabs .tab').forEach(x=>x.classList.remove('active'));t.classList.add('active');});
document.querySelectorAll('.termtab').forEach(t=>t.onclick=()=>{document.querySelectorAll('.termtab').forEach(x=>x.classList.remove('active'));t.classList.add('active');});

// ---- reloj ----
let s=0; setInterval(()=>{ s++; const h=String(Math.floor(s/3600)).padStart(2,'0'),m=String(Math.floor(s%3600/60)).padStart(2,'0'),x=String(s%60).padStart(2,'0'); $('#t-clock').textContent=`${h}:${m}:${x}`; },1000);

// init
refreshPhases(); refreshProgress();
window.addEventListener('pywebviewready', ()=>{ api().get_state().then(st=>{ if(st){ if(st.lhost){/* noop */} if(st.cwd){UI.cwd=st.cwd;ps.textContent=promptStr();} } }); });
