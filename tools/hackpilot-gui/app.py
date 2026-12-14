#!/usr/bin/env python3
"""
HackPilot — Red Team Operations (GUI de escritorio)
====================================================
App de escritorio: la UI web de HackPilot dentro de una ventana nativa (pywebview),
con un backend de Python que ejecuta las herramientas DE VERDAD en la máquina local
y transmite la salida en vivo a la terminal integrada.

Uso autorizado únicamente — laboratorios/CTF o alcances con permiso explícito.

Ejecutar:
    pip install pywebview
    python3 app.py
"""
import json
import os
import re
import shutil
import signal
import subprocess
import threading
from datetime import datetime
from pathlib import Path

import webview  # pip install pywebview

__version__ = "0.9.1"

WEB_DIR = Path(__file__).resolve().parent / "web"
BASE = Path.home() / "hackpilot"          # proyectos/evidencias del usuario

window = None   # se asigna al crear la ventana


def _js(code: str):
    """Ejecuta JS en la ventana (seguro si aún no está lista)."""
    try:
        if window:
            window.evaluate_js(code)
    except Exception:
        pass


def _emit(event: str, payload):
    """Envía un evento a la UI: window.hpOn(event, payload)."""
    _js(f"window.hpOn && window.hpOn({json.dumps(event)}, {json.dumps(payload)})")


class Api:
    """Puente JS ↔ Python. Todo lo que la UI puede pedirle al sistema pasa por aquí."""

    def __init__(self):
        self.proc = None
        self.cancelled = False
        self.sudo_ok = False
        self.sudo_pw = None
        self.record = False
        self.logf = None
        self.ai_cmd = os.environ.get("HACKPILOT_AI", "claude -p")
        self.state = {
            "name": None, "ip": None, "domain": None,
            "lhost": self._detect_lhost(), "lport": "4444",
            "open_ports": [], "findings": [], "cwd": str(Path.home()),
        }

    # ---------- utilidades ----------
    def _detect_lhost(self):
        try:
            out = subprocess.run(["ip", "-4", "addr", "show", "tun0"],
                                 capture_output=True, text=True, timeout=2).stdout
            m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
        except Exception:
            pass
        return ""

    def get_state(self):
        return self.state

    def set_target(self, name, ip, domain=""):
        self.state.update(name=name or None, ip=ip or None, domain=domain or None)
        if name:
            d = BASE / name
            d.mkdir(parents=True, exist_ok=True)
            for sub in ("nmap", "scans", "loot"):
                (d / sub).mkdir(exist_ok=True)
            self.state["cwd"] = str(d)
        return self.state

    # ---------- sesiones persistentes (en disco) ----------
    def _session_key(self, payload):
        k = (payload.get("name") or payload.get("ip") or "").strip()
        return re.sub(r"[^\w.\-]+", "_", k) if k else ""

    def save_session(self, payload):
        """Guarda el estado de la sesión en ~/hackpilot/<proyecto>/session.json."""
        import json
        try:
            payload = dict(payload or {})
            key = self._session_key(payload)
            if not key:
                return {"ok": False}
            d = BASE / key
            d.mkdir(parents=True, exist_ok=True)
            payload["ts"] = datetime.now().strftime("%Y-%m-%d %H:%M")
            with open(d / "session.json", "w") as f:
                json.dump(payload, f)
            try:
                (BASE / ".last").write_text(key)
            except Exception:
                pass
            return {"ok": True, "key": key}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def list_sessions(self):
        """Lista las sesiones guardadas, más reciente primero."""
        import json
        out = []
        try:
            for sf in BASE.glob("*/session.json"):
                try:
                    p = json.load(open(sf))
                    out.append({
                        "key": sf.parent.name,
                        "name": p.get("name") or "",
                        "ip": p.get("ip") or "",
                        "domain": p.get("domain") or "",
                        "ports": len(p.get("ports") or []),
                        "findings": len(p.get("findings") or []),
                        "ts": p.get("ts") or "",
                    })
                except Exception:
                    continue
        except Exception:
            pass
        out.sort(key=lambda x: x.get("ts", ""), reverse=True)
        return out

    def load_session(self, key):
        """Carga una sesión guardada y ajusta el estado del backend."""
        import json
        try:
            d = BASE / re.sub(r"[^\w.\-]+", "_", key or "")
            sf = d / "session.json"
            if not sf.exists():
                return {"ok": False}
            p = json.load(open(sf))
            self.state.update(name=p.get("name") or None, ip=p.get("ip") or None,
                              domain=p.get("domain") or None,
                              open_ports=[str(x) for x in (p.get("ports") or [])],
                              findings=p.get("findings") or [])
            d.mkdir(parents=True, exist_ok=True)
            for sub in ("nmap", "scans", "loot"):
                (d / sub).mkdir(exist_ok=True)
            self.state["cwd"] = str(d)
            try:
                (BASE / ".last").write_text(d.name)
            except Exception:
                pass
            return {"ok": True, "session": p}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def last_session(self):
        """Devuelve la última sesión usada (para restaurar al abrir), o None."""
        try:
            key = (BASE / ".last").read_text().strip()
            if key:
                r = self.load_session(key)
                if r.get("ok"):
                    return r.get("session")
        except Exception:
            pass
        return None

    def status(self):
        """Estado real: si el objetivo responde (ping), nº de montajes NFS y si sudo está desbloqueado."""
        ip = self.state.get("ip")
        res = {"ip": ip, "target": bool(ip), "reachable": None, "mounts": 0, "sudo": bool(self.sudo_ok)}
        if ip:
            try:
                r = subprocess.run(["ping", "-c", "1", "-W", "2", ip],
                                   capture_output=True, timeout=5)
                res["reachable"] = (r.returncode == 0)
            except Exception:
                res["reachable"] = False
        try:
            r = subprocess.run(["findmnt", "-t", "nfs,nfs4", "-n"],
                               capture_output=True, text=True, timeout=4)
            if r.returncode == 0:
                res["mounts"] = len([l for l in r.stdout.splitlines() if l.strip()])
            else:
                raise RuntimeError("findmnt")
        except Exception:
            try:
                r = subprocess.run("mount | grep -i nfs", shell=True,
                                   capture_output=True, text=True, timeout=4)
                res["mounts"] = len([l for l in r.stdout.splitlines() if l.strip()])
            except Exception:
                pass
        return res

    def sysinfo(self):
        cpu = ram = None
        try:
            import psutil
            cpu = round(psutil.cpu_percent(interval=0.1))
            ram = round(psutil.virtual_memory().percent)
        except Exception:
            pass
        return {"cpu": cpu, "ram": ram}

    def list_evidence(self):
        """Evidencias centralizadas con hash de integridad (sha256)."""
        import hashlib
        d = Path(self.state.get("cwd") or Path.home())
        out = []
        try:
            seen = set()
            for pat in ("*.png", "*.jpg", "nmap/*", "scans/*", "*.log", "loot/*"):
                for f in sorted(d.glob(pat)):
                    if not f.is_file() or f in seen:
                        continue
                    seen.add(f)
                    h = ""
                    try:
                        if f.stat().st_size <= 50 * 1024 * 1024:
                            hh = hashlib.sha256()
                            with open(f, "rb") as fh:
                                for chunk in iter(lambda: fh.read(65536), b""):
                                    hh.update(chunk)
                            h = hh.hexdigest()[:16]
                    except Exception:
                        pass
                    out.append({"name": str(f.relative_to(d)), "kb": max(1, f.stat().st_size // 1024),
                                "sha256": h, "mtime": datetime.fromtimestamp(f.stat().st_mtime).strftime("%H:%M")})
        except Exception:
            pass
        return out[:300]

    def get_findings(self):
        return self.state.get("findings", [])

    # ---------- grabación de sesión ----------
    def _rec(self, text):
        if self.record and self.logf:
            try:
                self.logf.write(text + "\n"); self.logf.flush()
            except Exception:
                pass

    def toggle_record(self):
        if self.record:
            try:
                self.logf and self.logf.close()
            except Exception:
                pass
            self.record = False
            self.logf = None
            _emit("record", {"on": False})
            return {"on": False}
        d = Path(self.state.get("cwd") or Path.home())
        d.mkdir(parents=True, exist_ok=True)
        path = d / f"session_{datetime.now():%Y%m%d_%H%M%S}.log"
        try:
            self.logf = open(path, "a", encoding="utf-8")
            self.record = True
            _emit("record", {"on": True, "path": str(path)})
            return {"on": True, "path": str(path)}
        except Exception as e:
            _emit("line", {"t": "err", "s": f"no se pudo grabar: {e}"})
            return {"on": False}

    # ---------- notas ----------
    def save_notes(self, text):
        d = Path(self.state.get("cwd") or Path.home())
        d.mkdir(parents=True, exist_ok=True)
        path = d / "notas.md"
        try:
            path.write_text(text or "", encoding="utf-8")
            return {"ok": True, "path": str(path)}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def load_notes(self):
        d = Path(self.state.get("cwd") or Path.home())
        p = d / "notas.md"
        try:
            return p.read_text(encoding="utf-8") if p.exists() else ""
        except Exception:
            return ""

    # ---------- IA (copiloto) ----------
    def ask_ai(self, question):
        q = (question or "").strip()
        if not q:
            return {"ok": False}
        ctx = (f"Eres un copiloto de pentesting en un ejercicio AUTORIZADO de laboratorio/CTF. "
               f"Objetivo: {self.state.get('ip') or '?'} ({self.state.get('name') or '?'}). "
               f"Puertos abiertos: {', '.join(self.state.get('open_ports') or []) or 'ninguno aún'}. "
               f"Responde conciso, con comandos concretos. Pregunta: {q}")
        def work():
            _emit("line", {"t": "cmd", "s": f"ia {q}"})
            try:
                import shlex as _sx
                parts = _sx.split(self.ai_cmd) + [ctx]
                p = subprocess.Popen(parts, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     text=True, bufsize=1)
                for line in p.stdout:
                    _emit("line", {"t": "out", "s": line.rstrip("\n")})
                    self._rec(line.rstrip("\n"))
                p.wait()
            except FileNotFoundError:
                _emit("line", {"t": "err", "s": "IA no disponible (instala el CLI 'claude' o define HACKPILOT_AI)."})
            except Exception as e:
                _emit("line", {"t": "err", "s": f"IA error: {e}"})
            _emit("done", {"code": 0})
        threading.Thread(target=work, daemon=True).start()
        return {"ok": True}

    def _add_service(self, port, svc):
        if port not in self.state["open_ports"]:
            self.state["open_ports"].append(port)
            self.state["open_ports"].sort(key=int)
            _emit("service", {"port": port, "svc": svc})

    def _add_finding_struct(self, sev, where, svc, cvss=None, cve=""):
        f = {"sev": sev, "where": where, "svc": svc, "cvss": cvss, "cve": cve}
        key = (sev, where, svc)
        if any((x["sev"], x["where"], x["svc"]) == key for x in self.state["findings"]):
            return
        self.state["findings"].append(f)
        _emit("finding", f)

    # ---------- motor de análisis (identifica todo solo) ----------
    def _run(self, cmd, timeout=180):
        """Ejecuta un comando y devuelve (rc, salida) sin streamear a la UI."""
        try:
            p = subprocess.run(cmd, shell=True, executable="/bin/bash",
                               cwd=self.state["cwd"], capture_output=True, text=True, timeout=timeout)
            return p.returncode, (p.stdout or "") + (p.stderr or "")
        except Exception as e:
            return 1, str(e)

    def analyze(self):
        """Recon + interpretación automática: puertos, versiones, exploits (searchsploit),
        shares SMB, mounts NFS, y sugerencias de siguiente paso. Emite 'intel'."""
        ip = self.state.get("ip")
        if not ip:
            _emit("line", {"t": "err", "s": "Fija el objetivo (IP) primero."})
            _emit("done", {"code": 1})
            return {"ok": False}
        threading.Thread(target=self._analyze_worker, args=(ip,), daemon=True).start()
        return {"ok": True}

    def _analyze_worker(self, ip):
        import xml.etree.ElementTree as ET
        prog = lambda s: _emit("line", {"t": "out", "s": s})
        _emit("line", {"t": "cmd", "s": f"analizar {ip}"})
        for d in ("nmap", "scans", "loot"):
            try: (Path(self.state["cwd"]) / d).mkdir(exist_ok=True)
            except Exception: pass
        intel = {"ip": ip, "ports": [], "services": [], "exploits": [], "shares": [], "mounts": [], "next": []}

        # 1) nmap -sCV
        prog("[*] nmap -sCV (servicios y versiones)…")
        self._run(f"nmap -Pn -sCV -oX nmap/analyze.xml {ip}", timeout=600)
        services = []
        try:
            root = ET.parse(Path(self.state["cwd"]) / "nmap" / "analyze.xml").getroot()
            for port in root.findall(".//port"):
                stt = port.find("state")
                if stt is None or stt.get("state") != "open":
                    continue
                pid = port.get("portid"); svc = port.find("service")
                name = svc.get("name", "") if svc is not None else ""
                product = svc.get("product", "") if svc is not None else ""
                ver = svc.get("version", "") if svc is not None else ""
                self._add_service(pid, name)
                services.append({"port": pid, "name": name, "product": product, "version": ver})
        except Exception as e:
            prog(f"[!] no pude parsear nmap: {e}")
        intel["ports"] = [s["port"] for s in services]
        intel["services"] = services
        prog(f"[+] {len(services)} puertos abiertos: {', '.join(intel['ports']) or '—'}")

        # 2) searchsploit por servicio con versión
        seen = set()
        for s in services:
            q = (f"{s['product']} {s['version']}").strip()
            if not q or q in seen:
                continue
            seen.add(q)
            rc, out = self._run(f"searchsploit --color=never {q}", timeout=60)
            lines = [l for l in out.splitlines() if "|" in l and "Exploit Title" not in l and "---" not in l]
            if lines:
                intel["exploits"].append({"service": f"{s['port']}/{s['name']} {q}", "count": len(lines),
                                          "top": [l.strip() for l in lines[:3]]})
                prog(f"[+] searchsploit '{q}': {len(lines)} resultado(s)")

        # 3) SMB
        if any(p in intel["ports"] for p in ("139", "445")):
            prog("[*] SMB: smbclient -L …")
            rc, out = self._run(f"smbclient -L //{ip}/ -N", timeout=40)
            for m in re.finditer(r"^\s*(\S+)\s+(Disk|IPC|Printer)\b", out, re.M):
                if m.group(1) not in ("Sharename",):
                    intel["shares"].append(m.group(1))
            if intel["shares"]:
                prog(f"[+] shares SMB: {', '.join(intel['shares'])}")

        # 4) NFS
        if any(p in intel["ports"] for p in ("2049", "111")):
            prog("[*] NFS: showmount -e …")
            rc, out = self._run(f"showmount -e {ip}", timeout=40)
            for line in out.splitlines():
                m = re.match(r"^(/\S+)", line.strip())
                if m:
                    intel["mounts"].append(m.group(1))
            if intel["mounts"]:
                prog(f"[+] mounts NFS: {', '.join(intel['mounts'])}")

        # 5) sugerencias
        names = " ".join(s["name"] for s in services)
        if "http" in names: intel["next"].append("Web detectada → fuzzing de directorios (gobuster/feroxbuster) y nikto.")
        if intel["shares"]: intel["next"].append(f"Explora los shares SMB: smbclient //{ip}/<share> -N")
        if intel["mounts"]: intel["next"].append(f"Monta el NFS: sudo mount -t nfs {ip}:{intel['mounts'][0]} /mnt/x")
        if "ftp" in names: intel["next"].append("FTP: revisa acceso anónimo y exploits del servicio (searchsploit).")
        if intel["exploits"]: intel["next"].append("Hay exploits conocidos para las versiones detectadas — revísalos arriba.")
        if not intel["next"]: intel["next"].append("Enumera cada servicio detectado uno por uno.")

        _emit("intel", intel)
        _emit("done", {"code": 0})
        prog("[+] análisis completo — revisa el panel de Análisis.")

    def parse_nmap(self, emit_done=True):
        """Parsea los XML de nmap del proyecto → servicios + hallazgos (CVE/CVSS)."""
        import xml.etree.ElementTree as ET
        d = Path(self.state.get("cwd") or Path.home())
        found = 0
        for xf in sorted((d / "nmap").glob("*.xml")) if (d / "nmap").exists() else []:
            try:
                root = ET.parse(xf).getroot()
            except Exception:
                continue
            for host in root.findall("host"):
                for port in host.findall(".//port"):
                    stt = port.find("state")
                    if stt is None or stt.get("state") != "open":
                        continue
                    pid = port.get("portid")
                    svc = port.find("service")
                    name = svc.get("name", "") if svc is not None else ""
                    product = svc.get("product", "") if svc is not None else ""
                    ver = svc.get("version", "") if svc is not None else ""
                    self._add_service(pid, name)
                    best = None
                    for scr in port.findall("script"):
                        out = scr.get("output", "") or ""
                        for m in re.finditer(r"(CVE-\d{4}-\d{4,7})[^\d]{0,40}?(\d{1,2}\.\d)?", out):
                            cve = m.group(1)
                            score = float(m.group(2)) if m.group(2) else None
                            if best is None or (score or 0) > (best[1] or 0):
                                best = (cve, score)
                    svcstr = " ".join(x for x in (name, product, ver) if x)
                    if best:
                        sc = best[1] or 0
                        sev = "CRIT" if sc >= 9 else "ALTO" if sc >= 7 else "MEDIO"
                        self._add_finding_struct(sev, f"{pid}/tcp", svcstr, best[1], best[0])
                        found += 1
        if emit_done:
            _emit("done", {"code": 0})
        if found:
            _emit("toast", f"nmap: {found} hallazgo(s) con CVE detectado(s)")
        return {"found": found, "ports": len(self.state["open_ports"])}

    def parse_vulns(self, emit=True):
        """Parsea la salida de 'nmap --script vuln' (vulners) de los XML del proyecto.
        Devuelve vulnerabilidades por servicio, ordenadas: primero con *EXPLOIT*, luego por CVSS."""
        import xml.etree.ElementTree as ET
        d = Path(self.state.get("cwd") or Path.home())
        by_port = {}
        ndir = d / "nmap"
        for xf in (sorted(ndir.glob("*.xml")) if ndir.exists() else []):
            try:
                root = ET.parse(xf).getroot()
            except Exception:
                continue
            for host in root.findall("host"):
                for port in host.findall(".//port"):
                    stt = port.find("state")
                    if stt is None or stt.get("state") != "open":
                        continue
                    pid = port.get("portid")
                    svc = port.find("service")
                    name = svc.get("name", "") if svc is not None else ""
                    product = svc.get("product", "") if svc is not None else ""
                    ver = svc.get("version", "") if svc is not None else ""
                    label = " ".join(x for x in (name, product, ver) if x) or name
                    for scr in port.findall("script"):
                        if scr.get("id") != "vulners":
                            continue
                        out = scr.get("output", "") or ""
                        # buscar en todo el bloque (los saltos de línea del XML pueden venir normalizados)
                        for m in re.finditer(r"([A-Za-z0-9:_.\-]+)\s+(\d+\.\d+)\s+(https?://\S+)(\s+\*EXPLOIT\*)?", out):
                            rawid, cvss, url = m.group(1), float(m.group(2)), m.group(3)
                            exp = bool(m.group(4))
                            # sanitizar ruido: colapsar MEND:/KS:/… al CVE real y descartar informativos sin exploit
                            cm = re.search(r"CVE-\d{4}-\d+", rawid)
                            vid = cm.group(0) if cm else rawid
                            if cvss < 4.0 and not exp:
                                continue
                            key = (pid, vid)
                            prev = by_port.get(key)
                            if prev is None:
                                by_port[key] = {"port": pid, "service": label,
                                                 "id": vid, "cvss": cvss, "url": url, "exploit": exp}
                            else:
                                prev["exploit"] = prev["exploit"] or exp
                                if cvss > prev["cvss"]:
                                    prev["cvss"] = cvss
        # agrupar por puerto
        groups = {}
        for v in by_port.values():
            groups.setdefault((v["port"], v["service"]), []).append(v)
        result = []
        for (pid, label), items in groups.items():
            # ordenar: con exploit primero, luego CVSS desc; recortar ruido
            items.sort(key=lambda x: (not x["exploit"], -x["cvss"]))
            top = [i for i in items if i["exploit"] or i["cvss"] >= 9.0][:12]
            if not top:
                top = items[:6]
            result.append({"port": pid, "service": label,
                           "count": len(items), "items": top})
        result.sort(key=lambda g: int(g["port"]))
        if emit:
            _emit("vulns", result)
            n = sum(len(g["items"]) for g in result)
            _emit("toast", f"vulnerabilidades: {n} priorizadas en {len(result)} servicio(s)")
        return result

    # ---------- ejecución de comandos (streaming) ----------
    def run_command(self, cmd):
        cmd = (cmd or "").strip()
        if not cmd:
            return {"ok": False}
        # cd persistente
        if cmd == "cd" or cmd.startswith("cd "):
            arg = cmd[2:].strip() or str(Path.home())
            dest = Path(os.path.expanduser(os.path.expandvars(arg)))
            if not dest.is_absolute():
                dest = Path(self.state["cwd"]) / dest
            try:
                dest = dest.resolve()
            except Exception:
                pass
            if dest.is_dir():
                self.state["cwd"] = str(dest)
                _emit("cwd", str(dest))
            else:
                _emit("line", {"t": "err", "s": f"cd: no existe: {dest}"})
            _emit("done", {"code": 0})
            return {"ok": True}
        if cmd == "pwd":
            _emit("line", {"t": "out", "s": self.state["cwd"]})
            _emit("done", {"code": 0})
            return {"ok": True}
        if cmd in ("clear", "cls"):
            _emit("clear", {})
            return {"ok": True}

        self.cancelled = False
        threading.Thread(target=self._worker, args=(cmd,), daemon=True).start()
        return {"ok": True}

    def _worker(self, cmd):
        cwd = self.state["cwd"]
        # asegurar carpetas de salida que usan las plantillas
        for sub in ("nmap", "scans", "loot"):
            try:
                (Path(cwd) / sub).mkdir(exist_ok=True)
            except Exception:
                pass
        _emit("line", {"t": "cmd", "s": cmd})
        self._rec(f"$ {cmd}")
        # si el comando usa sudo y tenemos la contraseña, se la pasamos por stdin (sudo -S).
        # La contraseña NUNCA aparece en el comando ni se registra.
        feed_pw = None
        run_cmd = cmd
        if self.sudo_pw and re.search(r"(^|\s)sudo\s", cmd):
            run_cmd = re.sub(r"(^|\s)sudo\s+", r"\1sudo -S -p '' ", cmd)
            feed_pw = self.sudo_pw + "\n"
        try:
            self.proc = subprocess.Popen(
                run_cmd, shell=True, executable="/bin/bash", cwd=cwd,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, start_new_session=True)
        except Exception as e:
            _emit("line", {"t": "err", "s": f"[error] {e}"})
            _emit("done", {"code": 1})
            return
        try:
            if feed_pw:
                self.proc.stdin.write(feed_pw)
            self.proc.stdin.flush()
            self.proc.stdin.close()
        except Exception:
            pass
        for line in self.proc.stdout:
            if self.cancelled:
                break
            _emit("line", {"t": "out", "s": line.rstrip("\n")})
            self._rec(line.rstrip("\n"))
            self._autodetect(line)
        code = self.proc.wait()
        self.proc = None
        _emit("done", {"code": code})
        # al terminar un nmap con salida XML, parsea servicios y hallazgos solo
        if "nmap" in cmd and ("-oA" in cmd or "-oX" in cmd):
            try:
                self.parse_nmap(emit_done=False)
            except Exception:
                pass
            # si fue un escaneo de vulnerabilidades, parsea vulners y ordena
            if "--script" in cmd and "vuln" in cmd:
                try:
                    self.parse_vulns()
                except Exception:
                    pass

    def cancel(self):
        self.cancelled = True
        p = self.proc
        if p and p.poll() is None:
            try:
                os.killpg(os.getpgid(p.pid), signal.SIGTERM)
            except Exception:
                pass
        return {"ok": True}

    # ---------- doctor ----------
    def check_tools(self):
        """Devuelve el estado (instalado/falta) de las herramientas típicas."""
        import shutil
        tools = ["nmap", "gobuster", "ffuf", "feroxbuster", "nikto", "whatweb",
                 "hydra", "enum4linux-ng", "smbclient", "smbmap", "searchsploit",
                 "netexec", "evil-winrm", "kerbrute", "showmount", "impacket-psexec"]
        return [{"name": t, "ok": bool(shutil.which(t))} for t in tools]

    # ---------- sudo ----------
    def unlock_sudo(self, pw):
        """Valida la contraseña de sudo. Si es correcta, la guarda SOLO en memoria para
        esta sesión y la pasa por stdin (sudo -S) a cada comando que la necesite.
        No se escribe a disco ni se registra en el log."""
        try:
            r = subprocess.run(["sudo", "-S", "-v"], input=(pw or "") + "\n",
                               capture_output=True, text=True, timeout=10)
            ok = r.returncode == 0
            self.sudo_ok = ok
            self.sudo_pw = pw if ok else None
            return {"ok": ok}
        except Exception:
            self.sudo_pw = None
            return {"ok": False}

    def _autodetect(self, line):
        """Detecta puertos abiertos de la salida de nmap y actualiza el estado/UI."""
        m = re.match(r"^(\d+)/tcp\s+open\s+(\S+)", line)
        if m:
            port, svc = m.group(1), m.group(2)
            if port not in self.state["open_ports"]:
                self.state["open_ports"].append(port)
                self.state["open_ports"].sort(key=int)
                _emit("service", {"port": port, "svc": svc})


def main():
    global window
    BASE.mkdir(parents=True, exist_ok=True)
    api = Api()
    index = WEB_DIR / "index.html"
    window = webview.create_window(
        "HackPilot — Red Team Operations",
        url=str(index),
        js_api=api,
        width=1480, height=900, min_size=(1100, 700),
        background_color="#070b14",
    )
    # bombea sysinfo cada 2s
    def pump():
        import time
        while True:
            time.sleep(2)
            _emit("sysinfo", api.sysinfo())
    threading.Thread(target=pump, daemon=True).start()
    webview.start(debug=False)


if __name__ == "__main__":
    main()
