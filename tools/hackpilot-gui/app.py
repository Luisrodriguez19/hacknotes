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

__version__ = "0.1.0"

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
        d = Path(self.state.get("cwd") or Path.home())
        out = []
        try:
            for pat in ("*.png", "*.jpg", "nmap/*", "scans/*", "*.log", "loot/*"):
                for f in d.glob(pat):
                    if f.is_file():
                        out.append({"name": f.name, "kb": max(1, f.stat().st_size // 1024)})
        except Exception:
            pass
        return out[:200]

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
        try:
            self.proc = subprocess.Popen(
                cmd, shell=True, executable="/bin/bash", cwd=cwd,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, start_new_session=True)
        except Exception as e:
            _emit("line", {"t": "err", "s": f"[error] {e}"})
            _emit("done", {"code": 1})
            return
        for line in self.proc.stdout:
            if self.cancelled:
                break
            _emit("line", {"t": "out", "s": line.rstrip("\n")})
            self._autodetect(line)
        code = self.proc.wait()
        self.proc = None
        _emit("done", {"code": code})

    def cancel(self):
        self.cancelled = True
        p = self.proc
        if p and p.poll() is None:
            try:
                os.killpg(os.getpgid(p.pid), signal.SIGTERM)
            except Exception:
                pass
        return {"ok": True}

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
