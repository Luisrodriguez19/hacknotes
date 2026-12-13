# HackPilot — GUI de escritorio (Red Team Operations)

App de escritorio: la interfaz web de HackPilot dentro de una **ventana nativa**
(pywebview), con un **backend de Python** que ejecuta las herramientas de verdad en
la máquina local y transmite la salida en vivo a la terminal integrada.

> Uso autorizado únicamente — laboratorios/CTF o alcances con permiso explícito.

## Instalar y ejecutar (Kali/Linux)

```bash
cd tools/hackpilot-gui
pip install -r requirements.txt
# En Linux pywebview usa el webview del sistema:
#   sudo apt install python3-gi gir1.2-webkit2-4.1   (GTK)  ó  qtwebengine
python3 app.py
```

## Qué hace hoy

- **Terminal real integrada**: escribe un comando y Enter → se ejecuta en tu máquina
  (bash), con salida en vivo. `cd` persistente, `pwd`, `clear`, `↑/↓` historial,
  `Ctrl+C` cancela.
- **Fijar objetivo** (proyecto/IP/dominio): crea la carpeta del proyecto en
  `~/hackpilot/<nombre>` con `nmap/ scans/ loot/`.
- **Autodetección de puertos**: al correr nmap, los puertos abiertos aparecen solos en
  el panel *Servicios detectados* y avanzan las fases.
- **Dashboard** con fases (estado en vivo), servicios, hallazgos y acciones rápidas.
- **CPU/RAM** en vivo (si `psutil` está instalado).
- Navegación por módulos (Reconocimiento, Enumeración, Post-explotación, Reportes y
  evidencias, Utilidades).

## Arquitectura

```
web/ (UI)  ──►  window.pywebview.api  ──►  app.py (Api)  ──►  subprocess / sistema
   ▲                                                            │
   └──────────── window.hpOn(event,payload) ◄── evaluate_js ────┘  (salida en vivo)
```

La UI es solo la cara; toda la ejecución (nmap, gobuster, etc.), el estado y las
futuras integraciones (Faraday, Sliver, SIEM) viven en el backend de Python.

## Roadmap

- Parseo de nmap XML → hallazgos con CVSS/CVE en el panel de vulnerabilidades.
- Gestión de evidencias con hash de integridad.
- Integración con herramientas open source (Faraday, Sliver, BloodHound, VECTR).
- Generación de informes (HTML/PDF) desde la propia GUI.
