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

## Ya incluido (v0.2)

- **Parseo automático de nmap XML** → al terminar un `nmap ... -oA/-oX`, se extraen
  servicios y **hallazgos con CVE/CVSS**, que llenan solos el panel *Vulnerabilidades*.
- **Gestión de evidencias con hash sha256**: la vista *Gestión de evidencias* lista
  capturas, scans y logs del proyecto con su hash de integridad y hora.
- Vistas de **Servicios y versiones** y **Vulnerabilidades** con datos reales.

## Iconos offline (opcional)

Por defecto los iconos cargan de un CDN (necesita internet). Para usarla sin conexión:

```bash
./fetch-assets.sh          # descárgalos una vez con internet
# luego en web/index.html cambia el <link> del CDN por:
#   <link rel="stylesheet" href="assets/tabler-icons.min.css">
```

## Roadmap

- Integración con herramientas open source (Faraday, Sliver, BloodHound, VECTR).
- Generación de informes (HTML/PDF) desde la propia GUI.
- Gestión de proyectos/campañas múltiples y scope/autorizaciones.
