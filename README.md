# HackNotes

Sitio de prácticas de seguridad (writeups de laboratorio) — Jekyll + [Minimal Mistakes].

**URL:** https://luisrodriguez19.github.io/hacknotes

## Publicar (GitHub Pages)

1. Crear el repo `hacknotes` en la cuenta `Luisrodriguez19` y hacer push de este contenido.
2. En **Settings → Pages**: *Source* = `Deploy from a branch`, rama `main`, carpeta `/ (root)`.
3. En 1-2 min queda en la URL de arriba.

## Escribir un writeup nuevo

Crear `_posts/AAAA-MM-DD-titulo.md` con front matter:

```yaml
---
title: "Título"
excerpt: "Resumen de una línea."
date: 2026-10-04
categories: [wifi]        # wifi | red | web | ad | host | osint | post
tags: [deauth, wpa2]
---
```

> Regla de oro: **nivel público = sanitizado**. Nada de BSSID/MAC/IPs reales; usar
> placeholders (`AA:BB:CC:DD:EE:FF`). El detalle operativo real vive en el repo privado
> de guías, no aquí.

## Componentes de un writeup (identidad SOC)

Los posts usan el layout `writeup` (= `single` + ficha). Todo es opcional y sale del front matter:

```yaml
lab:    { platform: TryHackMe, room: Nombre de la sala, os: Linux, difficulty: Easy }
tools:  [nmap, hydra]
chain:                                   # tira de kill chain en la ficha
  - { l: "Reconocimiento", id: "T1046" }
attack:                                  # alimenta la ficha y la página /attack/
  - { id: T1046, name: Network Service Discovery, tactic: Discovery }
findings:                                # tabla de hallazgos (include hallazgos.html)
  - { id: F1, title: "...", sev: critica|alta|media|baja, cvss: "8.1", impact: "...", fix: "...", ref: "CWE-521" }
tldr_en: "Resumen en inglés de 2-3 líneas."
```

- **Pestañas Ataque / Detección / Mitigación:** `{% include purple.html title=".." tid="T1110.001" a=pt_a d=pt_d m=pt_m %}`
  con `{% capture pt_a %}…{% endcapture %}` (ver los posts de Basic Pentesting y Blue).
- **Tabla de hallazgos:** `{% include hallazgos.html %}` (lee `findings`).
- **Grabación de terminal:** `{% include asciinema.html cast="/assets/casts/NOMBRE.cast" %}`.
- **Cobertura ATT&CK:** `/attack/` se genera sola con los `attack:` de todos los posts.
- Los artefactos de detección (Wazuh, Sigma, fail2ban, auditd) son **plantillas**: valídalas en laboratorio.
- Los bloques de código reciben barra de terminal y botón *copiar* automáticamente (`assets/js/hacknotes.js`).

## Previsualizar en local (opcional)

Con Ruby/Bundler:

```powershell
bundle install
bundle exec jekyll serve   # http://localhost:4000/hacknotes
```

Con Docker (sin instalar Ruby; usa Ruby 3.1 por compatibilidad con el Liquid de GitHub Pages):

```powershell
docker run --rm -p 4000:4000 -v "${PWD}:/srv" -v hn-bundle31:/bundle -e BUNDLE_PATH=/bundle -w /srv ruby:3.1 `
  sh -c "bundle install --quiet && mkdir -p /tmp/www && ln -sfn /srv/_site /tmp/www/hacknotes && (bundle exec jekyll build --watch --force_polling --baseurl /hacknotes &) && sleep 25 && bundle exec ruby -run -e httpd /tmp/www -p 4000 -b 0.0.0.0"
# http://localhost:4000/hacknotes/   (recarga el navegador tras guardar)
```

## Avatar

Colocar `assets/images/avatar.png` (foto/logo) para la barra lateral.
