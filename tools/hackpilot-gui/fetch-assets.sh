#!/usr/bin/env bash
# Descarga los iconos Tabler localmente para uso OFFLINE.
# Ejecuta esto una vez con internet; luego la GUI funciona sin conexión.
set -e
DIR="$(cd "$(dirname "$0")" && pwd)/web/assets"
mkdir -p "$DIR/fonts"
BASE="https://cdn.jsdelivr.net/npm/@tabler/icons-webfont@3.5.0/dist"
echo "[*] Descargando Tabler Icons en $DIR ..."
curl -fsSL "$BASE/tabler-icons.min.css" -o "$DIR/tabler-icons.min.css"
# reescribe las rutas de las fuentes a ./fonts/
sed -i 's#\./fonts/#fonts/#g' "$DIR/tabler-icons.min.css" || true
for f in tabler-icons.woff2 tabler-icons.woff tabler-icons.ttf; do
  curl -fsSL "$BASE/fonts/$f" -o "$DIR/fonts/$f" || true
done
echo "[*] Listo. Ahora cambia en web/index.html el <link> del CDN por:"
echo '    <link rel="stylesheet" href="assets/tabler-icons.min.css">'
