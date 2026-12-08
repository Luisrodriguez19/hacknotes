# Yautja Recon — fork con mejoras

Fork de **[4l13n-DN/reconctf](https://github.com/4l13n-DN/reconctf)** por *0xAlienSec* (licencia **MIT**).
Herramienta de reconocimiento y enumeración "modo clase" para laboratorios y CTF.
Todo el crédito del diseño original es del autor; este fork solo añade correcciones puntuales.

## Mejoras sobre la v1.1
- **IP del atacante** por la interfaz de la **ruta por defecto** (no solo `eth0`; sirve en `ens33`, `wlan0`, etc.).
- **Escritura a `/etc/hosts` endurecida**: valida el hostname del vhost con una regex estricta antes de escribir, para que una redirección manipulada no pueda inyectar líneas.
- **Fase UDP top-100 opcional** (`-sU --top-ports 100`): descubre SNMP (161), DNS (53), TFTP (69), con pista automática para `snmpwalk -c public` si aparece el 161.
- **Reporte `.md` corregido**: vuelca la tecnología web detectada al log, así la sección "Enumeración Web" ya no sale vacía.

Validado con `bash -n` y `shellcheck` (0 warnings).

## Uso
```bash
chmod +x yautja_recon.sh
sudo ./yautja_recon.sh      # -y sin pausas · -q sin explicaciones · -p modo plan · -h ayuda
```

## Aviso legal
Solo para laboratorios y CTF **autorizados**, o engagements con **permiso por escrito**.
El uso contra sistemas sin autorización es ilegal. El autor original y este fork no se hacen
responsables del mal uso.
