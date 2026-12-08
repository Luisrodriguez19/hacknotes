---
title: "Metodología: cómo encarar una máquina desde cero (sin miedo, con método)"
excerpt: "El miedo frente a una IP en blanco viene del caos, no de la dificultad. Esta es mi guía de trabajo por fases —preparación, reconocimiento, enumeración por servicio, acceso, escalada, post-explotación y reporte— con cheatsheets listas y un protocolo anti-pánico para cuando me trabo."
date: 2026-12-08
categories:
  - metodologia
tags:
  - metodologia
  - reconocimiento
  - enumeracion
  - escalada-privilegios
  - nmap
  - smb
  - http
  - linux
  - windows
  - windows-server
  - checklist
  - purple-team
toc: true
toc_sticky: true
lab:
  platform: Metodología
  room: "Cómo encarar una máquina desde cero"
  os: "Linux · Windows · Windows Server"
  difficulty: "Guía de trabajo / referencia de campo"
tools: [nmap, nxc, enum4linux-ng, smbclient, ffuf, feroxbuster, gobuster, searchsploit, hydra, linpeas, winpeas, BloodHound, chisel]
chain:
  - { l: "Preparación", id: "Setup" }
  - { l: "Reconocimiento", id: "TA0043" }
  - { l: "Enumeración por servicio", id: "TA0007" }
  - { l: "Acceso inicial", id: "TA0001" }
  - { l: "Shell estable", id: "TA0002" }
  - { l: "Escalada de privilegios", id: "TA0004" }
  - { l: "Post-explotación", id: "TA0008" }
  - { l: "Evidencia y reporte", id: "Report" }
attack:
  - { id: T1046, name: Network Service Discovery, tactic: Discovery }
  - { id: T1595.003, name: Wordlist Scanning, tactic: Reconnaissance }
  - { id: T1087, name: Account Discovery, tactic: Discovery }
  - { id: T1110, name: Brute Force, tactic: Credential Access }
  - { id: T1190, name: Exploit Public-Facing Application, tactic: Initial Access }
  - { id: T1068, name: Exploitation for Privilege Escalation, tactic: Privilege Escalation }
  - { id: T1548, name: Abuse Elevation Control Mechanism, tactic: Privilege Escalation }
  - { id: T1003, name: OS Credential Dumping, tactic: Credential Access }
  - { id: T1021, name: Remote Services, tactic: Lateral Movement }
tldr_en: "A phase-by-phase field methodology for approaching a target from zero: prep, recon, per-service enumeration (FTP/SSH/SMB/HTTP/SNMP/LDAP/MSSQL/RDP/WinRM and more), initial access, shell stabilization, Linux and Windows privilege escalation, post-exploitation and reporting, plus an anti-panic 'when stuck' checklist. Commands are sanitized (use $IP); every noisy step carries its detection and mitigation so the guide serves red and blue alike."
cover: /assets/images/writeups/blue-nmap-ms17010.jpg
---

> ⚠️ **Uso autorizado.** Esta metodología es para laboratorios propios (TryHackMe, HTB, VMs)
> y para engagements con **alcance y autorización por escrito**. Fuera de eso, estas técnicas
> son delito. La regla de oro del pentester: *no hay prueba sin permiso firmado.*

El miedo frente a una máquina nueva casi nunca viene de que sea difícil: viene de **no saber por
dónde empezar**. Y eso se arregla con método. Una máquina no se adivina, **se recorre**. Si
sigo el mismo orden siempre, el pánico se convierte en una lista de tareas, y la lista siempre
tiene un siguiente paso. Esta es mi guía para no quedarme en blanco.

## El mapa mental

```mermaid
flowchart TD
    A[0 · Preparación] --> B[1 · Reconocimiento]
    B --> C[2 · Enumeración por servicio]
    C --> D{¿Vector de acceso?}
    D -- No --> C
    D -- Sí --> E[3 · Acceso inicial]
    E --> F[4 · Shell estable]
    F --> G[5 · Escalada de privilegios]
    G --> H{¿root / SYSTEM?}
    H -- No --> C
    H -- Sí --> I[6 · Post-explotación]
    I --> J[7 · Evidencia y reporte]
```

La flecha clave es la que **vuelve a enumerar**. El 90% de las veces que me trabo, la respuesta
estaba en un output que leí por encima. Enumerar no es un paso: es el estado por defecto.

## Fase 0 · Preparación (2 minutos que ahorran horas)

Antes de lanzar nada: fijo la IP en una variable, creo una carpeta de trabajo y dejo registro.

```bash
export IP=10.10.10.10            # la IP del objetivo, una sola vez
mkdir -p ~/boxes/$IP/{nmap,loot,exploits,www,creds}
cd ~/boxes/$IP
# Registro de la sesión (todo lo que hago queda guardado):
script -q -a ~/boxes/$IP/sesion.log      # o usa tmux + tmux-logging
```

Checklist mental: **¿capturo evidencia desde el minuto cero?** En un engagement real, lo que no
está en captura no existe en el informe.

## Fase 1 · Reconocimiento

Objetivo: saber **qué puertos y servicios** expone, sin asumir nada. Siempre tres barridos: rápido
para empezar a trabajar, completo para no perder nada, y dirigido para versiones.

```bash
# 1) Rápido: ¿qué está abierto? (empieza a trabajar ya)
nmap -sS -T4 --top-ports 1000 -oN nmap/quick.txt $IP

# 2) Completo: TODOS los puertos TCP (esto es lo que la gente olvida)
nmap -sS -p- -T4 --min-rate 2000 -oN nmap/all.txt $IP

# 3) Dirigido: versión + scripts por defecto sobre los puertos abiertos
PORTS=$(grep -oE '^[0-9]+' nmap/all.txt | paste -sd, -)
nmap -sVC -p $PORTS -oN nmap/serv.txt $IP

# 4) No olvides UDP (SNMP, DNS, TFTP, IKE viven ahí)
nmap -sU --top-ports 100 -oN nmap/udp.txt $IP
```

> **Lee cada línea.** El banner de versión, el hostname, un dominio en un certificado TLS, un
> redirect raro: cada detalle es una pista. Anota versiones exactas; son tu entrada a `searchsploit`.

{% capture pt_a %}
Barrido de puertos y versiones con `nmap -sS -p- -sVC`. SYN scan + scripts NSE por defecto para
mapear toda la superficie TCP/UDP del objetivo.
{% endcapture %}
{% capture pt_d %}
- Muchas conexiones SYN a puertos secuenciales desde una IP en poco tiempo → firma clásica de escaneo.
- Detectable en firewall/IDS (Suricata/Snort tienen reglas de *port scan*) y en netflow.
- Alertar por umbral: *N* puertos distintos tocados por la misma IP en *T* segundos.
{% endcapture %}
{% capture pt_m %}
- Exponer solo los puertos necesarios; cerrar o filtrar el resto.
- `rate limiting` / `portsentry` / reglas de IDS para degradar el escaneo.
- Reducir la superficie es la mejor mitigación: lo que no está, no se enumera.
{% endcapture %}
{% include purple.html title="Reconocimiento de servicios" tid="T1046" a=pt_a d=pt_d m=pt_m %}

## Fase 2 · Enumeración por servicio (el corazón)

Por cada puerto abierto hay un mini-playbook. La pregunta siempre es la misma: **¿qué me regala
este servicio sin autenticarme, y qué me da si uso credenciales?**

| Puerto | Servicio | Primer movimiento |
|---|---|---|
| 21 | FTP | login anónimo, versión → exploit |
| 22 | SSH | versión, user enum, ¿llaves? |
| 25 | SMTP | `VRFY`/`EXPN`, enum de usuarios |
| 53 | DNS | zone transfer (`AXFR`), subdominios |
| 80/443 | HTTP(S) | el universo entero (ver abajo) |
| 88 | Kerberos | AS-REP roast, user enum (AD) |
| 110/143 | POP3/IMAP | credenciales, correo |
| 111 | RPCbind | `rpcinfo`, NFS |
| 139/445 | SMB | shares, sesión nula, usuarios |
| 161 | SNMP | `public`, dump de MIBs |
| 389/636 | LDAP | dump anónimo del directorio |
| 1433 | MSSQL | login, `xp_cmdshell` |
| 2049 | NFS | `showmount`, montar shares |
| 3306 | MySQL | login, versión |
| 3389 | RDP | NLA, versión → BlueKeep |
| 5985/5986 | WinRM | ejecución remota con creds |
| 6379 | Redis | sin auth → RCE/escritura |

### FTP (21)
```bash
ftp $IP            # prueba anonymous / anonymous
nmap -p21 --script "ftp-anon,ftp-syst" $IP
# versión vsftpd/ProFTPD exacta -> searchsploit
```

### SSH (22)
```bash
nc -vn $IP 22                     # banner / versión
nmap -p22 --script ssh2-enum-algos,ssh-auth-methods $IP
# OpenSSH < 7.7 permite enum de usuarios; guarda la versión
```

### SMTP (25)
```bash
nmap -p25 --script smtp-commands,smtp-enum-users $IP
smtp-user-enum -M VRFY -U users.txt -t $IP
```

### DNS (53)
```bash
dig axfr @$IP dominio.tld          # transferencia de zona (oro si funciona)
dnsenum dominio.tld
```

### SMB (139/445)  ·  el caballo de batalla
```bash
nxc smb $IP                                   # SO, dominio, signing, SMBv1
nxc smb $IP -u '' -p '' --shares              # sesión nula: shares
nxc smb $IP -u 'guest' -p '' --users          # enum de usuarios (RID)
enum4linux-ng -A $IP
smbclient -L //$IP/ -N                        # listar shares anónimo
smbclient //$IP/Share -N                      # entrar sin credenciales
```

### SNMP (161/udp)
```bash
snmpwalk -v2c -c public $IP                    # 'public' por defecto = dump completo
onesixtyone -c comunidades.txt $IP             # adivinar community string
# Busca procesos, usuarios, software instalado, incluso contraseñas en claro
```

### LDAP (389)
```bash
nxc ldap $IP -u '' -p ''
ldapsearch -x -H ldap://$IP -s base namingcontexts
ldapsearch -x -H ldap://$IP -b "DC=dominio,DC=tld"   # dump anónimo
```

### HTTP / HTTPS (80/443)  ·  el universo
Aquí se gana la mayoría de las máquinas. Orden de ataque:

```bash
whatweb http://$IP ; nikto -h http://$IP          # tecnología + vulns rápidas
# Directorios y archivos:
feroxbuster -u http://$IP -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -x php,txt,html
# Virtual hosts (si hay un dominio en juego):
ffuf -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -u http://$IP -H "Host: FUZZ.dominio.tld" -fs 0
```

Checklist web: `robots.txt`, código fuente y comentarios, `/admin` y paneles, versiones de CMS
(WordPress → `wpscan`), parámetros para **LFI/RFI**, formularios para **SQLi**, subida de archivos,
y plantillas para **SSTI**. Prueba rápida de SSTI:

{% raw %}
```
# Si el input refleja 49, hay SSTI:
{{7*7}}      ${7*7}      <%= 7*7 %>
```
{% endraw %}

## Fase 3 · Del enum al acceso inicial

Con el servicio mapeado, el vector suele ser uno de estos cuatro:

1. **Exploit público** para la versión exacta: `searchsploit <producto> <versión>` (y lee el .py antes de correrlo).
   - **Framework vs. manual.** A veces el módulo de Metasploit no está (en el examen **OSCP** solo se permite MSF en una máquina) o quieres entender qué hace por dentro. Ahí entran los exploits manuales por CVE. Para MS17-010 el ejemplo canónico es **AutoBlue-MS17-010** (3ndG4me): replica EternalBlue sin MSF — su `shell_prep.sh` genera el shellcode con `msfvenom` y el script de exploit groomea el pool de **SMBv1** y envía los paquetes crafteados. Son exploits de **kernel**: en un objetivo sin parchear o con build equivocado pueden tumbar el host (**BSOD**), así que solo en laboratorio, con autorización y con snapshot. La configuración exacta está en el README del repo; la defensa es la misma de siempre (parchear MS17-010, desactivar SMBv1).
2. **Credenciales por defecto / débiles**: admin:admin, creds del fabricante, usuarios enumerados.
3. **Fuerza bruta / spraying** cuando hay un login y un usuario válido:
   ```bash
   hydra -L users.txt -P /usr/share/wordlists/rockyou.txt ssh://$IP
   hydra -l admin -P rockyou.txt $IP http-post-form "/login:user=^USER^&pass=^PASS^:F=incorrect"
   ```
4. **Vulnerabilidad web**: SQLi (`sqlmap`), LFI→RCE, upload de webshell, deserialización, SSTI.

> **Principio de reutilización:** toda credencial que encuentres, pruébala en **todos** los
> servicios (SSH, SMB, WinRM, el panel web). La gente reusa contraseñas; las máquinas también.

{% capture pt_a %}
Fuerza bruta / password spraying con `hydra` o `nxc` contra SSH, SMB, WinRM o un formulario web,
usando usuarios enumerados y diccionarios (`rockyou`).
{% endcapture %}
{% capture pt_d %}
- Ráfaga de autenticaciones fallidas en `auth.log` (SSH), eventos 4625 (Windows), logs del WAF.
- Muchos intentos por minuto desde una IP → alerta en el SIEM; `fail2ban` lo corta en caliente.
- Spraying: *una* contraseña contra *muchos* usuarios es más sigiloso; alertar por volumen de 4625 distribuido.
{% endcapture %}
{% capture pt_m %}
- MFA en todo lo expuesto; autenticación por llave en SSH y deshabilitar password login.
- Políticas de bloqueo por intentos; `fail2ban` / lockout de cuenta.
- Contraseñas robustas y únicas (gestor de secretos), y monitoreo de 4625 / `auth.log`.
{% endcapture %}
{% include purple.html title="Fuerza bruta de credenciales" tid="T1110" a=pt_a d=pt_d m=pt_m %}

## Fase 4 · Estabilizar la shell

Una reverse shell cruda se muere con un Ctrl-C y no tiene autocompletado. Lo primero tras entrar:

```bash
# En la víctima (Linux):
python3 -c 'import pty;pty.spawn("/bin/bash")'
export TERM=xterm
# Ctrl-Z (suspende), y en tu Kali:
stty raw -echo; fg
# Enter dos veces -> shell totalmente interactiva
```

Luego, reconocimiento inmediato de dónde estoy parado:

```bash
id; whoami; hostname; uname -a           # Linux
whoami /all & systeminfo                  # Windows
ip a; cat /etc/passwd; ls -la /home       # ¿qué usuarios hay?
```

## Fase 5 · Escalada de privilegios

Primero automatizo, luego reviso a mano lo que el script marque en rojo.

### Linux
```bash
# Automático:
./linpeas.sh | tee loot/linpeas.txt
# Manual (los sospechosos de siempre):
sudo -l                                   # ¿qué puedo correr como root? -> GTFOBins
find / -perm -4000 -type f 2>/dev/null    # binarios SUID
getcap -r / 2>/dev/null                   # capabilities
cat /etc/crontab; ls -la /etc/cron.*      # tareas programadas con rutas escribibles
find / -writable -type d 2>/dev/null      # directorios escribibles
grep -rniE 'password|passwd|secret' /var/www /home 2>/dev/null   # creds en archivos
```
Cada binario SUID o entrada de `sudo -l` → búscalo en **GTFOBins**.

### Windows
```powershell
# Automático:
.\winpeas.exe
# Manual:
whoami /priv                     # SeImpersonate/SeAssign -> Potato attacks
whoami /groups
# Servicios con binPath sin comillas o permisos débiles:
wmic service get name,pathname,startmode | findstr /i "auto" | findstr /i /v "c:\windows\\"
reg query HKLM\SOFTWARE\...\Installer /v AlwaysInstallElevated   # =1 -> MSI como SYSTEM
cmdkey /list                     # credenciales guardadas
```
Cada privilegio de token o servicio débil → referencia en **LOLBAS** y en la guía de *token abuse*.

Si es un **dominio (Windows Server / AD)**: recoge con BloodHound y busca el camino corto a DA.
```bash
nxc ldap $IP -u user -p pass --bloodhound --collection All -c All
# Kerberoasting / AS-REP roasting:
impacket-GetUserSPNs dominio.tld/user:pass -dc-ip $IP -request
impacket-GetNPUsers dominio.tld/ -usersfile users.txt -dc-ip $IP
```

{% capture pt_a %}
Volcado de credenciales tras obtener privilegios (hashes de SAM/LSASS, secretos de dominio).
Ver también mi script `Lab-SAMDump.ps1` que replica `hashdump` de forma transparente.
{% endcapture %}
{% capture pt_d %}
- Acceso al proceso `lsass.exe` con máscaras `0x1010/0x1410` → Sysmon Event ID 10.
- `reg save HKLM\SAM` en la línea de comandos de `reg.exe`; creación de `*.dmp`.
- Impacket/secretsdump sobre la red deja autenticaciones y creación de servicios/tareas.
{% endcapture %}
{% capture pt_m %}
- LSASS como PPL (`RunAsPPL`) y **Credential Guard** (VBS) para aislar secretos.
- Mínimo privilegio: que un usuario comprometido no sea admin local.
- Rotación de credenciales y monitoreo de acceso a SAM/LSASS (T1003.001/.002).
{% endcapture %}
{% include purple.html title="Volcado de credenciales" tid="T1003" a=pt_a d=pt_d m=pt_m %}

## Fase 6 · Post-explotación (dentro del alcance)

Ya con privilegios máximos, y **solo si el alcance lo permite**:

- **Botín**: hashes, llaves SSH, archivos de configuración, historiales, `.kdbx`, tokens.
- **Pivoting / movimiento lateral**: túneles con `chisel` o `ligolo-ng` para llegar a redes internas; reutiliza credenciales.
- **Persistencia**: solo si el engagement la contempla, y siempre documentada para revertirla.

Regla de higiene: todo lo que dejes (usuarios, archivos, túneles) va en una **lista de limpieza**
para devolver el sistema a su estado original.

## Fase 7 · Evidencia y reporte

El pentest no termina cuando consigues root, sino cuando el cliente entiende **qué arreglar**.

- Captura **mientras** avanzas, no al final: comando, salida y marca de tiempo.
- Cada hallazgo: título, severidad, impacto al negocio, **remediación concreta** y referencia (CVE/CWE/MITRE).
- Si hay CVE con puntaje publicado, cita el **CVSS**; si es de configuración, severidad cualitativa justificada.
- Resumen ejecutivo para gerencia + detalle técnico reproducible para TI.

(En hacknotes mis writeups de [laboratorios]({{ '/categories/' | relative_url }}) siguen justo este
formato: cadena de ataque, ficha, hallazgos y la cara azul de cada paso.)

## "Me trabé" · protocolo anti-pánico

Cuando llevo rato sin avanzar, **no invento**: recorro esta lista en orden. Casi siempre la
respuesta aparece antes del punto 6.

1. **¿Escaneé TODOS los puertos?** (`-p-`, y UDP). El puerto olvidado es el camino olvidado.
2. **¿Leí cada línea** de cada output? Vuelve al `nmap` y a los banners con calma.
3. **¿Probé otra wordlist** / extensiones / vhosts? `raft-large`, `-x php,bak,txt`, subdominios.
4. **¿Reutilicé cada credencial** encontrada en todos los servicios?
5. **¿Tengo la versión exacta** de cada servicio en `searchsploit`?
6. **¿Hay algo en UDP, en un vhost o en un subdirectorio** que ignoré?
7. **Rubber duck**: explícalo en voz alta o escríbelo. Verbalizar el estado destraba el 50%.
8. **Pausa de 10 minutos.** Vuelve y **re-enumera** con ojos nuevos. El caos se vence con método, no con prisa.

## Cierre

Una máquina desde cero no es un muro: es una lista de puertas que reviso en orden. El reconocimiento
dice cuántas puertas hay, la enumeración cuál está floja, y el método hace que nunca me quede sin
siguiente paso. El día que el miedo aparezca, abro esta guía por la Fase 0 y empiezo a recorrer.
El resto es constancia.
