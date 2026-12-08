# Hardening de servidor Linux y línea base de seguridad

[![CI](https://github.com/Jait-123/linux-hardening-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Jait-123/linux-hardening-lab/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Endurecimiento de un Ubuntu Server 24.04 LTS desde su instalación por defecto
hasta una línea base medible y verificable, con la automatización necesaria para
demostrar que se mantiene.

🇬🇧 [English version](README.md)

---

## Resultados

| Métrica | Línea base | Final | Variación |
|---|---|---|---|
| **Hardening index (Lynis)** | 59 / 100 | **80 / 100** | **+21** |
| Warnings de Lynis | 2 | **0** | −2 |
| Sugerencias de Lynis | 43 | **23** | −20 |
| Puertos TCP cerrados visibles a un escáner | 65.534 `closed` | **65.534 `filtered`** | descarte silencioso |
| Duración del escaneo completo | 6,1 s | **107 s** | ×17 más lento para un atacante |
| Autenticación SSH | contraseña + llave | **solo llave** | — |
| Parches de seguridad pendientes | 108 (76 de seguridad) | **0** | — |
| Controles verificados automáticamente | ninguno | **46, todos conformes** | — |

La duración del escaneo es en sí misma una métrica de seguridad: cuando el
firewall descarta paquetes en silencio en lugar de responder con RST, el
reconocimiento le cuesta al atacante diecisiete veces más tiempo.

---

## El problema

Un servidor recién instalado llega con configuraciones débiles por defecto: SSH
aceptando contraseñas, servicios corriendo para hardware inexistente, sin
firewall y sin rastro de auditoría. Las organizaciones necesitan llevar esos
equipos a una línea base segura que sea **medible, justificable y repetible**.

Este proyecto hace eso sobre una VM de laboratorio y documenta cada decisión,
incluidos los controles que deliberadamente **no** se aplicaron.

---

## Método

Todas las fases siguen el mismo ciclo:

```
medir → aplicar controles → verificar estado efectivo → documentar
```

No se aplica nada antes de medir el estado de partida, y ningún control se da
por hecho hasta confirmar su **estado efectivo**, nunca releyendo el archivo de
configuración que lo declara.

Esa distinción es el hallazgo central del proyecto. Ver
[Hallazgos principales](#hallazgos-principales).

---

## Arquitectura

### Topología del laboratorio

```mermaid
flowchart LR
    subgraph HOST["Host Windows 11"]
        ADM["Estación de administración<br/>cliente OpenSSH · nmap"]
    end

    subgraph VBOX["Oracle VirtualBox"]
        subgraph VM["srv-hardening-01<br/>Ubuntu Server 24.04.5 LTS"]
            SRV["enp0s8 · 192.168.56.101<br/>enp0s3 · 10.0.2.15"]
        end
    end

    INET(["Internet<br/>repositorios de paquetes"])

    ADM -- "host-only 192.168.56.0/24<br/>SSH · nmap" --> SRV
    SRV -- "NAT · solo saliente" --> INET
```

Dos adaptadores por diseño. **NAT** da salida para parchear pero no acepta
conexiones entrantes. **Solo anfitrión** crea una red privada de administración
entre la estación y la VM, sin exponer el servidor a la red física. El adaptador
puente se descartó deliberadamente.

### Defensa en profundidad

```mermaid
flowchart TB
    A["Intento de conexión<br/>192.168.56.1"] --> B{"UFW<br/>denegar entrante por defecto<br/>permitir 22/tcp desde 192.168.56.0/24"}
    B -- "fuera de alcance" --> DROP["Paquete descartado<br/>sin respuesta"]
    B --> C{"fail2ban<br/>3 fallos / 10 min"}
    C -- "IP bloqueada" --> DROP
    C --> D{"sshd<br/>solo llave · sin root<br/>AllowUsers · MaxAuthTries 3"}
    D -- "rechazado" --> DENY["Permission denied<br/>(publickey)"]
    D --> E["Sesión autenticada<br/>LogLevel VERBOSE"]
    E --> F[("auditd<br/>12 reglas de kernel")]
    E --> G[("AIDE<br/>integridad de archivos")]
    E --> H[("/var/log · /var/log/audit<br/>volúmenes LVM separados<br/>nodev,nosuid,noexec")]
```

Cada capa falla de forma distinta, y es intencional. Una autenticación rechazada
responde al instante; una IP bloqueada no recibe respuesta alguna. El atacante
no puede distinguir si el host está caído, filtrado o simplemente ignorándole.

---

## Controles aplicados

| # | Control | Riesgo que mitiga | Área CIS | Verificado con |
|---|---|---|---|---|
| 1 | SSH: autenticación solo por llave pública | Fuerza bruta de credenciales | Configuración del servidor SSH | `sshd -T` + prueba negativa que devuelve `Permission denied (publickey)` |
| 2 | SSH: `KbdInteractiveAuthentication no` | Vía alterna de contraseña a través de PAM | Configuración del servidor SSH | `sshd -T` |
| 3 | SSH: acceso de root denegado | Acceso privilegiado sin trazabilidad | Configuración del servidor SSH | `sshd -T` |
| 4 | SSH: `MaxAuthTries 3`, `LoginGraceTime 30` | Intentos por conexión | Configuración del servidor SSH | `sshd -T` |
| 5 | SSH: lista blanca `AllowUsers` | Cualquier otra cuenta alcanzando el servicio | Configuración del servidor SSH | `sshd -T` |
| 6 | SSH: reenvío X11, de agente y TCP deshabilitado | Uso del host como pivote | Configuración del servidor SSH | `sshd -T` |
| 7 | SSH: `LogLevel VERBOSE` | Ausencia de huellas de llave en el registro | Registro y auditoría | `sshd -T` |
| 8 | Avisos legales en `/etc/issue` y `/etc/issue.net` | Admisibilidad probatoria de los registros | Banners de advertencia | `sshd -T`, contenido del archivo |
| 9 | UFW: denegar entrante por defecto, SSH limitado a la subred de administración | Exposición de cualquier servicio que se levante | Firewall de host | `ufw status` + nmap: los puertos pasan de `closed` a `filtered` |
| 10 | Servicios innecesarios desactivados (`ModemManager`, `multipathd` **y su socket**, `udisks2`) | Superficie de ataque para hardware inexistente | Servicios de propósito específico | `systemctl is-active` |
| 11 | Protocolos de red sin uso bloqueados (`dccp`, `sctp`, `rds`, `tipc`) | Módulos de kernel con historial de vulnerabilidades | Módulos de kernel de red | `modprobe -n -v` devuelve `/bin/false`; `lsmod` vacío |
| 12 | 108 parches aplicados (76 de seguridad), kernel 6.8.0-139 → 6.8.0-149 | Vulnerabilidades conocidas y ya parcheadas | Gestión de parches | `apt list --upgradable` vacío; banner de OpenSSH cambiado desde el exterior |
| 13 | `unattended-upgrades` con ventana de reinicio a las 03:30 | Parches aplicados pero nunca cargados | Gestión de parches | `--dry-run`, temporizadores habilitados |
| 14 | fail2ban, jail `sshd`, `banaction = ufw[blocktype=deny]` | Fuerza bruta sostenida | Firewall de host | Ataque controlado: IP bloqueada y regla DENY insertada en la posición 1 de UFW |
| 15 | `/var/log` y `/var/log/audit` en volúmenes LVM separados con `nodev,nosuid,noexec` | Saturar los logs tumbando el sistema completo | Configuración del sistema de archivos | `findmnt`; `noexec` confirmado con un binario que se niega a ejecutarse |
| 16 | auditd con 12 reglas (identidad, privilegios, configuración SSH, módulos, hora) | Cambios en archivos críticos sin dejar rastro | Registro y auditoría | `auditctl -l`; evento capturado donde `auid` sobrevive a `sudo` |
| 17 | Base de integridad de archivos con AIDE | Modificación no detectada de archivos del sistema | Registro y auditoría | Archivo de prueba detectado por `aide --check` |
| 18 | `umask 027` | Archivos legibles por todos por defecto | Cuentas y entorno de usuario | `runuser -l <usuario> -c umask` |
| 19 | Caducidad de contraseñas, aplicada también a cuentas **existentes** | Política escrita pero nunca aplicada retroactivamente | Cuentas y entorno de usuario | `chage -l` |
| 20 | `pwquality`: 14 caracteres, 4 clases, `enforce_for_root` | Contraseñas adivinables | Cuentas y entorno de usuario | `pwscore` rechaza contraseñas débiles por el motivo correcto; `passwd` como root también las rechaza ([evidencia](#contraseñas-rondas-de-hash-efectivas-y-política-aplicada-a-root)) |
| 21 | SHA-512 con 640.000 rondas (`sha512 rounds=640000` en `pam_unix`) | Crackeo offline barato de `/etc/shadow` | Cuentas y entorno de usuario | Prefijo `$6$rounds=640000$` en `/etc/shadow` ([evidencia](#contraseñas-rondas-de-hash-efectivas-y-política-aplicada-a-root)) |
| 22 | Core dumps desactivados (limits, sysctl, systemd-coredump, apport) | Secretos escritos a disco al fallar un proceso | Endurecimiento de procesos | `ulimit -c`, `fs.suid_dumpable` |
| 23 | Pertenencias a grupos innecesarias retiradas (`lxd`, `cdrom`, `dip`, `plugdev`) | Escalada de privilegios eludiendo `sudo` | Cuentas y entorno de usuario | `id -nG` |

> Las áreas CIS corresponden a las secciones del CIS Ubuntu Linux 24.04 LTS
> Benchmark. Los números exactos de recomendación varían entre revisiones del
> benchmark y deben leerse del PDF oficial de la versión en uso.

---

## Evidencias

### Firewall: de `closed` a `filtered`

Antes. El host responde con un RST a cada puerto cerrado, confirmando que
existe. El escaneo completo de 65.535 puertos termina en 6,14 segundos.

![Escaneo inicial con 65534 puertos closed](docs/screenshots/01-nmap-baseline-closed.png)

Después. Los paquetes se descartan en silencio. El escáner debe esperar el
timeout de cada puerto, y el mismo escaneo pasa a tardar 107 segundos.

![Escaneo tras activar UFW, con 65534 puertos filtered](docs/screenshots/02-nmap-final-filtered.png)

### SSH: autenticación por contraseña rechazada

La prueba negativa. `-o PubkeyAuthentication=no` fuerza al cliente a intentar
autenticarse por contraseña; el servidor rechaza el método sin llegar a
solicitarla.

![Conexión SSH rechazada con Permission denied publickey](docs/screenshots/03-ssh-password-denied.png)

### fail2ban: bloqueo automático integrado con UFW

Tras tres intentos fallidos, fail2ban inserta una regla DENY **en la posición
1**, por encima de la que permite SSH desde la subred de administración. Como el
firewall aplica la primera coincidencia, la IP queda bloqueada aunque pertenezca
a la red autorizada.

![Bloqueo de fail2ban y la regla resultante en UFW](docs/screenshots/04-fail2ban-ban-ufw.png)

### Contraseñas: rondas de hash efectivas y política aplicada a root

Antes. `SHA_CRYPT_MIN_ROUNDS 640000` estaba en `login.defs`, pero `/etc/shadow`
mostraba `$6$` **sin** `rounds=`: `pam_unix` toma el algoritmo de `login.defs`
pero no las rondas, así que se usaban las 5.000 por defecto. Además, sin
`enforce_for_root`, pwquality solo **avisaba** a root y aceptaba la contraseña
débil en el segundo intento.

Después. Con `sha512 rounds=640000` en la línea de `pam_unix` de
`common-password` y `enforce_for_root` en `pwquality.conf`, la contraseña débil
se rechaza también para root y el hash nuevo es `$6$rounds=640000$`.

![passwd rechaza una contraseña débil de root y el hash muestra rounds=640000](docs/screenshots/06-password-policy-root.png)

### `audit.sh`: 46 controles verificados

![audit.sh reportando 46 de 46 controles conformes](docs/screenshots/05-audit-sh-compliant.png)

---

## Hallazgos principales

Durante el proyecto se registraron catorce hallazgos. **Cinco son el mismo
patrón**, y acabó siendo el hilo conductor:

> **La configuración escrita no es la configuración efectiva.**

| # | Hallazgo | Por qué importó |
|---|---|---|
| 1 | `/etc/ssh/sshd_config.d/50-cloud-init.conf` forzaba `PasswordAuthentication yes` | sshd aplica el **primer** valor que lee. Editar solo `sshd_config` habría dejado abierto el acceso por contraseña sin mostrar error en ningún sitio |
| 2 | `multipathd.socket` seguía activo tras deshabilitar el servicio | La activación por socket relanza el servicio bajo demanda; un inventario que revisara solo unidades `.service` lo habría reportado como neutralizado |
| 3 | fail2ban contaba fallos pero nunca bloqueaba | `apt install` arranca el servicio de inmediato; el posterior `systemctl enable --now` no hizo nada porque ya corría, así que `jail.local` nunca se cargó. **Requería `restart`, no `enable --now`** |
| 4 | `pwquality.conf.d/` no se lee en Ubuntu 24.04 | La política parecía configurada mientras regía el valor por defecto de 8 caracteres de la biblioteca |
| 5 | La propia bitácora del proyecto registró como aplicado un control que nunca se ejecutó | Detectado por `audit.sh` en su primera ejecución completa. El mismo fallo, cometido en la documentación en vez de en el sistema |

Otros tres hallazgos merecen mención:

- **Parchear revirtió un control de hardening.** `needrestart` reinició
  `udisks2` durante la ventana de actualización, dos veces en ocasiones
  distintas. `disable` impide el arranque en el inicio, no un reinicio
  explícito. El hardening no es un estado que se alcanza una vez.
- **Instalar una herramienta de seguridad amplió la superficie de ataque.**
  `aide-common` recomienda un cliente de correo, que depende de un MTA, así que
  **postfix** llegó como dependencia transitiva del detector de intrusiones. Se
  eliminó en lugar de ocultar su banner.
- **Una sugerencia de Lynis era un falso positivo.** *«Use SHA256 or SHA512 in
  AIDE»*: AIDE ya usaba ambos. Lynis busca cadenas literales y `Checksums = H`
  expande a un grupo que los incluye. Documentado, no «corregido».

El método que detectó todo esto es el mismo: **consultar el sistema en
ejecución, no el archivo que acabas de escribir.** `sshd -T`, `auditctl -l`,
`systemctl is-active`, `findmnt`, `fail2ban-client get`, `pwscore`, `runuser`.

---

## `audit.sh`

Un hardening hecho a mano no es reproducible ni verificable por un tercero, y
este proyecto demostró dos veces que los controles se revierten solos. El script
responde a una pregunta: **¿siguen aplicados hoy los controles que apliqué?**

```
$ sudo ./audit.sh

== SSH (fuente: sshd -T, configuracion efectiva) ==
  [PASS] Autenticacion por contrasena deshabilitada
  [PASS] Acceso directo de root denegado
  ...
----------------------------------------
Resumen: 46/46 controles correctos, 0 fallidos
Estado: CONFORME
```

**Decisiones de diseño, tomadas antes de escribir código:**

| Decisión | Elección | Razón |
|---|---|---|
| Qué comprueba | **Estado efectivo**, nunca archivos de configuración | La lección central del proyecto |
| Privilegios | Exige root y **aborta** con código 2 si no lo tiene | Un informe incompleto que parece completo es peor que ninguno |
| Salida | PASS/FALLO por control, código de salida 0 o 1 | Utilizable desde cron o una canalización de CI |
| Estructura | Dos funciones genéricas más una lista de controles | Añadir un control es una línea, no un bloque duplicado |
| Alcance | **Solo reporta, nunca corrige** | Mezclar auditoría y remediación hace que ninguna sea fiable |

Detalles de implementación relevantes:

- `set -uo pipefail` **sin** `set -e`: el script debe seguir comprobando tras un
  fallo.
- Color condicionado a `[[ -t 1 ]]`, para que la salida redirigida quede limpia.
- `runuser -l <usuario> -c umask` abre una **sesión real** a través de PAM. Leer
  `login.defs` habría reportado `027` cuando el valor efectivo era `007`.
- `pwscore` ejecuta **pruebas negativas** automatizadas: dos contraseñas débiles
  deben rechazarse por el motivo correcto.

**En su primera ejecución completa el script falló dos controles**: un servicio
reiniciado por un parche y una pertenencia a grupo que la documentación daba por
retirada. Un script de auditoría que pasa a la primera no demuestra nada; puede
simplemente estar mal escrito.

---

## Limitaciones

Alcance honesto de lo que esta línea base **no** cubre:

| Limitación | Detalle |
|---|---|
| Cobertura parcial del `umask` | El `027` aplica a shells de inicio de sesión. Los procesos no interactivos (cron, servicios, `scp`) mantienen `007`. El riesgo residual es bajo porque el grupo primario es privado, pero la cobertura no es total |
| Base de AIDE local | Reside en el host que protege. Un atacante con root podría alterar archivos y regenerarla. En producción se guardaría una copia externa o de solo lectura |
| AIDE reporta rutas volátiles | Su propio informe y entradas de `/run` aparecen como cambios. Queda pendiente ajustar la configuración |
| Reglas de auditd mutables | No se aplicó el modo inmutable `-e 2`, que exige reiniciar para cualquier cambio de reglas |
| Autenticidad de la ISO sin verificar | El SHA-256 confirmó la **integridad**; la firma GPG no se validó, así que un mirror comprometido podría haber servido un par consistente |
| Las ediciones de PAM pueden revertirse | `/etc/pam.d/common-session` lo genera `pam-auth-update`. Lo correcto sería un perfil propio en `/usr/share/pam-configs/` |
| La política de contraseñas no es retroactiva | Las rondas de hashing solo aplican a contraseñas establecidas tras el cambio |
| Host único, sin registro centralizado | Los logs permanecen locales. Un SIEM queda fuera del alcance de este proyecto |

---

## Deliberadamente no aplicado

| Sugerencia | Motivo |
|---|---|
| Cambiar el puerto de SSH | Seguridad por oscuridad. Un escaneo completo lo encuentra igual, como demuestra el propio `nmap -p-` del proyecto. Complica la operación, la documentación y las reglas de firewall, y el CIS no lo exige |
| Contraseña en el gestor de arranque GRUB | Protege frente a acceso físico a la consola, que no aplica a una VM de laboratorio aislada. Documentado en lugar de aplicado |
| Particiones separadas para `/home` y `/tmp` | El coste supera al beneficio en un host de propósito único. El espacio LVM se destinó a los volúmenes de logs |
| Deshabilitar controladores de almacenamiento USB | No hay puertos físicos en una VM |
| Process accounting y sysstat | Sobrecarga continua para datos de diagnóstico que este proyecto no utiliza |
| Servidor de logs externo | Corresponde a una arquitectura con SIEM, no a un servidor único |

---

## Mejoras posibles

- ~~Convertir los pasos manuales en un rol de Ansible~~: hecho en
  [`ansible/`](ansible/README.md). Validado en la VM del laboratorio: 46/46
  conformes y una segunda ejecución con `changed=0`.
- Ejecutar `audit.sh` desde una canalización de CI contra una VM recién
  aprovisionada.
- Mover la base de AIDE fuera del host y ajustar sus exclusiones.
- Enviar los logs a un recolector central y alertar sobre eventos de auditd.
- Medir la línea base contra el CIS Benchmark oficial con OpenSCAP, además de
  Lynis.

---

## Competencias demostradas

- **Administración de sistemas Linux**: LVM, unidades de systemd y activación
  por socket, PAM, opciones de montaje, gestión de paquetes.
- **Seguridad de redes**: diseño de firewall de host con mínimo privilegio,
  segmentación de red, análisis de exposición de servicios, escaneo con nmap e
  interpretación de resultados.
- **Líneas base de seguridad**: CIS Benchmark como referencia, auditoría con
  Lynis, priorización de 43 sugerencias en aplicadas, descartadas, fuera de
  alcance y falsos positivos.
- **Registro y auditoría**: diseño de reglas de auditd, monitorización de
  integridad de archivos, comprensión de `auid` como base para atribuir acciones
  a personas.
- **Disciplina de verificación**: pruebas negativas, consulta del estado
  efectivo, distinción entre un error esperado y un fallo real.
- **Automatización**: scripting en Bash con estructura mantenible y códigos de
  salida aptos para CI.
- **Documentación técnica**: trazabilidad control-riesgo, compromisos
  documentados, limitaciones reconocidas y una corrección registrada cuando la
  propia documentación resultó errónea.

---

## Tecnologías

`Ubuntu Server 24.04.5 LTS` · `VirtualBox` · `OpenSSH` · `UFW` · `fail2ban` ·
`auditd` · `AIDE` · `LVM` · `PAM` · `pwquality` · `unattended-upgrades` ·
`Lynis` · `nmap` · `Bash` · `CIS Benchmark`

---

## Contenido del repositorio

```
.
├── README.md              # versión en inglés
├── README.es.md           # este documento
├── ansible/               # rol que aplica la línea base y la verifica con audit.sh
├── scripts/
│   └── audit.sh           # 46 comprobaciones automatizadas
└── docs/
    └── screenshots/       # evidencias antes/después
```

Las evidencias en bruto (informes de Lynis, salidas de nmap, eventos de auditd,
archivos de configuración) se generaron en todas las fases y están disponibles
bajo petición; se mantienen fuera del repositorio para conservar su legibilidad.

---

## Ética y alcance

Todo el trabajo se realizó sobre una máquina virtual propiedad del autor, en una
red aislada de tipo host-only. En ningún momento se escaneó ni se probó un
sistema de terceros. La prueba de fuerza bruta se dirigió al servidor propio del
autor desde su propia estación de trabajo.

## Licencia

[MIT](LICENSE) © 2026 Luis Jair Santa Cruz
