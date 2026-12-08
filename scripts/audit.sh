#!/usr/bin/env bash
#
# audit.sh - Verifica el ESTADO EFECTIVO de los controles de hardening.
#
# Proyecto 1 - Linux Server Hardening & Security Baseline
# Autor: Luis Jair Santa Cruz
#
# PRINCIPIO DE DISENO
# Cada control se comprueba consultando el estado real del sistema
# (sshd -T, auditctl -l, findmnt, systemctl is-active, pwscore), nunca leyendo
# el archivo de configuracion que lo declara. Durante el proyecto se
# encontraron cuatro casos en los que la configuracion escrita NO era la
# efectiva: 50-cloud-init.conf imponia PasswordAuthentication yes,
# multipathd.socket seguia activo tras deshabilitar el servicio, jail.local de
# fail2ban no se habia cargado, y pwquality.conf.d no se lee en Ubuntu 24.04.
#
# El script NO modifica nada: solo reporta.
#
# Uso:    sudo ./audit.sh
# Salida: 0 = todos los controles correctos
#         1 = al menos un control fallido
#         2 = no se ejecuto como root

set -uo pipefail

# Parametros del entorno. Se pueden sobrescribir sin editar el script:
#   AUDIT_USER=otro AUDIT_NET=10.0.0.0/24 sudo -E ./audit.sh
# El flag -E de sudo es necesario para conservar las variables de entorno.
USUARIO_ADMIN="${AUDIT_USER:-ljair}"
RED_ADMIN="${AUDIT_NET:-192.168.56.0/24}"

PASS=0
FALLO=0

# Color solo si la salida va a un terminal: al redirigir a un archivo no se
# guardan codigos de escape ilegibles.
if [[ -t 1 ]]; then
  VERDE=$'\e[32m'; ROJO=$'\e[31m'; NEGRITA=$'\e[1m'; FIN=$'\e[0m'
else
  VERDE=""; ROJO=""; NEGRITA=""; FIN=""
fi

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: requiere root (sshd -T, ufw y auditctl lo necesitan)." >&2
  echo "Se aborta: un informe incompleto que parece completo es peor que ninguno." >&2
  exit 2
fi

seccion() { printf '\n%s== %s ==%s\n' "$NEGRITA" "$1" "$FIN"; }

# comprobar <descripcion> <comando> <patron_esperado>
# El control pasa si la salida del comando coincide con el patron.
comprobar() {
  local desc="$1" cmd="$2" patron="$3" salida
  salida="$(eval "$cmd" 2>/dev/null)"
  if grep -Eqi -- "$patron" <<< "$salida"; then
    PASS=$((PASS + 1))
    printf '  [%sPASS%s] %s\n' "$VERDE" "$FIN" "$desc"
  else
    FALLO=$((FALLO + 1))
    printf '  [%sFALLO%s] %s\n' "$ROJO" "$FIN" "$desc"
    printf '          esperado: %s | obtenido: %s\n' "$patron" "${salida:-<vacio>}"
  fi
}

# comprobar_ausente <descripcion> <comando> <patron_que_no_debe_aparecer>
# El control pasa si el patron NO aparece en la salida.
comprobar_ausente() {
  local desc="$1" cmd="$2" patron="$3" salida
  salida="$(eval "$cmd" 2>/dev/null)"
  if grep -Eqi -- "$patron" <<< "$salida"; then
    FALLO=$((FALLO + 1))
    printf '  [%sFALLO%s] %s\n' "$ROJO" "$FIN" "$desc"
    printf '          no debia aparecer: %s | obtenido: %s\n' "$patron" "$salida"
  else
    PASS=$((PASS + 1))
    printf '  [%sPASS%s] %s\n' "$VERDE" "$FIN" "$desc"
  fi
}

printf '%sAuditoria de hardening - %s - %s%s\n' \
  "$NEGRITA" "$(hostname)" "$(date '+%F %T')" "$FIN"

# ---------------------------------------------------------------- SSH -------
seccion "SSH (fuente: sshd -T, configuracion efectiva)"
comprobar "Autenticacion por contrasena deshabilitada" \
  "sshd -T | grep -i '^passwordauthentication'" "^passwordauthentication no$"
comprobar "Autenticacion interactiva por teclado deshabilitada" \
  "sshd -T | grep -i '^kbdinteractiveauthentication'" "^kbdinteractiveauthentication no$"
comprobar "Acceso directo de root denegado" \
  "sshd -T | grep -i '^permitrootlogin'" "^permitrootlogin no$"
comprobar "Maximo 3 intentos de autenticacion" \
  "sshd -T | grep -i '^maxauthtries'" "^maxauthtries 3$"
comprobar "Reenvio X11 deshabilitado" \
  "sshd -T | grep -i '^x11forwarding'" "^x11forwarding no$"
comprobar "Reenvio TCP deshabilitado" \
  "sshd -T | grep -i '^allowtcpforwarding'" "^allowtcpforwarding no$"
comprobar "Reenvio de agente deshabilitado" \
  "sshd -T | grep -i '^allowagentforwarding'" "^allowagentforwarding no$"
comprobar "Nivel de registro VERBOSE" \
  "sshd -T | grep -i '^loglevel'" "^loglevel VERBOSE$"
comprobar "Lista blanca de usuarios activa" \
  "sshd -T | grep -i '^allowusers'" "^allowusers ${USUARIO_ADMIN}$"
comprobar "Banner legal configurado" \
  "sshd -T | grep -i '^banner'" "^banner /etc/issue.net$"

# ----------------------------------------------------------- Firewall -------
seccion "Firewall (fuente: ufw status)"
comprobar "UFW activo" \
  "ufw status | head -1" "^Status: active$"
comprobar "Politica entrante por defecto: denegar" \
  "ufw status verbose | grep -i '^Default'" "deny \(incoming\)"
comprobar "SSH restringido a la red de administracion" \
  "ufw status | grep '22/tcp'" "${RED_ADMIN}"

# -------------------------------------------------- Superficie expuesta -----
seccion "Superficie expuesta (fuente: systemctl, modprobe, dpkg)"
comprobar "ModemManager inactivo" "systemctl is-active ModemManager" "^inactive$"
comprobar "multipathd inactivo" "systemctl is-active multipathd" "^inactive$"
comprobar "multipathd.socket inactivo" "systemctl is-active multipathd.socket" "^inactive$"
comprobar "udisks2 inactivo" "systemctl is-active udisks2" "^inactive$"
comprobar "apport deshabilitado" "systemctl is-enabled apport 2>&1" "disabled|masked|No such file"
comprobar "Sin servidor de correo instalado" \
  "dpkg -l 2>/dev/null | grep -c '^ii.*postfix'" "^0$"
comprobar "4 protocolos de red bloqueados (dccp, sctp, rds, tipc)" \
  "for m in dccp sctp rds tipc; do modprobe -n -v \$m 2>&1; done | grep -c '/bin/false'" "^4$"
comprobar "Ningun protocolo bloqueado esta cargado" \
  "lsmod | grep -cE '^(dccp|sctp|rds|tipc) '" "^0$"

# ------------------------------------------------------------ Parches -------
seccion "Gestion de parches (fuente: apt, systemctl)"
comprobar "Sin actualizaciones pendientes" \
  "apt list --upgradable 2>/dev/null | tail -n +2 | wc -l" "^0$"
comprobar "unattended-upgrades habilitado" \
  "systemctl is-enabled unattended-upgrades 2>&1" "^enabled$"
comprobar "Temporizador de actualizacion diaria habilitado" \
  "systemctl is-enabled apt-daily-upgrade.timer 2>&1" "^enabled$"

# ---------------------------------------------------------- fail2ban --------
seccion "Defensa ante fuerza bruta (fuente: fail2ban-client)"
comprobar "fail2ban activo" "systemctl is-active fail2ban" "^active$"
comprobar "Jail sshd cargada" "fail2ban-client status" "sshd"
comprobar "maxretry efectivo = 3" "fail2ban-client get sshd maxretry" "^3$"
comprobar "Bloqueo integrado con UFW" "fail2ban-client get sshd actions" "ufw"

# --------------------------------------------------------- Auditoria --------
seccion "Auditoria e integridad (fuente: auditctl, systemctl, filesystem)"
comprobar "auditd activo" "systemctl is-active auditd" "^active$"
comprobar "12 reglas de auditoria cargadas en el kernel" "auditctl -l | wc -l" "^12$"
comprobar "Reglas sobre archivos de identidad" "auditctl -l | grep -c 'identidad'" "^4$"
comprobar "Reglas sobre escalada de privilegios" "auditctl -l | grep -c 'privilegios'" "^2$"
comprobar "Reglas sobre configuracion de SSH" "auditctl -l | grep -c 'acceso-ssh'" "^2$"
comprobar "Base de datos de AIDE presente" \
  "test -s /var/lib/aide/aide.db && echo existe" "^existe$"

# ------------------------------------------------ Sistema de archivos -------
seccion "Sistema de archivos (fuente: findmnt, opciones efectivas)"
comprobar "/var/log en volumen propio" "findmnt -no SOURCE /var/log" "lv_varlog"
comprobar "/var/log con nodev, nosuid y noexec" \
  "findmnt -no OPTIONS /var/log | tr ',' '\n' | grep -cE '^(nodev|nosuid|noexec)$'" "^3$"
comprobar "/var/log/audit en volumen propio" "findmnt -no SOURCE /var/log/audit" "lv_varlogaudit"
comprobar "/var/log/audit con nodev, nosuid y noexec" \
  "findmnt -no OPTIONS /var/log/audit | tr ',' '\n' | grep -cE '^(nodev|nosuid|noexec)$'" "^3$"

# ------------------------------------------------ Cuentas y contrasenas -----
seccion "Cuentas y contrasenas (fuente: runuser, pwscore, chage, id)"
comprobar "umask efectivo 027 en sesion de usuario" \
  "runuser -l ${USUARIO_ADMIN} -c umask" "^0027$"
comprobar "Contrasena corta rechazada por pwquality" \
  "echo 'Abc1!defg' | pwscore 2>&1" "shorter than 14"
comprobar "Contrasena sin simbolo rechazada por pwquality" \
  "echo 'Verano2026' | pwscore 2>&1" "non-alphanumeric"
comprobar "Caducidad de contrasena aplicada a la cuenta existente" \
  "chage -l ${USUARIO_ADMIN} | grep -i 'maximum number'" "365"
comprobar_ausente "Usuario sin pertenencia al grupo lxd (escalada a root)" \
  "id -nG ${USUARIO_ADMIN}" "(^| )lxd( |$)"
comprobar "Un unico usuario con UID 0" \
  "awk -F: '\$3==0 {print \$1}' /etc/passwd | wc -l" "^1$"

# -------------------------------------------------------- Core dumps -------
seccion "Core dumps (fuente: sysctl, runuser)"
comprobar "fs.suid_dumpable = 0" "sysctl -n fs.suid_dumpable" "^0$"
comprobar "Limite de core dump en 0 para sesiones de usuario" \
  "runuser -l ${USUARIO_ADMIN} -c 'ulimit -c'" "^0$"

# ----------------------------------------------------------- Resumen -------
TOTAL=$((PASS + FALLO))
printf '\n%s----------------------------------------%s\n' "$NEGRITA" "$FIN"
printf '%sResumen: %d/%d controles correctos, %d fallidos%s\n' \
  "$NEGRITA" "$PASS" "$TOTAL" "$FALLO" "$FIN"

if [[ $FALLO -eq 0 ]]; then
  printf '%sEstado: CONFORME%s\n' "$VERDE" "$FIN"
  exit 0
else
  printf '%sEstado: NO CONFORME - revisar los controles marcados%s\n' "$ROJO" "$FIN"
  exit 1
fi
