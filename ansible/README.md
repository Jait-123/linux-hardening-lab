# Aplicación automatizada de la línea base (Ansible)

Rol `hardening` que aplica sobre Ubuntu Server 24.04 los controles documentados
en el [README principal](../README.es.md) y termina ejecutando
[`scripts/audit.sh`](../scripts/audit.sh) en el host. El play solo se da por
bueno si el script devuelve `CONFORME`: **la verificación del estado efectivo
sigue siendo independiente de quien aplica los cambios.**

```
medir → aplicar (este rol) → verificar (audit.sh) → documentar
```

## Uso

```bash
pip install ansible            # incluye community.general y ansible.posix
cp inventory/hosts.ini.example inventory/hosts.ini   # ajustar IP y usuario

ansible-playbook site.yml --check --diff     # ver qué cambiaría, sin tocar nada
ansible-playbook site.yml                    # aplicar y verificar
ansible-playbook site.yml --tags ssh,firewall
```

Variables principales (`roles/hardening/defaults/main.yml`):

| Variable | Defecto | Para qué |
|---|---|---|
| `hardening_admin_user` | `ljair` | `AllowUsers`, caducidad, umask; se pasa a `audit.sh` como `AUDIT_USER` |
| `hardening_admin_net` | `192.168.56.0/24` | Origen permitido a SSH en UFW; `AUDIT_NET` |
| `hardening_allow_reboot` | `false` | Reiniciar si el upgrade deja un kernel pendiente |
| `hardening_require_log_volumes` | `true` | Detenerse si `/var/log` no está en un volumen propio |
| `hardening_audit_strict` | `true` | Fallar el play si `audit.sh` no devuelve 0 |

## Correspondencia con `audit.sh`

| Área de `audit.sh` | Controles | Archivo de tareas | Tag |
|---|---|---|---|
| SSH | 10 | `02-ssh.yml` | `ssh` |
| Firewall | 3 | `03-firewall.yml` | `firewall` |
| Superficie expuesta | 8 | `06-superficie.yml` | `superficie` |
| Parches | 3 | `01-parches.yml` | `parches` |
| fail2ban | 4 | `04-fail2ban.yml` | `fail2ban` |
| Auditoría e integridad | 6 | `05-auditoria.yml` | `auditoria` |
| Sistema de archivos | 4 | `07-filesystem.yml` | `filesystem` |
| Cuentas y contraseñas | 6 | `08-cuentas.yml` | `cuentas` |
| Core dumps | 2 | `09-coredumps.yml` | `coredumps` |
| **Total** | **46** | | |

## Salvaguardas contra el bloqueo

- Aborta si la cuenta de administración no existe o no tiene llaves en
  `authorized_keys`, **antes** de desactivar las contraseñas.
- La configuración de sshd se valida con `sshd -t` antes de escribirse y antes
  de recargar el servicio.
- La regla de SSH en UFW se crea antes de activar el firewall. Ejecutar el
  playbook **desde la red de administración**: fuera de ella la conexión se
  cortará al activarse UFW.

## Diferencias deliberadas respecto al proceso manual

| Proceso manual | Rol | Motivo |
|---|---|---|
| Servicios `disable` | Servicios `mask` | `needrestart` relanzó `udisks2` dos veces; `mask` lo impide |
| umask vía `login.defs` / `common-session` | `/etc/profile.d/99-hardening-umask.sh` | Ver hallazgo abajo |
| Rondas solo en `login.defs` | `sha512 rounds=640000` en `pam_unix` | `pam_unix` no lee `SHA_CRYPT_MIN_ROUNDS` (hallazgo 2) |
| AIDE con recomendados (llegó postfix) | `--no-install-recommends` | Evita el MTA en lugar de retirarlo después |

## Validación de esta versión

**VM del laboratorio (`svrhardening01`, Ubuntu 24.04), ejecución local:**

| Ejecución | `audit.sh` | `PLAY RECAP` |
|---|---|---|
| Primera (aplicar) | **46/46 CONFORME** | `ok=63 changed=23 failed=0` |
| Segunda (idempotencia) | **46/46 CONFORME** | `ok=59 changed=0 failed=0` |

![Primera ejecución: 46/46 conformes, changed=23](../docs/screenshots/07-ansible-apply.png)

![Segunda ejecución: 46/46 conformes, changed=0](../docs/screenshots/08-ansible-idempotent.png)

Antes, en un contenedor Ubuntu 24.04 con systemd, se validaron 36/46 controles
y la idempotencia. Los 10 restantes (auditd y sus reglas, AIDE, volúmenes LVM)
no se pueden comprobar en un contenedor; la VM los cubrió.

Comandos usados en la VM (inventario `local ansible_connection=local`):

```bash
ansible-playbook site.yml -K --check --diff -e hardening_audit_rules_file=/etc/audit/rules.d/<archivo>.rules
ansible-playbook site.yml -K -e hardening_audit_rules_file=/etc/audit/rules.d/<archivo>.rules   # dos veces
```

## Hallazgos durante la automatización

Dos nuevos casos del patrón central del proyecto, *la configuración escrita no
es la configuración efectiva*:

1. **umask.** `runuser -l` no carga `common-session` (su archivo PAM no lo
   incluye), y `su -` sí pasa por `pam_umask`, que con `USERGROUPS_ENAB yes`
   convierte `027` en `007`. Con `login.defs` + PAM, el contenedor daba `0022`
   o `0007` según el comando. `/etc/profile.d/` lo leen todas las shells de
   inicio de sesión y da `0027` en ambos casos.
2. **Rondas de hash (control #21).** `SHA_CRYPT_MIN_ROUNDS 640000` en
   `login.defs` no llega a `passwd`. Quien genera el hash es `pam_unix`, en
   `common-password`. Lo comprobé en el contenedor (libpam 1.5.3):

   | Línea de `pam_unix` | Hash resultante |
   |---|---|
   | `yescrypt` (defecto de 24.04) | `$y$…` |
   | sin algoritmo, o `sha512` | `$6$…` **sin** `rounds=` (5000 rondas) |
   | `sha512 rounds=640000` | `$6$rounds=640000$…` |

   La VM del laboratorio muestra `$6$` sin `rounds=`, que es la segunda fila.
   Cambiar la contraseña **no basta**: hace falta `rounds=` en `pam_unix`. El
   rol lo escribe en `common-password` y comprueba la línea. Las rondas solo
   se aplican a contraseñas establecidas después del cambio.
