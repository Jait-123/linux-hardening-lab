# Linux Server Hardening & Security Baseline

[![CI](https://github.com/Jait-123/linux-hardening-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Jait-123/linux-hardening-lab/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Hardening an Ubuntu Server 24.04 LTS host from its default installation to a
measured, verifiable baseline — and building the tooling to prove it stays that
way.

🇪🇸 [Versión en español](README.es.md)

---

## Results

| Metric | Baseline | Final | Change |
|---|---|---|---|
| **Lynis hardening index** | 59 / 100 | **80 / 100** | **+21** |
| Lynis warnings | 2 | **0** | −2 |
| Lynis suggestions | 43 | **23** | −20 |
| Closed TCP ports visible to a scanner | 65,534 `closed` | **65,534 `filtered`** | silent drop |
| Full port scan duration | 6.1 s | **107 s** | ×17 slower for an attacker |
| SSH authentication | password + key | **key only** | — |
| Pending security patches | 108 (76 security) | **0** | — |
| Automated control checks | none | **46, all passing** | — |

The scan duration is a security metric in its own right: once the firewall drops
packets silently instead of answering with RST, reconnaissance costs an attacker
seventeen times more time.

---

## The problem

A freshly installed server ships with weak defaults: SSH accepting passwords,
services running for hardware that does not exist, no firewall, no audit trail.
Organisations need those hosts brought to a secure baseline that is **measurable,
justifiable and repeatable**.

This project does that on a lab VM, and documents every decision — including the
controls deliberately *not* applied.

---

## Method

Every phase follows the same loop:

```
measure → apply controls → verify effective state → document
```

Nothing is applied before the starting state is measured, and no control is
considered done until its **effective state** has been confirmed — never by
re-reading the configuration file that declares it.

That distinction is the core finding of the project. See
[Key findings](#key-findings).

---

## Architecture

### Lab topology

```mermaid
flowchart LR
    subgraph HOST["Windows 11 host"]
        ADM["Admin workstation<br/>OpenSSH client · nmap"]
    end

    subgraph VBOX["Oracle VirtualBox"]
        subgraph VM["srv-hardening-01<br/>Ubuntu Server 24.04.5 LTS"]
            SRV["enp0s8 · 192.168.56.101<br/>enp0s3 · 10.0.2.15"]
        end
    end

    INET(["Internet<br/>package repositories"])

    ADM -- "host-only 192.168.56.0/24<br/>SSH · nmap" --> SRV
    SRV -- "NAT · outbound only" --> INET
```

Two adapters by design. **NAT** provides outbound access for patching but
accepts no inbound connections. **Host-only** creates a private administration
network between the workstation and the VM, without exposing the server to the
physical LAN. A bridged adapter was deliberately avoided.

### Defence in depth

```mermaid
flowchart TB
    A["Connection attempt<br/>192.168.56.1"] --> B{"UFW<br/>default deny inbound<br/>allow 22/tcp from 192.168.56.0/24"}
    B -- "out of scope" --> DROP["Packet dropped<br/>no response"]
    B --> C{"fail2ban<br/>3 failures / 10 min"}
    C -- "banned IP" --> DROP
    C --> D{"sshd<br/>key only · no root<br/>AllowUsers · MaxAuthTries 3"}
    D -- "rejected" --> DENY["Permission denied<br/>(publickey)"]
    D --> E["Authenticated session<br/>LogLevel VERBOSE"]
    E --> F[("auditd<br/>12 kernel rules")]
    E --> G[("AIDE<br/>file integrity")]
    E --> H[("/var/log · /var/log/audit<br/>separate LVM volumes<br/>nodev,nosuid,noexec")]
```

Each layer fails differently, and that is deliberate. A rejected authentication
answers immediately; a banned IP gets no answer at all. The attacker cannot tell
whether the host is down, filtered, or simply ignoring them.

---

## Controls applied

| # | Control | Risk mitigated | CIS area | Verified by |
|---|---|---|---|---|
| 1 | SSH: public-key authentication only | Credential brute force | SSH Server Configuration | `sshd -T` + negative test returning `Permission denied (publickey)` |
| 2 | SSH: `KbdInteractiveAuthentication no` | PAM fallback to passwords | SSH Server Configuration | `sshd -T` |
| 3 | SSH: root login denied | Untraceable privileged access | SSH Server Configuration | `sshd -T` |
| 4 | SSH: `MaxAuthTries 3`, `LoginGraceTime 30` | Attempts per connection | SSH Server Configuration | `sshd -T` |
| 5 | SSH: `AllowUsers` whitelist | Any other account reaching the service | SSH Server Configuration | `sshd -T` |
| 6 | SSH: X11, agent and TCP forwarding disabled | Pivoting through the host | SSH Server Configuration | `sshd -T` |
| 7 | SSH: `LogLevel VERBOSE` | Missing key fingerprints in the audit trail | Logging and Auditing | `sshd -T` |
| 8 | Legal banners on `/etc/issue` and `/etc/issue.net` | Evidentiary admissibility of logs | Warning Banners | `sshd -T`, file contents |
| 9 | UFW: default deny inbound, SSH limited to the admin subnet | Exposure of any service that gets started | Host Based Firewall | `ufw status` + nmap: ports moved from `closed` to `filtered` |
| 10 | Unnecessary services disabled (`ModemManager`, `multipathd` **and its socket**, `udisks2`) | Attack surface for absent hardware | Special Purpose Services | `systemctl is-active` |
| 11 | Unused network protocols blocked (`dccp`, `sctp`, `rds`, `tipc`) | Kernel modules with a vulnerability history | Network Kernel Modules | `modprobe -n -v` returns `/bin/false`; `lsmod` empty |
| 12 | 108 patches applied (76 security), kernel 6.8.0-139 → 6.8.0-149 | Known, already-patched vulnerabilities | Patch Management | `apt list --upgradable` empty; OpenSSH banner changed externally |
| 13 | `unattended-upgrades` with reboot window at 03:30 | Patches applied but never loaded | Patch Management | `--dry-run`, enabled timers |
| 14 | fail2ban, jail `sshd`, `banaction = ufw[blocktype=deny]` | Sustained brute force | Host Based Firewall | Controlled attack: IP banned, DENY rule inserted at UFW position 1 |
| 15 | `/var/log` and `/var/log/audit` on separate LVM volumes with `nodev,nosuid,noexec` | Log flooding taking down the whole system | Filesystem Configuration | `findmnt`; `noexec` confirmed by a binary refusing to run |
| 16 | auditd with 12 rules (identity, privileges, SSH config, modules, time) | Changes to critical files leaving no trace | Logging and Auditing | `auditctl -l`; captured event shows `auid` surviving `sudo` |
| 17 | AIDE file integrity database | Undetected modification of system files | Logging and Auditing | Test file detected by `aide --check` |
| 18 | `umask 027` | World-readable files by default | User Accounts and Environment | `runuser -l <user> -c umask` |
| 19 | Password ageing, applied to **existing** accounts too | Policy written but never enforced retroactively | User Accounts and Environment | `chage -l` |
| 20 | `pwquality`: 14 chars, 4 character classes, `enforce_for_root` | Guessable passwords | User Accounts and Environment | `pwscore` rejects weak passwords with the correct reason; `passwd` as root rejects them too ([evidence](#passwords-effective-hash-rounds-and-policy-enforced-for-root)) |
| 21 | SHA-512 with 640,000 rounds (`sha512 rounds=640000` in `pam_unix`) | Cheap offline cracking of `/etc/shadow` | User Accounts and Environment | `$6$rounds=640000$` prefix in `/etc/shadow` ([evidence](#passwords-effective-hash-rounds-and-policy-enforced-for-root)) |
| 22 | Core dumps disabled (limits, sysctl, systemd-coredump, apport) | Secrets written to disk on crash | Process Hardening | `ulimit -c`, `fs.suid_dumpable` |
| 23 | Unnecessary group memberships removed (`lxd`, `cdrom`, `dip`, `plugdev`) | Privilege escalation bypassing `sudo` | User Accounts and Environment | `id -nG` |

> CIS areas refer to the sections of the CIS Ubuntu Linux 24.04 LTS Benchmark.
> Exact recommendation numbers vary between benchmark revisions and should be
> read from the official PDF for the version in use.

---

## Evidence

### Firewall: `closed` → `filtered`

Before. The host answers every closed port with a RST, confirming it exists.
The full 65,535-port scan completes in 6.14 seconds.

![Baseline scan showing 65534 closed ports](docs/screenshots/01-nmap-baseline-closed.png)

After. Packets are dropped silently. The scanner has to wait for a timeout on
every port, and the same scan now takes 107 seconds.

![Scan after enabling UFW, showing 65534 filtered ports](docs/screenshots/02-nmap-final-filtered.png)

### SSH: password authentication rejected

The negative test. `-o PubkeyAuthentication=no` forces the client to attempt
password authentication; the server refuses the method before even prompting.

![SSH connection rejected with Permission denied publickey](docs/screenshots/03-ssh-password-denied.png)

### fail2ban: automated ban integrated with UFW

After three failed attempts, fail2ban inserts a DENY rule **at position 1** —
above the rule that allows SSH from the administration subnet. Since the
firewall applies the first matching rule, the IP is blocked even though it
belongs to the permitted network.

![fail2ban ban and the resulting UFW rule](docs/screenshots/04-fail2ban-ban-ufw.png)

### Passwords: effective hash rounds and policy enforced for root

Before. `SHA_CRYPT_MIN_ROUNDS 640000` was set in `login.defs`, yet
`/etc/shadow` showed `$6$` **without** `rounds=`: `pam_unix` takes the
algorithm from `login.defs` but not the rounds, so the default 5,000 applied.
And without `enforce_for_root`, pwquality only **warned** root and accepted the
weak password on the second attempt.

After. With `sha512 rounds=640000` on the `pam_unix` line of `common-password`
and `enforce_for_root` in `pwquality.conf`, the weak password is rejected for
root too, and the new hash is `$6$rounds=640000$`.

![passwd rejects a weak root password and the hash shows rounds=640000](docs/screenshots/06-password-policy-root.png)

### `audit.sh`: 46 controls verified

![audit.sh reporting 46 of 46 controls compliant](docs/screenshots/05-audit-sh-compliant.png)

---

## Key findings

Fourteen findings were recorded during the project. **Five are the same pattern**,
and it became the central theme:

> **Written configuration is not effective configuration.**

| # | Finding | Why it mattered |
|---|---|---|
| 1 | `/etc/ssh/sshd_config.d/50-cloud-init.conf` forced `PasswordAuthentication yes` | sshd applies the **first** value it reads. Editing only `sshd_config` would have left password login open with no error shown anywhere |
| 2 | `multipathd.socket` stayed active after the service was disabled | Socket activation restarts the service on demand; an inventory checking only `.service` units would have reported it neutralised |
| 3 | fail2ban counted failures but never banned | `apt install` starts the service immediately; the later `systemctl enable --now` did nothing because it was already running, so `jail.local` was never loaded. **Required `restart`, not `enable --now`** |
| 4 | `pwquality.conf.d/` is not read on Ubuntu 24.04 | The policy appeared configured while the library's 8-character default was in force |
| 5 | The project's own log recorded a control as applied that had never been executed | Caught by `audit.sh` on its first full run. The same failure, committed in the documentation rather than the system |

Three further findings are worth calling out:

- **Patching reverted a hardening control.** `needrestart` restarted `udisks2`
  during the upgrade window — twice, on separate occasions. `disable` prevents
  boot-time start, not an explicit restart. Hardening is not a state you reach
  once.
- **Installing a security tool widened the attack surface.** `aide-common`
  recommends a mail client, which depends on an MTA, so **postfix** arrived as a
  transitive dependency of the intrusion detection system. It was removed rather
  than having its banner masked.
- **One Lynis suggestion was a false positive.** *"Use SHA256 or SHA512 in AIDE"*
  — AIDE already used both. Lynis matches literal strings and `Checksums = H`
  expands to a group that includes them. Documented, not "fixed".

The method that caught all of these is the same: **query the running system, not
the file you just wrote.** `sshd -T`, `auditctl -l`, `systemctl is-active`,
`findmnt`, `fail2ban-client get`, `pwscore`, `runuser`.

---

## `audit.sh`

A hardening done by hand is neither reproducible nor verifiable by a third
party, and this project demonstrated twice that controls revert on their own.
The script answers one question: **are the controls I applied still in force
today?**

```
$ sudo ./audit.sh

== SSH (source: sshd -T, effective configuration) ==
  [PASS] Password authentication disabled
  [PASS] Direct root login denied
  ...
----------------------------------------
Summary: 46/46 controls correct, 0 failed
Status: COMPLIANT
```

**Design decisions, made before any code was written:**

| Decision | Choice | Rationale |
|---|---|---|
| What it checks | **Effective state**, never configuration files | The central lesson of the project |
| Privileges | Requires root, **aborts** with exit code 2 otherwise | A partial report that looks complete is worse than none |
| Output | PASS/FAIL per control, exit code 0 or 1 | Usable from cron or a CI pipeline |
| Structure | Two generic functions plus a list of controls | Adding a control is one line, not a copied block |
| Scope | **Reports only, never remediates** | Mixing audit and remediation makes neither trustworthy |

Implementation details worth noting:

- `set -uo pipefail` **without** `set -e` — the script must keep checking after a
  failure.
- Colour output gated on `[[ -t 1 ]]`, so redirected output stays clean.
- `runuser -l <user> -c umask` opens a **real session** through PAM. Reading
  `login.defs` would have reported `027` when the effective value was `007`.
- `pwscore` runs automated **negative tests**: two weak passwords must be
  rejected for the correct reason.

**On its first complete run the script failed two controls** — a service
restarted by a patch, and a group membership the documentation claimed had been
removed. An audit script that passes on its first run proves nothing; it may
simply be wrong.

---

## Limitations

Honest scope of what this baseline does **not** cover:

| Limitation | Detail |
|---|---|
| `umask` coverage is partial | `027` applies to login shells. Non-interactive processes (cron, services, `scp`) still get `007`. Residual risk is low because the primary group is private, but the coverage is not total |
| AIDE database is local | It lives on the host it protects. An attacker with root could alter files and regenerate it. Production would keep an off-host or read-only copy |
| AIDE reports volatile paths | Its own output file and `/run` entries appear as changes. Tuning the configuration is pending |
| auditd rules are mutable | The `-e 2` immutable flag was not applied, as it requires a reboot for any rule change |
| ISO authenticity unverified | SHA-256 confirmed **integrity**; the GPG signature was not validated, so a compromised mirror could have served a consistent pair |
| PAM edits may be reverted | `/etc/pam.d/common-session` is generated by `pam-auth-update`. A custom profile under `/usr/share/pam-configs/` would be the correct approach |
| Password policy is not retroactive | Hash rounds apply only to passwords set after the change |
| Single host, no central logging | Logs stay local. A SIEM is out of scope for this project |

---

## Deliberately not applied

| Suggestion | Reason |
|---|---|
| Change the SSH port | Security through obscurity. A full scan finds it anyway — as the project's own `nmap -p-` demonstrates. It complicates operations, documentation and firewall rules, and CIS does not require it |
| GRUB bootloader password | Protects against physical console access, which does not apply to an isolated lab VM. Documented rather than applied |
| Separate `/home` and `/tmp` partitions | Cost outweighs the benefit for a single-purpose host. The LVM space was spent on log volumes instead |
| Disable USB storage drivers | No physical ports on a VM |
| Process accounting, sysstat | Continuous overhead for diagnostic data not used in this project |
| External logging host | Belongs to a SIEM architecture, not a single server |

---

## Possible improvements

- ~~Convert the manual steps into an Ansible role~~: done in
  [`ansible/`](ansible/README.md) (Spanish). Validated on the lab VM: 46/46
  compliant, and a second run reports `changed=0`.
- Run `audit.sh` from a CI pipeline against a freshly provisioned VM.
- Move the AIDE database off-host and tune its exclusions.
- Ship logs to a central collector and alert on auditd events.
- Measure the baseline against the official CIS Benchmark with OpenSCAP, in
  addition to Lynis.

---

## Skills demonstrated

- **Linux system administration** — LVM, systemd units and socket activation,
  PAM, mount options, package management.
- **Network security** — host firewall design with least privilege, network
  segmentation, service exposure analysis, nmap scanning and interpretation.
- **Security baselining** — CIS Benchmark as a reference, Lynis auditing,
  prioritising 43 suggestions into applied, rejected, out-of-scope and false
  positives.
- **Logging and auditing** — auditd rule design, file integrity monitoring,
  understanding `auid` as the basis for attributing actions to people.
- **Verification discipline** — negative testing, effective-state queries,
  distinguishing an expected error from a real failure.
- **Automation** — Bash scripting with a maintainable structure and CI-usable
  exit codes.
- **Technical writing** — control-to-risk traceability, documented trade-offs,
  acknowledged limitations, and a correction recorded when the documentation
  itself proved wrong.

---

## Stack

`Ubuntu Server 24.04.5 LTS` · `VirtualBox` · `OpenSSH` · `UFW` · `fail2ban` ·
`auditd` · `AIDE` · `LVM` · `PAM` · `pwquality` · `unattended-upgrades` ·
`Lynis` · `nmap` · `Bash` · `CIS Benchmark`

---

## Repository contents

```
.
├── README.md              # this document
├── README.es.md           # Spanish version
├── ansible/               # role that applies the baseline and verifies it with audit.sh
├── scripts/
│   └── audit.sh           # 46 automated control checks
└── docs/
    └── screenshots/       # before/after evidence
```

Raw evidence (Lynis reports, nmap output, auditd events, configuration files)
was produced for every phase and is available on request; it is kept out of the
repository to keep it readable.

---

## Ethics and scope

All work was performed on a virtual machine owned by the author, on an isolated
host-only network. No third-party system was scanned or tested at any point. The
brute-force test targeted the author's own server from the author's own
workstation.

## License

[MIT](LICENSE) © 2026 Luis Jair Santa Cruz
