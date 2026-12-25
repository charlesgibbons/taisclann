# The Taisclann probe

The probe is a small program that runs on a server and reports what only the server itself can see. Collectors and connections read other systems' APIs; the probe reads the host.

| It reports | Linux | Windows | macOS |
| --- | --- | --- | --- |
| The host: name, addresses, operating system and version, kernel or build, CPU, memory, serial number, physical or virtual, last start | `/etc/os-release`, `/proc`, `/sys/class/dmi` | CIM (`Win32_OperatingSystem`, `Win32_ComputerSystem`, `Win32_BIOS`) | `sw_vers`, `sysctl`, `ioreg` |
| Running services | `systemctl` | `Get-Service` | `launchctl list` (not Apple's own) |
| Listening TCP ports, with the process behind each | `/proc/net/tcp`, `/proc/<pid>/fd` | `Get-NetTCPConnection`, `Get-Process` | `lsof` |
| Outbound connections to other servers | `/proc/net/tcp` | `Get-NetTCPConnection` | `lsof` |
| Installed software | dpkg, rpm, apk | the Uninstall registry keys | applications (`system_profiler`), Homebrew |
| Updates waiting, security updates waiting, CVEs they fix, last patched, restart needed | apt, dnf or yum, zypper, apk | Windows Update agent, `Get-HotFix` | `softwareupdate`, install history |

You manage probes under **Agents** in Taisclann: deploy them, put them in groups, tell them how often to report and what to read, ask one to report now, update them, or take them off a server. See [AGENTS.md](AGENTS.md).

It only reads. It opens no port, changes nothing on the host, and makes no outbound connection except to Taisclann (and, on Red Hat-like systems with no package metadata cached yet, the package manager's usual check of its own repositories). It is one file with no dependencies, built for Linux, Windows and macOS on x86-64 and ARM64.

## What happens to what it sends

Each host is a **server** in the review queue, under the enrolment key's source (`probes` unless you chose another). Nothing reaches the register until someone approves it, and once approved later runs keep it up to date, field by field, with the same provenance rules as every other source: a value a person set is never overwritten without review.

- **Database engines** it sees listening (PostgreSQL, MySQL, MariaDB, MongoDB, Redis, SQL Server, Oracle) become **databases** that run on the server, with the engine's version.
- **Dependencies:** when a server keeps a connection open to another server's address, it depends on that server, labelled with the ports ("5432/tcp"). The other end is found by its IP address: another host reporting to the same source, or a server fact sheet already in the register. The relation is made once both are approved, and is marked as inferred, so it can be told apart from one a person drew.
- **Gone:** each run is complete for its own host. A database that stops listening on one host is flagged as no longer seen; no other host is affected.
- The server's **listening ports**, **outbound connections**, **running services** and **installed software** are kept on its fact sheet, one per line, so they can be searched.

## Findings

With the probe reporting, **Findings** adds:

| Finding | When |
| --- | --- |
| Security updates missing | The update tool has security updates waiting (with the CVEs they fix, on Red Hat-like systems, SUSE and Windows). |
| Not patched for over 60 or 120 days | The last update installed is that old. |
| Restart needed to finish updating | Updates are installed but the server has not restarted. |
| Sensitive service listening on every network | Remote Desktop, SMB, databases, Redis, Elasticsearch, Docker's API without TLS, VNC and others listen on every interface or a routable address. High where the service answers without a password by default, or the server has a public IP. |
| Vulnerability being exploited in the wild | A CVE from the missing updates or the installed software is on CISA's Known Exploited Vulnerabilities list. |
| Installed software past, or near, its end of life | From endoflife.date: Python, Node.js, PHP, Tomcat, PostgreSQL, SQL Server and the other products it knows. |
| Installed programs with published vulnerabilities | From the NVD, for programs whose names Taisclann knows: Chrome, Firefox, Edge, 7-Zip, Notepad++, PuTTY, WinSCP, Git, Python, OpenSSL, VS Code, Docker Desktop and more. |
| The operating system is past or near its end of life | As before, from its name and version. |

The outside feeds are turned on under **Administration → Security data**.

**Linux distributions' own packages** are not looked up in the NVD or endoflife.date. Distributions such as Ubuntu, Debian and Red Hat fix vulnerabilities by backporting patches without changing the upstream version number, so `openssl 3.0.2` on Ubuntu 22.04 may well have every fix. Comparing it with the NVD would report vulnerabilities that are not there. For those packages the distribution's own security updates (missing updates and the CVEs they fix) and the operating system's end of life are the reliable signals. Software installed on Windows and macOS, and with Homebrew, is checked against the feeds.

## Installing it

An administrator makes an **enrolment key** under **Administration → Probes**: a name, the source its hosts report to, how long it lasts (up to a year) and, if you like, how many hosts it may enrol. Taisclann shows the code once, with the commands below filled in.

### Linux and macOS

```sh
curl -fsS -k --pinnedpubkey 'sha256//…' https://taisclann.example.org/api/probe/install.sh | sudo TAISCLANN_PROBE_CODE='tcpe_…' sh
```

The installer comes from your Taisclann and fetches the probe from it. Where Taisclann has a self-signed certificate, `--pinnedpubkey` makes curl trust only Taisclann's own key, so `-k` does not open the door to anyone else. The installer copies the probe to `/usr/local/bin/taisclann-probe`, enrols the host, schedules its check-ins and reports once.

An installed probe **checks in every 15 minutes**: a few small requests for its group's settings and any commands. It reads the host and reports only when its group's interval has passed (six hours unless you change it) or someone asks it to.

- On Linux it is a systemd timer, `taisclann-probe.timer`, running a hardened one-shot service (no new privileges, a read-only view of the system and home folders, private `/tmp`, low CPU and disk priority). Without systemd it is a cron file, `/etc/cron.d/taisclann-probe`.
- On macOS it is a launch daemon, `uk.taisclann.probe`, logging to `/var/log/taisclann-probe.log`.

### Windows

Download `taisclann-probe.exe` from the Probes page, copy it to the server and, in PowerShell as an administrator:

```powershell
.\taisclann-probe.exe install --url https://taisclann.example.org --code 'tcpe_…'
```

It copies itself to `C:\Program Files\Taisclann\Probe\`, enrols the host, adds a scheduled task, **Taisclann probe**, that checks in as SYSTEM every 15 minutes, and reports once. `/api/probe/install.ps1` on your Taisclann does the same without copying the file first, checking Taisclann's certificate itself. It needs Windows PowerShell 5.1, which every supported Windows has.

### Many servers

Use **Agents → Deploy**: push over SSH from a collector, or download a package for Ansible, Intune, Configuration Manager, Group Policy or PowerShell remoting with the code built in ([AGENTS.md](AGENTS.md)). Or run the probe yourself from any tool that can copy a file and run a command, with the code in a file only administrators can read:

```sh
taisclann-probe install --url https://taisclann.example.org --code-file /etc/taisclann/enrolment-code
```

Running install again on a host is safe: it re-enrols in place and keeps the host's record.

### Other commands

```text
taisclann-probe check               check in: settings, commands, update; report if due (the schedule runs this)
taisclann-probe run                 check in and report this host now
taisclann-probe print [--items]     read this host and print what it found (or the items it would send); sends nothing
taisclann-probe status              the enrolment and the last run
taisclann-probe uninstall [--forget]  remove the schedule and the installed copy; --forget deletes the identity too
```

`print` is the way to see exactly what the probe would send before enrolling anything.

## Permissions

Run it as root, or as SYSTEM or an administrator on Windows. As an ordinary user it still works, but it cannot name the processes behind other users' ports, read the hardware serial number, or (on some systems) check for updates, and it says so in its notes.

## How it stays safe

- **One key per host.** On enrolment each host makes its own Ed25519 key pair; the private key stays in `/var/lib/taisclann-probe/identity.json` (`C:\ProgramData\Taisclann\Probe` on Windows, `/Library/Application Support/Taisclann Probe` on macOS), readable only by root, SYSTEM or administrators. Each run signs a fresh challenge for a 15-minute token.
- **A host can only speak for itself.** The token can only send items whose keys start with `host:<its host ID>`, to its key's source. It cannot read the register or anything else. A leaked identity can at worst send false reports about that one host, which still go through review.
- **The host ID** is a hash of the machine's own identifier (`/etc/machine-id`, `MachineGuid`, `IOPlatformUUID`), never the identifier itself. A cloned virtual machine whose identifier changes refuses to send until it is enrolled again, rather than reporting as its original.
- **Enrolment codes** hold a secret Taisclann keeps only as a hash, and expire. Revoke a key to stop new enrolments; disable a probe to cut a host off at once. Enrolments, re-enrolments, disabling and removal are in the audit log.
- **Certificate pinning.** The code carries Taisclann's certificate fingerprint, so a probe trusts a self-signed Taisclann without copying certificate files, and nothing else. With a certificate from a CA instead, the pin is left out and the system's trusted CAs are used; `--ca-file` names a private CA.
- **Little personal data.** The probe sends no user names, no file contents, no command lines and no environment variables: only process names, package names and versions, addresses and ports.

## Limits

- TCP only: UDP services (DNS, SNMP, syslog) are not listed.
- A connection is seen only if it is open when the probe runs. Short-lived connections (a nightly job) may be missed; dependencies build up over runs.
- On Debian and Ubuntu the count of waiting updates comes from the package lists as last refreshed (by `unattended-upgrades` or `apt update`); the probe does not refresh them. It says so when the lists are over a week old.
- macOS reports which updates are waiting but not which CVEs they fix.
- Containers: the probe reports the host it runs on. Run it on the container host, not in a container.
