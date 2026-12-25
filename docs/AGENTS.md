# Agents

**Agents** in Taisclann is where you run everything that works on other machines:

- **Probes** run on servers and report the host itself: services, ports, connections, software and updates ([PROBE.md](PROBE.md)).
- **Collectors** run connections to other systems from inside your networks ([DISCOVERY.md](DISCOVERY.md)).

| Page | What it does |
| --- | --- |
| Overview | Probes reporting and silent, versions, groups, collectors online, recent deployments |
| Probes | Every server with a probe: status, group, last check-in and report, version. Choose some and *Report now*, *Move to* a group, *Disable*, *Enable*, *Cancel waiting commands* or *Remove from servers*. Enrolment keys and downloads |
| Collectors | Collectors and their connections, as before (formerly under Administration) |
| Deploy | Push probes over SSH from a collector, make packages, and follow each deployment server by server |
| Groups | How often each group's probes report, what they read, and whether they update themselves |

Reviewers can see the Agents pages; changing anything needs the *collectors:manage* permission (administrators).

## Groups

Every probe is in one group; the default is **All servers**. A group has:

- **Report every** 1 to 168 hours (six by default).
- **What the probes read** besides the host itself: running services; listening ports and connections; installed software; updates and patch state. Turning one off means it is neither read nor sent.
- **Updates:** *keep up to date* (install the version this Taisclann serves, on the next check) or *hold* (stay on the version they run).

Probes check in every 15 minutes, so a change reaches them within that. An enrolment key or deployment names the group its servers join; move probes between groups on the Probes page.

**Updating in stages:** hold your production group, let a test group keep up to date, check the test servers after you upgrade Taisclann, then switch production to keep up to date.

## Commands

On the Probes page, choose servers and:

- **Report now:** the probe reports on its next check, within 15 minutes, whatever its interval.
- **Remove from servers:** the probe takes away its schedule, its installed copy and its identity, then says so. Its record shows *Removed from the server*; what it reported stays in the register.
- **Disable** cuts a probe off at once (its sign-ins are refused); **Forget** deletes its record without touching the server.

Commands wait until the probe next checks in, and each server shows what is waiting and what it did (*Details*).

## Updates and their signature

Each Taisclann image carries the probe builds of its own version. When a group keeps its probes up to date, a probe on another version is offered the build for its platform with its SHA-256 and an **Ed25519 signature**. Taisclann makes that signing key the first time it is needed and gives each probe its public half when it enrols; the probe refuses an update whose signature or SHA-256 does not match, keeps the previous build beside the new one (`taisclann-probe.old`), and runs the new one from its next check.

This protects against a download being changed between Taisclann and the server. It does not protect against Taisclann itself being compromised, which could offer any build: guard Taisclann like the administrative system it is. Probes enrolled with 0.3.3 have no update key; enrol them again (any deployment or the installer does) to let them update themselves.

## Deploying over SSH

**Agents → Deploy → Push over SSH** installs the probe from a collector inside the servers' network:

1. Choose the collector that can reach the servers.
2. Name the servers: host names or addresses, IP ranges (up to a /22, 1,024 addresses, each), or servers already in the register.
3. Give the SSH account and its password or private key (with its passphrase, and a sudo password if it needs one), the port, and whether to use sudo.
4. Choose the group, and Taisclann's address as the servers reach it, then **Deploy**.

What happens:

- **Credentials stay sealed.** The password or key is sealed in your browser to that collector's key (as connection secrets are), so Taisclann stores and sees only ciphertext. The collector opens it for the job and forgets it afterwards; Taisclann drops the sealed copy once the collector has it.
- **A one-day enrolment key** is made for exactly that many servers, sealed to the collector too, and revoked when the deployment finishes or is cancelled.
- **On each server** (eight at a time) the collector signs in, works out the operating system and architecture, copies the probe (checked against its SHA-256) and the enrolment code into a private temporary folder, runs `taisclann-probe install` (with `sudo` unless the account is root) and removes the folder. Windows servers with OpenSSH Server run the Windows installer instead, which fetches the probe from Taisclann.
- **Host keys:** the first deployment to a server records its SSH host key; a later deployment to a server whose key has changed is refused. If a server was rebuilt, *Forget the recorded host key* on its result.
- **Progress, server by server,** with the installer's output (secrets removed). Cancel stops servers not yet started.

The account needs to sign in over SSH and to run the installer as root. A dedicated deployment account with sudo for that one command, or a short-lived key, is better than a personal administrator account.

## Packages

**Agents → Deploy → Make packages** makes an enrolment key (30 days) and offers, with its code built in:

| File | For |
| --- | --- |
| `taisclann-probe.yml` | Ansible, for Linux, macOS and Windows hosts. The code goes in Ansible Vault (`taisclann_probe_code`); each download is checked against its SHA-256 |
| `Install-TaisclannProbe.ps1` | Microsoft Intune or Configuration Manager (run as SYSTEM), or a Group Policy computer startup script. Detection: `C:\ProgramData\Taisclann\Probe\identity.json` exists |
| `Deploy-TaisclannProbe.ps1` | PowerShell remoting (WinRM) to many Windows servers, run by an administrator: `.\Deploy-TaisclannProbe.ps1 -ComputerName srv1, srv2`. It uses your own Windows sign-in (Kerberos), so Taisclann never handles Windows credentials |
| `install-taisclann-probe.sh` | Linux and macOS, from any tool that can run a shell script as root |

Each leaves an enrolled server alone when run again (`-Force` re-enrols on Windows). Treat the files like the code: anyone with one can enrol servers until the key expires or is revoked.

Why WinRM is a script rather than a push: WinRM in a domain signs in with Kerberos or NTLM, and the remoting script lets Windows do that with the administrator's own session rather than Taisclann holding Windows passwords. Windows servers with OpenSSH Server can be pushed to like any other.
