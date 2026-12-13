# Vulnpocalypse collector

The collector runs once a day on your Linux server. It makes a list of the installed packages (an SBOM) of the
host, of the images of the running containers and of app directories you name, runs local checks
(SSH settings, updates, firewall, Docker settings, accounts), matches the package lists with Trivy on the server
and sends the report to Vulnpocalypse in one HTTPS request, sealed to the report key of your account. The service
stores the counts by severity and the sealed report; your browser opens the report on the dashboard.

The collector does not open a port and does not take commands from the service. It writes only below
`/var/lib/vulnpocalypse` and to the file of `--output`; `run.sh` also sets `collector.conf` to mode 600 when others
may read it.

- `install.sh`: installs, schedules and removes the collector (POSIX sh).
- `run.sh`: the wrapper the daily timer runs; `install.sh` writes it to `/usr/local/lib/vulnpocalypse/run.sh`.
- `cmd/`, `internal/`: the collector, a Go program (module `vulnpocalypse-collector`).

## Try it once without installing

With Docker, the wrapper prints what the collector would send and sends nothing:

```sh
curl -fsSLO https://vulnpocalypse.ch/run.sh
less run.sh
sudo sh run.sh scan --dry-run
```

Without `collector.conf` it scans every image of a running container (`docker save` into
`/var/lib/vulnpocalypse/work`, removed at the end), the server id is a random one for this run, and the server
name is `server-` and the first 6 characters of that id.

Without the wrapper, run the image with read-only mounts of the host. The command below is for Debian and
Ubuntu; mount `/var/lib/rpm` on RHEL, Rocky and Alma, `/lib/apk/db` on Alpine. `IMAGE` is the line of the
same name in `run.sh` (the image by its digest).

```sh
IMAGE=ghcr.io/cdutsov/vulnpocalypse/collector:0.3.0@sha256:...   # the IMAGE line of run.sh
sudo docker run --rm --network none --read-only --tmpfs /tmp:size=1g \
  --cap-drop ALL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges \
  -v /etc:/host/etc:ro -v /usr:/host/usr:ro -v /proc:/host/proc:ro -v /sys:/host/sys:ro \
  -v /var/lib/dpkg:/host/var/lib/dpkg:ro \
  "$IMAGE" scan --dry-run --explain --root /host
```

This run does not see what the wrapper adds: the effective sshd settings (`sshd -T`), the firewall rules,
the waiting updates, the process names of listening sockets and the containers. The checks that need them
report `unknown` or fall back to the configuration files.

## Install

```sh
curl -fsSLO https://vulnpocalypse.ch/install.sh
less install.sh
sudo sh install.sh
```

It asks for the server name (Enter takes the host name), then prints a link and a code: open the link, log in,
check the code and connect the server. The collector gets a key of its own (`vulnpocalypse-collector login`).
The key does not go on the command line, where sudo logs it and `ps` shows it. Without a terminal
(automation), create a key of scope collector on the dashboard and give it with `--key-file FILE`, `--key -`
(the key on standard input) or the environment variable `VULNPOCALYPSE_KEY`; the server name is then
`server-` and 6 random hex digits unless `--name` gives one.

Options: `--name NAME`, `--paths "/srv/app /opt/tool"` (app directories whose lockfiles are scanned),
`--images all|none|"nginx:1.27 app:3"` (default `all`: the images of the running containers),
`--mode docker|binary`, `--yes` (send the first report at the end of the install without asking),
`--no-send` (leave the first report to the daily run), `--from DIR` (take the downloads from a directory, for
servers without internet access). On a terminal `install.sh` scans once and shows a summary. Enter sends
that report. Without a terminal it sends the report after the scan unless `--no-send` is given. When the first report fails, for example
because the plan does not have room for another server, `install.sh` prints the answer of the service and
exits with status 1; the collector stays installed.

On a terminal, `install.sh` and `run.sh` print in color and show a spinner while a step runs. Without a
terminal (the daily timer, a pipe, a log file) the output is plain text. `NO_COLOR=1`, `TERM=dumb` or
`VULNPOCALYPSE_COLOR=0` turn the colors off, `VULNPOCALYPSE_COLOR=1` turns them on, and `VULNPOCALYPSE_COLOR=ascii`
uses ASCII signs for terminals without Unicode. `run.sh` passes the choice to the collector steps.

`install.sh` picks Docker mode when Docker runs, binary mode otherwise. It prints every file it writes and
every command it runs. The collector matches the packages on the server and sends the report sealed to the
report key of the account, over HTTPS (TLS).
In Docker mode the installer pulls the collector image by its digest, so Docker checks the content
against it; in binary mode it checks the SHA-256 sums of the collector and of Trivy before it writes anything.

To install without `install.sh`, one command at a time, follow https://vulnpocalypse.ch/install/manual:
the same files, each download with its SHA-256 sum, the timer or cron line. `install.sh --uninstall` removes
such an install too.

| Path | What |
|---|---|
| `/etc/vulnpocalypse/collector.conf` | settings, mode 600, owned by root: `KEY`, `URL`, `NAME`, `MODE`, `PATHS`, `IMAGES`, `EXCLUDE_IMAGES` |
| `/etc/vulnpocalypse/server-id` | a random UUID that identifies the server; kept on reinstall |
| `/usr/local/lib/vulnpocalypse/run.sh` | the wrapper |
| `/usr/local/lib/vulnpocalypse/vulnpocalypse-collector`, `trivy` | binary mode only, SHA-256 checked |
| the system user `vulnpocalypse` | binary mode only: it runs the image and report steps |
| `/var/lib/vulnpocalypse/` | `images.txt` (the images of the last run), and `work/` while a run is going on |
| `/etc/systemd/system/vulnpocalypse-collector.service`, `.timer` | once a day at a random time between 01:00 and 05:59, `Persistent=true` |
| `/etc/cron.d/vulnpocalypse-collector` or a line in `/etc/crontabs/root` | instead of the timer when systemd does not run |

## Install without root

```sh
curl -fsSLO https://vulnpocalypse.ch/install.sh
less install.sh
sh install.sh --user
```

`--user` installs for the user who runs it, in binary mode: the collector and Trivy in
`~/.local/share/vulnpocalypse`, `collector.conf` and `server-id` in `~/.config/vulnpocalypse`, the state in
`~/.local/state/vulnpocalypse`, and a line in the crontab of the user (the paths go with the line, as cron does
not set `XDG_CONFIG_HOME`). The options of the install above work the same; `--mode docker` is refused.
`sh install.sh --update --user` and `sh install.sh --uninstall --user` update and remove such an install.

Without root, `run.sh` does not run `sshd -T`, `nft`, `iptables-save` or the reader of `/proc/<pid>/maps`, and
every step runs as that user. The collector cannot read `/etc/shadow` or the sudoers files. The SSH checks
read the configuration files instead of `sshd -T`. `host.restart_needed`, `users.empty_password`,
`users.sudo_nopasswd` and `net.firewall` (unless ufw or firewalld is on) report `unknown`. The report has no `runtime` part, so
the findings are not ranked by the programs that run. The Docker checks and images work when the user may use
Docker (the group `docker`). The report says `"without_root": true` in `collector`, and the dashboard shows a
note on the server page. The waiting updates (`apt-get -s`, `dnf -C`, `apk version`) and the reboot flag work
without root.

A root install and an install with `--user` have their own server ids. `run.sh` refuses a `collector.conf`
that is not owned by the user who runs it.

## Update

```sh
curl -fsSLO https://vulnpocalypse.ch/install.sh
sudo sh install.sh --update
```

The installer fetches the current installer from the release site over HTTPS. Download the script again once if you
saved a copy before this behaviour was added. For an offline update, `--from DIRECTORY` uses the pinned version of
the script and the files in that directory.

The update takes the key and settings from `/etc/vulnpocalypse/collector.conf` (an option given with `--update` wins)
and keeps the time of the daily report. It removes the old image in Docker mode and sends a report. With `--no-send`,
the daily run sends the next report. The dashboard shows the collector version reported by each server.

Before 0.3.0 the collector was named `vulnpocalypse-agent`: `/etc/vulnpocalypse/agent.conf`,
`vulnpocalypse-agent.timer` (or `/etc/cron.d/vulnpocalypse-agent`) and the binary
`/usr/local/lib/vulnpocalypse/vulnpocalypse-agent`. `--update` reads the settings and the time from those files,
then removes them. In Docker mode it removes the old image `ghcr.io/cdutsov/vulnpocalypse/agent` as well.

## Remove

```sh
sudo sh install.sh --uninstall
```

It removes the timer or cron line, the files above, the user `vulnpocalypse` and the collector image, and prints
each command. To erase the data of the server on our side, delete the server in the dashboard.

## What runs

`run.sh` refuses a `collector.conf` that is not owned by root or that group or others may write (it would
let a local user send the key and the report elsewhere), and sets one that others may read to mode 600.
It refuses a collector image that is not pinned by its digest. One run at a time (`flock`).

First `run.sh`, as root, runs these read-only commands and keeps their output in
`/var/lib/vulnpocalypse/work` (mode 700; removed at the end, also on Ctrl-C, and at the start of the next run
when a run was killed):

| Command | For |
|---|---|
| `sshd -T` (on RHEL 8 with the options of the crypto policy, as the sshd service gets them) | the effective SSH settings (after `Include` files and defaults) |
| `nft list ruleset`, `iptables-save` | whether incoming traffic is filtered (`net.firewall`) |
| `ss -Hltunpe` | the process names of listening sockets |
| `awk` on `/proc/<pid>/maps` of each process with the root directory of PID 1 (not those of containers) | the paths of the files each program has loaded, with `(deleted)` for a file an update replaced (`maps.txt`; the collector in its container may not read the maps of other processes) |
| `rpm -qa --qf '[%{FILEMODES}\t%{FILEUSERNAME}\t%{FILENAMES}\t%{=NAME}\n]'`, filtered by `awk` | on RPM systems: the packages of those files and of the setuid-root files (`rpm-owners.txt`; dpkg and apk databases the collector reads itself) |
| `apt-get -s -o Debug::NoLocking=1 dist-upgrade`, `dnf -C -q check-update`, `dnf -C -q updateinfo list --security`, `apk version -l '<'` | waiting updates, from the local package lists (no download) |
| `cp /run/reboot-required*` | the reboot flag of Debian and Ubuntu |
| `docker ps`, `docker inspect --format …`, `docker info`, `docker image inspect --format …` | container settings (only the fields the checks read: no environment variables, commands or labels), image ids |
| `docker save` | each image of a running container as a tar file (skipped when less than 2 GB would stay free) |

Then the collector runs in three steps, each its own process, so no step both reads the host and reads image
content or talks to the network:

| Step | What it reads and does | User | Network | Time limit |
|---|---|---|---|---|
| host | the host files (read-only) and the command output above; runs the checks, makes the package lists of the host and of `PATHS`, and passes them on as JSON | root | none | 30 minutes |
| image | only the saved images; makes their package lists | unprivileged, with memory and time limits | none | 1 hour |
| report | only the results of the host and image steps; prints the summary and, for `send`, downloads the advisories of their Linux releases and package types, matches them with Trivy, and sends the sealed report | unprivileged, without host files | only for `send` | 30 minutes |

Each step stops itself at its time limit.

### Docker mode

Three containers of the collector image, all with `--read-only`, `--cap-drop ALL`,
`--security-opt no-new-privileges` and CPU, memory and process limits:

1. `vulnpocalypse-collector-host`: root with only `DAC_READ_SEARCH` (read any file), `--network none`, `--memory
   1g`; read-only mounts of `/etc`, `/usr`, `/proc`, `/sys`, `/var/lib/dpkg`, `/var/lib/rpm`,
   `/lib/apk/db`, `/lib/modules` (where they exist outside `/usr`), the `PATHS` directories and the
   command output. Neither the Docker socket nor `/run` is mounted.
2. `vulnpocalypse-collector-images`: user 65534, without capabilities, `--network none`, `--memory 1g`; only the
   directory of the saved images, read-only.
3. `vulnpocalypse-collector-report`: user 65534, without capabilities, `--memory 512m`, the results on standard
   input, one writable directory for an explicit local export; `--network none` except for
   `send`.

### Binary mode

Three processes of `/usr/local/lib/vulnpocalypse/vulnpocalypse-collector` with `nice -n 10`. The host step runs as
root. The image and report steps run as the user `vulnpocalypse` (`setpriv` with `--no-new-privs`, or `su` on
Alpine), with at most 4 GB of address space and 1 hour of CPU time. The systemd service limits the whole
run to 2 GB of memory, one CPU and 3 hours.

### Trivy and Java archives

The collector runs Trivy offline (`--offline-scan --skip-db-update --skip-java-db-update --skip-version-check
--disable-telemetry`). Trivy lists the packages; it does not download anything, look anything up or send
usage data. The report step matches the package lists against the downloaded advisories (see below).

Java archives (`.jar`, `.war`, `.ear`, `.par`) are skipped in Trivy, whose reader for them needs a 1 GB
database. The collector reads them itself, in images and in `PATHS`: it names each archive, and the archives
nested in it (Spring Boot `BOOT-INF/lib`, `WEB-INF/lib`), by its `META-INF/maven/*/*/pom.properties`.
Archives without that file are not listed. Archives of the host below `/usr` come with OS packages and are
covered by the OS package list. The reader has limits, because images come from third parties: archives
over 256 MB, nested archives over 64 MB, more than 200,000 entries, zip files whose entries share data
(zip bombs), more than 5,000 archives or 2 GB read per place are skipped, and `errors` says how many and why.

Trivy starts in `/`. Trivy 0.76.2 applies the relative `--skip-dirs` of a scan of `/` only when it starts
there: from another directory it read all of `/` and stopped at the first Java archive outside `/usr`.

When Trivy does not work, `docker info` fails or the image step does not finish, the places are sent with
`error` set and without packages, so the service keeps their earlier findings. With Docker down, the
images of the last run are listed that way and the Docker checks report `unknown`.

### What the split does not cover

- The host step runs Trivy on `/usr` and on the `PATHS` directories, and the Java reader on archives
  below `PATHS`, as root (in Docker mode with only the right to read files). These are files of your own
  server; the images of third parties are read only in the image step.
- In binary mode the steps share the kernel and the network namespace of the host: the image and report
  steps are a separate user with limits, not a container. On Alpine without the util-linux `setpriv`
  (`apk add setpriv`), `su` drops to the user without `no_new_privs`. Without `setpriv` and `su` the steps
  run as root (run.sh says so).
- With the timer, `/etc` is read-only for run.sh (`ProtectSystem=full`): a `collector.conf` that others may
  read is then reported, not changed.

### Root

The host step runs as root (in the container: root with every capability dropped except
`DAC_READ_SEARCH`, which allows reading any file and nothing else). Root is needed for two things: reading
`/etc/shadow` for `users.empty_password` (only whether the password field is empty is used; hashes are not
kept or sent), and reading package databases and `/usr` files that are not world-readable. Without it,
`users.empty_password` reports `unknown`.

## What is read

| Files | For |
|---|---|
| `/etc/os-release`, `/etc/debian_version` and other release files | the operating system |
| `/usr`, `/var/lib/dpkg`, `/var/lib/rpm`, `/lib/apk/db` | the host package list (Trivy; every other path is skipped, and so is `/usr/local/lib/vulnpocalypse`, the collector itself) |
| `/proc/sys/kernel/osrelease`, `/usr/lib/modules`, `/lib/modules` | running and installed kernels |
| `/proc/1/net/{tcp,tcp6,udp,udp6}`, `/proc/*/fd` (links only), `/proc/*/comm` | listening sockets and their process names |
| `maps.txt` of `run.sh` (or `/proc/<pid>/maps` when the collector runs as root without it), `/proc/<pid>/comm`, `/proc/<pid>/cgroup`, `/var/lib/dpkg/info/*.list`, `/lib/apk/db/installed` | the running programs: name, systemd unit, the OS packages of the files they have loaded, replaced files (`runtime`, `host.restart_needed`) |
| file modes in `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin`, `/usr/libexec` (3 levels), `/usr/lib` and `/usr/lib64` (2 levels) | setuid-root programs (`runtime`; contents are not read) |
| `/proc/uptime`, `/proc/cpuinfo` (the `hypervisor` flag), `/sys/class/dmi/id/sys_vendor`, `product_name` | uptime, virtualization |
| `/etc/ssh/sshd_config` and its `Include` files | SSH checks, and where a setting comes from |
| `/etc/passwd`, `/etc/shadow`, `/etc/group` | `users.uid0`, `users.empty_password`, group names for file modes |
| `/etc/sudoers`, `/etc/sudoers.d/*` | `users.sudo_nopasswd` |
| owner and mode of `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`, `/etc/group`, `/etc/sudoers`, `sshd_config`, SSH host keys | `fs.sensitive_perms` (contents are not read) |
| `/etc/apt/apt.conf.d/*`, `/etc/dnf/automatic.conf`, `/etc/periodic/*`, `/etc/crontabs/root`, `/etc/systemd/system/*.wants` | `updates.auto_security` |
| `/etc/ufw/ufw.conf`, `/etc/docker/daemon.json`, Docker service files | `net.firewall`, `net.docker_api_tcp` |
| `/proc/sys/kernel/*`, `/proc/sys/fs/protected_*` | `sysctl.hardening` |
| `/sys/fs/selinux/enforce`, `/sys/module/apparmor/parameters/enabled` | `mac.enabled` |
| `/proc/<pid>/status` of the main process of each container | `docker.root_user` (the user it runs as) |
| lockfiles below `PATHS` (`package-lock.json`, `requirements.txt`, `go.mod`, ...) | app package lists |
| `pom.properties` inside Java archives in images and below `PATHS` | Java package lists |

`--explain` prints each file as it is read.

## What is sent

For `send`, the report step:

1. gets the public report key of the account (`GET /api/v2/report-key`, X25519). The browser of the owner
   makes the key pair at the first login and stores the private key only wrapped with a key derived from the
   password (PBKDF2-SHA256);
2. downloads the advisories of the Linux releases and package URL types of the package lists
   (`GET /api/v2/advisory-db?release=debian:13.2&type=npm`): a part of the Trivy database, about 5 MB for a
   Debian release. The service learns the releases and types, not the packages;
3. matches each package list with `trivy sbom` against that part, offline, and counts the findings with a CVE
   in the CISA KEV list, downloaded whole (`GET /api/v2/kev`);
4. seals the report, with the findings in place of the package lists, to the report key (an ephemeral
   X25519 key, HKDF-SHA256, AES-256-GCM; `internal/confidential`), and sends it with the counts of the
   findings by severity and of the known exploited ones (`POST /api/v2/reports/{uuid}`).

The service stores the sealed report and the counts. The server page of the dashboard opens the report in
the browser of the owner. Red Hat Enterprise Linux, Oracle Linux and Fedora are not in the advisory database:
their system packages are noted as not checked, and the packages of apps and images are matched.

The sealed report contains the following fields from `schema/report-v1.schema.json`, without `sboms`, and
`targets`: per package list its place and the findings (vulnerability ID, package, installed and fixed
version, severity, title, status).
- `collector`: version, mode, Trivy version
- `server`: the id of `/etc/vulnpocalypse/server-id` and `NAME` (the name you chose, else `server-` and 6 hex
  digits; never the host name unless you choose it)
- `host`: operating system, kernel running and newest installed, reboot needed and why, architecture,
  virtualization, uptime, package manager
- `sboms`: per place (host, each image, each path) a CycloneDX package list with, per package, only type,
  name, version, purl and the Trivy properties matching needs (source package, epoch, module stream).
  File paths of packages, hashes, licences and layer digests are dropped; a lockfile, binary or Java
  archive is named by its file name only (`package-lock.json`, `dockerd`, `app.jar`). Images carry their
  reference, id, repo digests, creation date and the names of the containers that use them. A place that
  could not be scanned this time is sent with `error` and without packages.
- `checks`: per check a status (`pass`, `warn`, `fail`, `unknown`, `skip`) and one evidence line, such as
  `PasswordAuthentication yes (sshd -T; set in /etc/ssh/sshd_config.d/50-cloud-init.conf:1)`
- `listening`: sockets on addresses other than loopback: protocol, address, port, process name
- `containers`: name, image, privileged, Docker socket, host network, host PID namespace, user, added
  capabilities, published ports
- `runtime`: the programs that run on the host outside containers, one row per program and systemd unit:
  process name, unit, program path, number of processes, whether it listens on a public or wildcard
  address (`public`) or only on loopback and private ones (`local`) and on which ports, the OS packages of the
  program files and libraries it has loaded, its loaded program files outside OS packages, and the loaded
  files that an update replaced; the setuid-root programs with their packages. The service ranks the
  findings of code that runs on a public port first within each rank, and keeps the findings of an updated
  package open until the programs that run the old files restart. Left out when the loaded files could not
  be read.
- `errors`: what could not be collected

Example (shortened):

```json
{
 "schema": "vulnpocalypse.report/v1",
 "collector": {"version": "0.1.0", "mode": "docker", "trivy_version": "0.75.0"},
 "server": {"id": "6f1d2c3a-8b7e-4f50-9a21-0c4d5e6f7a8b", "name": "web-1"},
 "collected_at": "2026-11-26T03:12:09Z",
 "host": {"os": {"id": "debian", "version_id": "13", "pretty_name": "Debian GNU/Linux 13 (trixie)"},
  "kernel": {"running": "6.12.113+deb13-amd64", "installed_latest": "6.12.118+deb13-amd64", "reboot_required": true,
   "reboot_reason": "kernel 6.12.118+deb13-amd64 is installed, 6.12.113+deb13-amd64 is running"},
  "arch": "amd64", "virtualization": "kvm", "uptime_seconds": 2232387, "package_manager": "apt"},
 "sboms": [{"kind": "host", "target": "host", "format": "cyclonedx-json", "sbom": {"bomFormat": "CycloneDX", "specVersion": "1.7",
   "components": [{"bom-ref": "3", "type": "library", "name": "openssh-server", "version": "1:10.0p1-7+deb13u4",
    "purl": "pkg:deb/debian/openssh-server@1:10.0p1-7%2Bdeb13u4?arch=amd64&distro=debian-13.2",
    "properties": [{"name": "aquasecurity:trivy:SrcName", "value": "openssh"}]}]}}],
 "checks": [{"id": "ssh.password_auth", "status": "pass", "evidence": "PasswordAuthentication no (sshd -T; set in /etc/ssh/sshd_config.d/00-hardening.conf:1)"},
  {"id": "docker.public_ports", "status": "warn", "subject": "caddy", "evidence": "0.0.0.0:443->443/tcp, [::]:443->443/tcp"}],
 "listening": [{"proto": "tcp", "address": "0.0.0.0", "port": 22, "process": "sshd"}],
 "containers": [{"name": "caddy", "image": "caddy:2.10.2", "privileged": false, "docker_socket": false,
   "host_network": false, "host_pid": false, "user": ""}],
 "errors": []
}
```

### Never collected

File contents beyond the one matched setting, the memory of processes (only the paths of their loaded files),
environment variables, process arguments, secrets and keys,
password hashes, the list of accounts (only the accounts a failing check names), shell history, logs, and
IP addresses: a socket, a port or a dockerd `tcp://` setting bound to a specific address is reported by its
kind (`ipv4-public`, `ipv4-private`, `ipv6-link-local`, ...); the wildcard addresses `0.0.0.0` and `::` and
loopback stay as they are. SSH `Match` blocks are named by their criteria only (`Match User … Address …`), a
sudoers rule by its user part and the number of commands (`deploy: NOPASSWD for 2 commands`), without host
lists or command arguments. Process names and text from the answer of the service are printed without
control characters. Image references are sent as `docker ps` shows them, with the registry host name when the image
has one; leave an image out with `EXCLUDE_IMAGES` or `IMAGES=none`.

## Check it yourself

```sh
sudo /usr/local/lib/vulnpocalypse/run.sh scan --dry-run           # the exact payload, then a summary
sudo /usr/local/lib/vulnpocalypse/run.sh scan --dry-run --explain # plus each step as it happens
sudo /usr/local/lib/vulnpocalypse/run.sh checks                   # the local checks only
```

## The checks

`vulnpocalypse-collector checks` prints them with their titles. Statuses: `fail` when the condition holds and is a
risk on its own, `warn` when it holds but the risk depends on how the server is used (a published web port,
X11 forwarding, a container that runs as root), `pass`, `skip` (does not apply, for example Docker checks
without Docker) and `unknown` (could not be read; the evidence says why). The catalog with what each check
looks at is `schema/checks.json`.

## Build and test (developers)

The collector is a Go module without dependencies outside the standard library (Go 1.27). The tests read the report
schema and its examples in `../schema`.

```sh
cd collector
go test ./...                                     # every check on fixture files, upload, schema
CGO_ENABLED=0 go build -trimpath -o vulnpocalypse-collector ./cmd/vulnpocalypse-collector
```

`install.sh` and `run.sh` carry the address of the service (`URL=`, `DOWNLOAD=`), the SHA-256 sums of the release
binaries and of Trivy, and the collector image by its digest. The site fills in its own address when it serves
`install.sh`; `embed.sh` copies `run.sh` into `install.sh`.

The release and container tests run on the build host of the maintainer, through helper scripts and directories
that are not part of this repository (`bin/go.sh`, `bin/heavy.sh`, `/srv/secaudit-dev`):

```sh
collector/build.sh 0.3.0                     # static binaries in collector/dist, sums into install.sh, the image and its digest into run.sh and install.sh
collector/test/host-dry-run.sh               # Docker mode on the build host, dry run
collector/test/fetch-test-inputs.sh          # once: test distro images, Trivy release tarball, Rocky 8 openssh packages, alpine tar
collector/test/sbom-equivalence.sh           # minimised and full SBOM give the same Trivy findings
collector/test/install-matrix.sh             # install.sh, the three steps and --uninstall in Debian, Ubuntu, Rocky 9, Rocky 8 and Alpine
collector/test/manual-matrix.sh              # the commands of /install/manual in Debian, Ubuntu, Rocky 9 and Alpine
collector/test/units-verify.sh               # systemd-analyze verify of the units install.sh writes
collector/test/user-install.sh BIN TRIVY     # install.sh --user, a dry run, --update and --uninstall as an ordinary user (Alpine)
```

## Licence

Copyright 2026 Chavdar Dutsov. The collector (this directory: `install.sh`, `run.sh` and the Go program) is
licensed under the Apache License, Version 2.0; the text is in `LICENSE`.
