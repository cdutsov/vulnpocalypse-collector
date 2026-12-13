# Vulnpocalypse collector

The collector of [Vulnpocalypse](https://vulnpocalypse.ch), a hosted security audit for self-managed Linux servers.
It runs once a day on a server, makes the package lists (CycloneDX SBOMs) of the host, of the images of the running
containers and of the app directories you name, runs local checks (SSH, updates, firewall, Docker, accounts) and
notes which programs run and which packages they have loaded (paths from `/proc/<pid>/maps`, not memory).

The collector matches the package lists with Trivy on the server, against the advisories of its Linux releases
and package types that it downloads from Vulnpocalypse. It seals the report to the report key of your account
(X25519) and sends it with the number of findings by severity. The website stores the sealed report and those
counts; your browser opens the report on the dashboard with the private report key, which the website keeps
only wrapped with a key derived from your password.

The collector does not open a port and does not take commands from the service.

- `collector/`: `install.sh`, `run.sh` and the Go program. The [collector README](collector/README.md) lists what
  the collector reads, what it sends, its options and its checks.
- `schema/`: the report format (JSON Schema), the catalog of the checks and examples of the answers of the upload
  API.

The [0.6.2 release](https://github.com/cdutsov/vulnpocalypse-collector/releases/tag/v0.6.2) includes the installer,
checksums and Linux binaries for amd64 and arm64. The Docker image is `ghcr.io/cdutsov/vulnpocalypse/collector:0.6.2`.

## Install

Follow https://vulnpocalypse.ch/install: download `install.sh`, read it and run it. On a terminal it signs in with
a link and a code. A collector before 0.6.0 cannot send reports: update it with `sudo sh install.sh --update`.
Without root, `sh install.sh --user` installs for your user; the checks that need root then report unknown.

## Build and test

```sh
cd collector
go test ./...
CGO_ENABLED=0 go build -trimpath -o vulnpocalypse-collector ./cmd/vulnpocalypse-collector
```

## Security

Report a security problem as described in https://vulnpocalypse.ch/.well-known/security.txt.

## Licence

Copyright 2026 Chavdar Dutsov. Licensed under the Apache License, Version 2.0 (`LICENSE`).
