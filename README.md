# Vulnpocalypse collector

The collector of [Vulnpocalypse](https://vulnpocalypse.ch), a hosted security audit for self-managed Linux servers.
It runs once a day on a server, makes the package lists (CycloneDX SBOMs) of the host, of the images of the running
containers and of the app directories you name, runs local checks (SSH, updates, firewall, Docker, accounts) and
notes which programs run and which packages they have loaded (paths from `/proc/<pid>/maps`, not memory).

Before it sends anything, the collector checks a fresh AMD SEV-SNP report of the Vulnpocalypse worker against the
policy built into it (worker address, boot measurement, firmware minimum, AMD endorsement chain) and encrypts the
report to the key in that report. The worker matches the package lists with Trivy and encrypts the findings to
your public findings key. The website stores only ciphertext. You open the findings with your private findings key
in the Vulnpocalypse Reader or with `vulnpocalypse-collector privacy-open`.

The collector does not open a port and does not take commands from the service.

- `collector/`: `install.sh`, `run.sh` and the Go program. The [collector README](collector/README.md) lists what
  the collector reads, what it sends, its options and its checks. The built-in policy is
  `collector/internal/confidential/production-policy.json`.
- `reader/`: the Vulnpocalypse Reader, a Chromium side panel that verifies the worker and opens the findings with
  the same verifier compiled to WebAssembly.
- `schema/`: the report format (JSON Schema), the catalog of the checks and examples of the answers of the upload
  API.

The [0.5.3 release](https://github.com/cdutsov/vulnpocalypse-collector/releases/tag/v0.5.3) includes the installer,
checksums and Linux binaries for amd64 and arm64. The Docker image is `ghcr.io/cdutsov/vulnpocalypse/collector:0.5.3`.
The signed [Reader 0.2.1](https://github.com/cdutsov/vulnpocalypse-worker-boot/releases/tag/reader-0.2.1) is a
release of its own.

The worker host does not have the AMD firmware fixes of AMD-SB-3037, AMD-SB-3038, AMD-SB-3054 and AMD-SB-3059 yet;
the built-in policy accepts its levels (SNP 0x17, mitigation vector 0x0c) until the worker moves to a patched host.

## Install

Make a findings key in the Reader (or with `vulnpocalypse-collector privacy-keygen`), then follow
https://vulnpocalypse.ch/install: download `install.sh`, read it, run it with a collector key and your public
findings key (`--recipient KEY`). A collector before 0.5 needs `install.sh --update --recipient KEY` once.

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
