# Vulnpocalypse collector

The collector of [Vulnpocalypse](https://vulnpocalypse.ch), a hosted security audit for self-managed Linux servers.
It runs once a day on a server, makes the package lists (CycloneDX SBOMs) of the host, of the images of the running
containers and of the app directories you name, runs local checks (SSH, updates, firewall, Docker, accounts),
notes which programs run and which packages they have loaded (paths from `/proc/<pid>/maps`, not memory) and
sends the result to Vulnpocalypse in one HTTPS request. The service matches the package lists against
vulnerability databases, ranks first the findings in code that runs on a public port, keeps the findings of an
updated package open while a service still runs the old files, and sends a daily digest with the command that
fixes each finding.

The collector does not open a port and does not take commands from the service.

- `collector/`: `install.sh`, `run.sh` and the Go program. The [collector README](collector/README.md) lists what
  the collector reads, what it sends, its options and its checks.
- `schema/`: the report format (JSON Schema), the catalog of the checks and examples of the answers of the upload
  API.

The [0.4.1 release](https://github.com/cdutsov/vulnpocalypse-collector/releases/tag/v0.4.1) includes the installer,
checksums and Linux binaries for amd64 and arm64. The Docker image is `ghcr.io/cdutsov/vulnpocalypse/collector:0.4.1`.
Before 0.3.0 it was named
vulnpocalypse-agent (image `ghcr.io/cdutsov/vulnpocalypse/agent`); `install.sh --update` moves a server from those
names.

## Install

Follow https://vulnpocalypse.ch/install: download `install.sh`, read it, run it with a collector key. An AI
assistant can install it through the MCP server of Vulnpocalypse:
https://vulnpocalypse.ch/guides/mcp-server.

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
