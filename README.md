# Vulnpocalypse agent

The agent of [Vulnpocalypse](https://vulnpocalypse.ch), a hosted security audit for self-managed Linux servers.
It runs once a day on a server, makes the package lists (CycloneDX SBOMs) of the host, of the images of the running
containers and of the app directories you name, runs local checks (SSH, updates, firewall, Docker, accounts) and
sends the result to Vulnpocalypse in one HTTPS request. The service matches the package lists against
vulnerability databases and sends a daily digest with the command that fixes each finding.

The agent does not open a port and does not take commands from the service.

- `agent/`: `install.sh`, `run.sh` and the Go program. The [agent README](agent/README.md) lists what the agent
  reads, what it sends, its options and its checks.
- `schema/`: the report format (JSON Schema), the catalog of the checks and examples of the answers of the upload
  API.

The code here is the code of the released agent 0.2.2: the image `ghcr.io/cdutsov/vulnpocalypse/agent:0.2.2` and
the binaries at `https://vulnpocalypse.ch/dl/agent/0.2.2/`.

## Install

Follow https://vulnpocalypse.ch/install: download `install.sh`, read it, run it with an agent key. An AI
assistant can install it through the MCP server of Vulnpocalypse:
https://vulnpocalypse.ch/guides/mcp-server.

## Build and test

```sh
cd agent
go test ./...
CGO_ENABLED=0 go build -trimpath -o vulnpocalypse-agent ./cmd/vulnpocalypse-agent
```

## Security

Report a security problem as described in https://vulnpocalypse.ch/.well-known/security.txt.

## Licence

Copyright 2026 Chavdar Dutsov. Licensed under the Apache License, Version 2.0 (`LICENSE`).
