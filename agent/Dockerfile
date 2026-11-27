# vulnpocalypse/agent: the agent and Trivy on Alpine. run.sh starts it with
# read-only mounts of the host (README.md, "What runs"). build.sh compiles the
# static binary into dist/ first.
FROM aquasec/trivy:0.75.0@sha256:af6acf9a6b85dfe389a1941505c0ce9efef52a4719635e1a962f022a3d855daa AS trivy

FROM alpine:3.24.3
ARG VERSION=0.2.2
ARG TARGETARCH=amd64
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY dist/vulnpocalypse-agent-${VERSION}-linux-${TARGETARCH} /usr/local/bin/vulnpocalypse-agent
LABEL org.opencontainers.image.title="Vulnpocalypse agent" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0"
# Root in the container, to read /etc/shadow for users.empty_password; run.sh
# drops every capability except DAC_READ_SEARCH (read any file) and mounts
# the host read-only.
ENTRYPOINT ["/usr/local/bin/vulnpocalypse-agent"]
CMD ["scan", "--dry-run", "--root", "/host"]
