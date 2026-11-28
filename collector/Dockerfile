# vulnpocalypse/collector: the collector and Trivy on Alpine. run.sh starts it with
# read-only mounts of the host (README.md, "What runs"). build.sh compiles the
# static binary into dist/ first.
FROM aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb AS trivy

FROM alpine:3.24.4
ARG VERSION=0.3.0
ARG TARGETARCH=amd64
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY dist/vulnpocalypse-collector-${VERSION}-linux-${TARGETARCH} /usr/local/bin/vulnpocalypse-collector
LABEL org.opencontainers.image.title="Vulnpocalypse collector" \
      org.opencontainers.image.source="https://github.com/cdutsov/vulnpocalypse-collector" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="Apache-2.0"
# Root in the container, to read /etc/shadow for users.empty_password; run.sh
# drops every capability except DAC_READ_SEARCH (read any file) and mounts
# the host read-only.
ENTRYPOINT ["/usr/local/bin/vulnpocalypse-collector"]
CMD ["scan", "--dry-run", "--root", "/host"]
