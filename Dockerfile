# build go-secure binaries.
FROM golang:1.25-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /bin/go-secure ./cmd/go-secure && \
    CGO_ENABLED=0 go build -o /bin/go-secure-mcp ./cmd/go-secure-mcp

# Runtime image: go-secure CLI with Semgrep + Trivy for reproducible CI scans.
# For agent-driven review, run go-secure-mcp on the host instead.
FROM debian:bookworm-slim
ARG TRIVY_VERSION=0.69.3
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl python3 python3-pip \
    && pip3 install --break-system-packages semgrep \
    && curl -sfL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
        | tar -xz -C /usr/local/bin trivy \
    && apt-get purge -y curl \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

# add non-root user and set working directory.
RUN groupadd --system gosecure && useradd --system --gid gosecure --home /workspace gosecure
COPY --from=build /bin/go-secure /bin/go-secure-mcp /usr/local/bin/
WORKDIR /workspace
USER gosecure
# history file stays off the mounted workspace.
ENV GO_SECURE_DB=/tmp/go-secure/history.db
ENTRYPOINT ["go-secure"]
CMD ["scan", "."]