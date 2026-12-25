# docker build -t trivy-analyzer --build-arg VERSION=0.1.0 .
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY api ./api
COPY *.go ./
ARG VERSION=dev
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /trivy-analyzer .

# Trivy's own image, by digest: it is the scanner. CI checks its signature (scripts/check-trivy.sh) before it is built on.
FROM ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
COPY --from=build /trivy-analyzer /usr/local/bin/trivy-analyzer
# The database. A volume is mounted here in Kubernetes; without one it is kept in the container.
RUN mkdir -p /var/lib/trivy && chown 65532:65532 /var/lib/trivy
ENV TRIVY_DISABLE_TELEMETRY=true TRIVY_SKIP_VERSION_CHECK=true
EXPOSE 50051
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/trivy-analyzer"]
