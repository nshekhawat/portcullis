# syntax=docker/dockerfile:1

# Build stage. The official image sets GOTOOLCHAIN=local, so the base tag must
# satisfy the go directive in go.mod (see spec §3.4 / B15). Not Alpine: its Go
# links dynamic binaries against musl, and ONNX Runtime needs glibc.
FROM golang:1.27-bookworm AS builder

ARG VERSION=dev
ARG COMMIT=none
# Set by BuildKit. A default here would win over the platform being built.
ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
    -o /out/portcullis \
    ./cmd/portcullis && mkdir -p /out/model

# Final stage: distroless with the C and C++ runtime libraries that ONNX Runtime
# needs, no shell.
FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /out/portcullis /usr/local/bin/portcullis

# The request classifier is not part of the image. The first start with
# "judgment.judge: onnx" downloads it here; mount a volume to keep it. Run
# "model pull" beforehand and set AUTO_PULL to false where the service itself
# has no internet access.
COPY --from=builder --chown=65532:65532 /out/model /var/lib/portcullis/model
ENV PORTCULLIS_JUDGMENT_MODEL_DIR=/var/lib/portcullis/model \
    PORTCULLIS_JUDGMENT_MODEL_AUTO_PULL=true

# Default configuration. The binary searches /etc/portcullis, so the container
# starts with the shipped defaults without any mounting.
COPY config.yaml.example /etc/portcullis/config.yaml

USER nonroot:nonroot

EXPOSE 8080 9090 8081

# distroless has no shell, so the healthcheck runs the subcommand directly.
HEALTHCHECK --interval=30s --timeout=3s --start-period=120s --retries=3 \
    CMD ["/usr/local/bin/portcullis", "healthcheck", "--url", "http://127.0.0.1:8080/health"]

ENTRYPOINT ["/usr/local/bin/portcullis"]
CMD ["serve"]