# Builds every demo binary into one small image. The demo compose file runs the
# same image several times, selecting the command.
FROM golang:1.27-bookworm AS builder

ARG VERSION=demo
ARG COMMIT=none

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN for cmd in portcullis trafficgen demo-upstream; do \
        CGO_ENABLED=0 go build -trimpath \
            -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
            -o /out/${cmd} ./cmd/${cmd}; \
    done

# ONNX Runtime needs glibc and libstdc++, so Alpine will not do.
FROM debian:12-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates libstdc++6 wget && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --system --create-home demo && \
    install -d -o demo /var/lib/portcullis/model

COPY --from=builder /out/portcullis /usr/local/bin/portcullis
COPY --from=builder /out/trafficgen /usr/local/bin/trafficgen
COPY --from=builder /out/demo-upstream /usr/local/bin/demo-upstream

ENV PORTCULLIS_JUDGMENT_MODEL_DIR=/var/lib/portcullis/model

USER demo
WORKDIR /home/demo

# No ENTRYPOINT: the compose file picks a binary for each service.
CMD ["portcullis", "serve"]