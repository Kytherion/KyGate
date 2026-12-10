# KyGate single binary. The console is embedded; no Node or Python is needed.
# The Community edition by default. With the Enterprise sources present:
#   docker build --build-arg TAGS=enterprise -t kygate-ee:0.1.2 .
# Released images: ghcr.io/kytherion/kygate:VERSION, signed. Both base images are
# pinned by digest, and the Go version is the toolchain line of go.mod.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS build
ARG TAGS=""
# Compiled on the builder's own platform for the target's: no emulation for arm64.
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -tags "${TAGS}" -trimpath -ldflags="-s -w" -o /out/kygate ./cmd/kygate

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 kygate \
 && mkdir /data && chown kygate:kygate /data
# /data must exist and belong to kygate before VOLUME: a new named volume takes
# its owner from the image, and KyGate runs as kygate, not root.
USER kygate
ENV KYGATE_DATA_DIR=/data \
    KYGATE_LISTEN=0.0.0.0:4000 \
    KYGATE_CONSOLE_LISTEN=0.0.0.0:4001
VOLUME /data
EXPOSE 4000 4001
COPY --from=build /out/kygate /usr/local/bin/kygate
ENTRYPOINT ["kygate"]
CMD ["serve"]
