# Base images are pinned by digest; Dependabot moves them.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" -o /out/cve-monitor ./cmd/cve-monitor

# :debug has busybox (/busybox/sh), which GitLab CI needs to run a job in the image: --target debug.
FROM gcr.io/distroless/static-debian13:debug-nonroot@sha256:3e7f48d714a3298b4df1a69fbc8809dd6fadd16c306838862fffc2895b168158 AS debug
COPY --from=build /out/cve-monitor /usr/local/bin/cve-monitor
COPY LICENSE NOTICE THIRD_PARTY_LICENSES /licenses/
WORKDIR /src
ENTRYPOINT ["cve-monitor"]
CMD ["scan"]

# The default has no shell and nothing else to run, and runs as uid 65532.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/cve-monitor /usr/local/bin/cve-monitor
COPY LICENSE NOTICE THIRD_PARTY_LICENSES /licenses/
WORKDIR /src
ENTRYPOINT ["cve-monitor"]
CMD ["scan"]
