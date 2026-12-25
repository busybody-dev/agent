# Use the same Go version as go.mod. This part runs on the machine that builds, whatever the image is for.
FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
RUN apt-get update && apt-get install --yes --no-install-recommends libcap2-bin
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION TARGETARCH
RUN CGO_ENABLED=0 GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=${VERSION:?set the VERSION build argument}" \
      -o /busybody-agent ./cmd/busybody-agent
# Lets the agent use NET_RAW without being root, if the container has it. "p" is for permitted. With "e" as well,
# the agent couldn't start at all in a container without it.
RUN setcap cap_net_raw=p /busybody-agent

# The image has nothing but the agent, and the certificates it needs to check the hub's.
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /busybody-agent /usr/local/bin/
ENV PATH=/usr/local/bin
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=10s --retries=3 CMD ["busybody-agent", "healthcheck"]
ENTRYPOINT ["busybody-agent"]
