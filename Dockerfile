# Multi-stage build: the Go toolchain compiles cmd/worker, cmd/api, cmd/migrate and cmd/eval as static binaries with CGO off.
# The final stage is distroless and non-root; it holds only the binaries and the seed/ data they read.
# One image, chosen per service by the compose `entrypoint`, so reviewers need no Go toolchain.

FROM golang:1.27 AS build
WORKDIR /src
# Dependencies first, so a code change does not download them again.
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY db ./db
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/...

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ /usr/local/bin/
COPY seed /seed
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/worker"]
