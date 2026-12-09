# Multi-stage build: golang builder compiles cmd/worker, cmd/api and cmd/eval with CGO off and module cache mounts.
# Final stage is distroless non-root holding only the static binaries and seed/ data.
# One image, three entrypoints chosen by the compose `command`, so reviewers need no Go toolchain.
