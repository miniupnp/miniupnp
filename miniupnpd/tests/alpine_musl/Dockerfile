# Build tools for miniupnpd, miniupnpc and minissdpd on Alpine (musl libc).
# No source here: alpine-build.sh mounts the tree read-only and builds in a host directory.
FROM alpine:latest

ARG EXTRA_PACKAGES=
COPY packages /packages
RUN apk add --no-cache $(cat /packages) $EXTRA_PACKAGES
