# check=skip=InvalidDefaultArgInFrom
# guacd with a time-zone database.
#
# The upstream guacd image ships no time-zone database (no /usr/share/zoneinfo),
# so every requested zone silently runs as UTC. This image adds exactly one
# layer on top of a base: the Alpine `tzdata` package.
#
# Two modes, chosen by scripts/build-guacd-image:
#   source mode (the published one): BASE is the local stage-1 image built from source with
#     patches 0001-0004 by scripts/build-guacd-source-base; TZDATA_VERSION comes from SOURCE-PINS.
#   upstream mode (GUACD_SOURCE_BASE_ID unset): BASE is the pinned upstream image of the BASE
#     file; TZDATA_VERSION is probed from the package index with the probe stage below.
# Remove this repository's image when upstream ships a time-zone database.
# BASE, TZDATA_VERSION, MODE and PATCH_SET have no defaults: the script supplies them.

ARG BASE

# Probe stage: only used by scripts/build-guacd-image to learn which tzdata
# version apk installs. It is not part of the final image.
FROM ${BASE} AS probe
USER root
RUN apk add --no-cache tzdata

FROM ${BASE}
ARG BASE
ARG BASE_DIGEST
ARG TZDATA_VERSION
ARG REVISION
ARG CREATED
ARG RUN_ID
ARG MODE
ARG PATCH_SET
USER root
RUN apk add --no-cache "tzdata=${TZDATA_VERSION}"
LABEL org.opencontainers.image.source="https://github.com/msadeem/guacd-tzdata" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}" \
      org.opencontainers.image.base.name="${BASE}" \
      org.opencontainers.image.base.digest="${BASE_DIGEST}" \
      guacd-tzdata.tzdata-version="tzdata-${TZDATA_VERSION}" \
      guacd-tzdata.workflow-run-id="${RUN_ID}" \
      guacd-tzdata.mode="${MODE}" \
      guacd-tzdata.patch-set="${PATCH_SET}"
USER guacd
