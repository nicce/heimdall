#!/bin/sh
# Container entrypoint: runs `secassess "$@"`.
#
# gcloud (called by gke-gcloud-auth-plugin for the GKE in-cluster scan) must
# write its token cache and logs. When the host gcloud config is mounted
# read-only, use a private, writable copy for this container run instead.
set -eu

config="${CLOUDSDK_CONFIG:-${HOME}/.config/gcloud}"
if [ -d "${config}" ] && [ ! -w "${config}" ] && command -v gcloud > /dev/null 2>&1; then
    umask 077
    writable="$(mktemp -d "${TMPDIR:-/tmp}/gcloud-config.XXXXXX")"
    tar -C "${config}" --exclude=./logs -cf - . | tar -C "${writable}" -xf -
    CLOUDSDK_CONFIG="${writable}"
    export CLOUDSDK_CONFIG
fi

exec secassess "$@"
