#!/bin/sh
#
# Check the /work volume, then run the command as its owner.  The pipeline
# and the toolchain are read from the image; a run writes only into the
# library directory it is given, and the home directory.
#
#   /work/<library>   one directory per library (brcov init)
#   /work/home        home directory: the model sign-in
#
set -eu

if ! grep -q '^flags.*\bsse2\b' /proc/cpuinfo 2>/dev/null; then
    echo "brcov: this image needs an x86_64 host" >&2
    exit 64
fi
if ! mountpoint -q /work; then
    echo "brcov: /work is not a volume; everything is lost with the container" >&2
    echo "brcov: run with -v <volume or directory>:/work" >&2
fi

# A directory Docker made for -v is root's, and so would every file in it be.
work_src="$(awk '$5 == "/work" { for (i = 7; i <= NF; i++) if ($i == "-") { print $4, $(i + 1); exit } }' /proc/self/mountinfo)"
case "${work_src}" in
    ''|*/volumes/*/_data\ *|*\ tmpfs) host_dir=0 ;;
    *) host_dir=1 ;;
esac
if [ "${host_dir}" = 1 ] && [ "$(id -u)" = 0 ] && [ "$(stat -c %u /work)" = 0 ] \
        && [ "$(awk 'NR == 1 { print $2 }' /proc/self/uid_map)" = 0 ] \
        && [ "${TRACTOR_ALLOW_ROOT:-0}" != 1 ]; then
    echo "brcov: the directory mounted at /work is owned by root, so this run and its files would be root's" >&2
    echo "brcov: Docker creates a missing -v directory as root: remove it, mkdir it yourself, and run again" >&2
    echo "brcov: (to run as root on purpose: docker run -e TRACTOR_ALLOW_ROOT=1)" >&2
    exit 64
fi

# Printing and signing in need no profile; every other command traces.
check_profile=1
if [ "${1:-}" = brcov ]; then
    case "${2:-help}" in help|-h|--help|version|login|logout) check_profile=0 ;; esac
fi
if [ "${check_profile}" = 1 ]; then
    refused=""
    setarch "$(uname -m)" -R true 2>/dev/null || refused="personality(ADDR_NO_RANDOMIZE)"
    unshare -rn true 2>/dev/null || refused="${refused:+${refused} and }unshare"
    if [ -n "${refused}" ]; then
        echo "brcov: ${refused} refused: traced runs and replays would fail without saying so" >&2
        echo "brcov: run with --security-opt seccomp=/path/to/seccomp.json (see README.md)" >&2
        exit 64
    fi
fi

mkdir -p /work/home

uid="$(stat -c %u /work)"; gid="$(stat -c %g /work)"
if [ "$(id -u)" = 0 ] && [ "${uid}" != 0 ]; then
    chown "${uid}:${gid}" /work/home 2>/dev/null || true
    # Name the owner when the image has no user or group with that id.
    getent group "${gid}" >/dev/null || echo "brcov:x:${gid}:" >> /etc/group
    getent passwd "${uid}" >/dev/null || echo "brcov:x:${uid}:${gid}::/work/home:/bin/bash" >> /etc/passwd
    exec setpriv --reuid="${uid}" --regid="${gid}" --clear-groups "$@"
fi
exec "$@"
