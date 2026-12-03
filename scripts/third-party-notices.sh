#!/bin/sh
# Writes THIRD-PARTY-NOTICES to stdout: the licence, in full, of Go and of every Go module linked into grant. The
# Dockerfile runs it in its build stage, whose Go ships its own licence files (a distribution's Go may not), and puts
# the result in the image beside LICENSE and NOTICE, in /usr/share/doc/grant/.
#
# It stops at a module with no licence file, and at one under the GPL family, the SSPL or the BUSL: Grant is
# Apache-2.0, and its image contains only what that allows.
set -eu
cd "$(dirname "$0")/.."
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
rule=$(printf '%080d' 0 | tr 0 =)

# section <title> <file>...: one piece of software and its licence files.
section() {
  title=$1
  shift
  printf '\n%s\n%s\n' "$rule" "$title"
  for f in "$@"; do
    if grep -qiE 'GNU (Affero |Lesser )?General Public License|Server Side Public License|Business Source License' "$f"; then
      echo "$f: a licence Grant's image may not contain" >&2
      exit 1
    fi
    printf -- '\n--- %s\n\n' "$(basename "$f")"
    cat "$f"
  done
}

cat <<'EOF'
Third-party software in Grant

Grant is under the Apache License, Version 2.0 (LICENSE and NOTICE, beside this file). It is built with Go and the
Go modules below, each under its own licence, given here in full.
EOF

goroot=$(go env GOROOT)
section "The Go standard library, $(go env GOVERSION): https://go.dev" "$goroot/LICENSE" "$goroot/PATENTS"
go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/grant | sort -u |
  while read -r path version dir; do
    files=$(find "$dir" -maxdepth 1 -type f \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'notice*' -o -iname 'patents*' \) | sort)
    if [ -z "$files" ]; then
      echo "$path $version has no licence file: check its licence by hand" >&2
      exit 1
    fi
    # One path per line; module cache paths hold no spaces.
    # shellcheck disable=SC2086
    section "$path $version" $files
  done
