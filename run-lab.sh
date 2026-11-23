#!/bin/bash
set -euo pipefail

root=$(cd "$(dirname "$0")" && pwd -P)
if [[ $(uname -s) == Darwin ]]; then
  export PATH="$PATH:$HOME/.docker/bin:/Applications/Docker.app/Contents/Resources/bin"
fi
die() { printf '%s\n' "$*" >&2; exit 1; }
case "$#" in
  0) mode=capture ;;
  2) [[ "$1" == replay ]] || die "Usage: bash run-lab.sh [replay PREVIOUS_RUN_DIRECTORY]"
     mode=replay
     prior=$(cd "$2" && pwd -P)
     [[ -s "$prior/traffic.pcap" && -s "$prior/scenarios.json" ]] || die "Choose a run containing traffic.pcap and scenarios.json." ;;
  *) die "Usage: bash run-lab.sh [replay PREVIOUS_RUN_DIRECTORY]" ;;
esac
docker info >/dev/null 2>&1 || die "Start Docker Desktop, wait until its engine is running, and rerun this command."
docker compose version >/dev/null || die "The launcher requires Docker Compose."

mkdir -p "$root/evidence"
LAB_EVIDENCE_DIR=$(mktemp -d "$root/evidence/run-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
export LAB_EVIDENCE_DIR
compose=(docker compose --project-name "netdefense-$(date +%s)-$$" --file "$root/compose.yaml" --profile tools)
cleanup() { "${compose[@]}" down >/dev/null 2>&1 || true; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
printf 'Evidence folder: %s\n' "$LAB_EVIDENCE_DIR"

if [[ "$mode" == capture ]]; then
  "${compose[@]}" build
  "${compose[@]}" up -d --wait approved unapproved sender
  "${compose[@]}" exec -T sender python /lab/capture.py
else
  cp "$prior/traffic.pcap" "$prior/scenarios.json" "$LAB_EVIDENCE_DIR/"
  "${compose[@]}" build sensor
fi
for rule in baseline tuned; do
  destination=$rule
  if [[ "$rule" == tuned ]]; then destination=replay; fi
  "${compose[@]}" run --rm --no-deps -T --user "$(id -u):$(id -g)" sensor /evidence/traffic.pcap "/evidence/$destination" "$rule"
done
status=0
"${compose[@]}" run --rm --no-deps -T --user "$(id -u):$(id -g)" report || status=$?
if [[ -f "$LAB_EVIDENCE_DIR/report.html" ]]; then
  printf '\nOpen the evidence report: %s/report.html\n' "$LAB_EVIDENCE_DIR"
  if [[ $(uname -s) == Darwin && -z "${CI:-}" ]]; then open "$LAB_EVIDENCE_DIR/report.html" || true; fi
fi
exit "$status"
