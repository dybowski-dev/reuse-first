#!/usr/bin/env bash
# Re-records assets/cli.gif from real commands. Needs vhs, ttyd and ffmpeg. Usage: assets/tapes/record.sh
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
cd "$work"
REUSE_CLI="$root/skills/reuse-research/scripts/reuse_intel.py" vhs "$root/assets/tapes/cli.tape"
mv cli.gif "$root/assets/cli.gif"
