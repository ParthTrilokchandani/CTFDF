#!/usr/bin/env bash
# ======================================================================
#  Digital Forensics CTF - control script
#  Generate challenges with random flags, verify every flag, change the
#  flag format, check submissions and build player handouts.
# ======================================================================
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="$DIR/ctf.conf"
GEN="$DIR/generator/gen.py"
FLAGS="$DIR/flags.txt"

RED=$'\e[31m'; GRN=$'\e[32m'; YLW=$'\e[33m'; BLU=$'\e[36m'; RST=$'\e[0m'
[ -t 1 ] || { RED=; GRN=; YLW=; BLU=; RST=; }

# ---------------------------------------------------------------- python
PY=""
for c in python3 python py; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null; then
    PY="$c"; break
  fi
done
[ -n "$PY" ] || { echo "${RED}Python 3.8+ is required (stdlib only, no pip packages).${RST}"; exit 1; }

# ---------------------------------------------------------------- config
FLAG_FORMAT='DFCTF{%s}'
# shellcheck disable=SC1090
[ -f "$CONF" ] && source "$CONF"

save_format() {
  printf "# Flag format used by ./ctf.sh. %%s is replaced by the random flag body.\nFLAG_FORMAT='%s'\n" "$1" > "$CONF"
}

usage() {
  cat <<EOF
${BLU}Digital Forensics CTF manager${RST}

Usage: ./ctf.sh <command> [args]

  generate [--seed N]       Build ALL 20 challenges with NEW random flags
                            (current format: ${YLW}${FLAG_FORMAT}${RST})
  set-format 'FMT'          Change the flag format and rebuild everything
                            e.g. ./ctf.sh set-format 'HTB{%s}'
                                 ./ctf.sh set-format 'flag{%s}'
  regen <num>               Rebuild one challenge with a new random flag
  verify [num]              Auto-solve challenges from their files and
                            compare with the stored flags (PASS/FAIL)
  flags                     Show every challenge with its flag
  check <num> '<flag>'      Check a submitted flag (pure bash)
  package                   Create dist/*.zip handouts (no solutions)
  clean                     Remove everything that was generated
EOF
}

need_generated() {
  [ -f "$FLAGS" ] || { echo "${RED}Nothing generated yet. Run: ./ctf.sh generate${RST}"; exit 1; }
}

cmd="${1:-help}"; shift || true
case "$cmd" in
  generate)
    echo "${BLU}Generating 20 challenges (format: $FLAG_FORMAT)...${RST}"
    "$PY" "$GEN" generate --format "$FLAG_FORMAT" "$@"
    echo; echo "${BLU}Verifying...${RST}"
    "$PY" "$GEN" verify
    ;;
  set-format)
    fmt="${1:-}"
    [ -n "$fmt" ] || { echo "Usage: ./ctf.sh set-format 'PREFIX{%s}'"; exit 1; }
    [[ "$fmt" == *"%s"* ]] || { echo "${RED}Format must contain %s, e.g. 'CTF{%s}'${RST}"; exit 1; }
    shift
    save_format "$fmt"
    echo "${GRN}Flag format set to: $fmt${RST}"
    "$PY" "$GEN" generate --format "$fmt" "$@"
    echo; "$PY" "$GEN" verify
    ;;
  regen)
    [ -n "${1:-}" ] || { echo "Usage: ./ctf.sh regen <num>"; exit 1; }
    need_generated
    "$PY" "$GEN" generate --format "$FLAG_FORMAT" --only "$1"
    "$PY" "$GEN" verify --only "$1"
    ;;
  verify)
    need_generated
    if [ -n "${1:-}" ]; then "$PY" "$GEN" verify --only "$1"; else "$PY" "$GEN" verify; fi
    ;;
  flags|list)
    need_generated
    "$PY" "$GEN" list
    ;;
  check)
    need_generated
    [ $# -ge 2 ] || { echo "Usage: ./ctf.sh check <num> '<flag>'"; exit 1; }
    num=$(printf '%02d' "$((10#$1))")
    line=$(grep "^$num|" "$FLAGS" || true)
    [ -n "$line" ] || { echo "${RED}Unknown challenge $1${RST}"; exit 1; }
    IFS='|' read -r n level pts folder real <<< "$line"
    if [ "$2" == "$real" ]; then
      echo "${GRN}CORRECT${RST}  [$n] $folder  (+$pts pts)"
    else
      echo "${RED}WRONG${RST}    [$n] $folder"; exit 1
    fi
    ;;
  package)
    need_generated
    "$PY" "$GEN" package
    ;;
  clean)
    rm -rf "$DIR/challenges" "$DIR/private" "$DIR/dist" "$FLAGS" "$DIR/ALL_SOLUTIONS.txt" "$DIR/challenges.json"
    echo "Cleaned."
    ;;
  help|-h|--help) usage ;;
  *) usage; exit 1 ;;
esac
