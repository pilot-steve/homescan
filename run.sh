#!/usr/bin/env bash
# Checks we are on the home network, then runs the scanner container.
set -euo pipefail
cd "$(dirname "$0")"

gateway_mac() {
  local gw mac
  if [ "$(uname)" = Darwin ]; then
    gw=$(route -n get default | awk '/gateway:/{print $2}')
    ping -c1 -t2 "$gw" >/dev/null 2>&1 || true
    mac=$(arp -n "$gw" | awk '{print $4}')
  else
    gw=$(ip route show default | awk '{print $3; exit}')
    ping -c1 -W2 "$gw" >/dev/null 2>&1 || true
    mac=$(ip neigh show "$gw" | awk '{for(i=1;i<NF;i++) if($i=="lladdr") print $(i+1)}')
  fi
  # macOS drops leading zeros, so pad each part.
  echo "$mac" | awk -F: 'NF==6{for(i=1;i<=6;i++) printf "%s%s", (length($i)<2?"0":"") tolower($i), (i<6?":":"\n")}'
}

export SCANNER_UID=${SCANNER_UID:-$(id -u)} SCANNER_GID=${SCANNER_GID:-$(id -g)}
if [ -f .timezone ]; then TZ=$(cat .timezone); fi
[ -n "${TZ:-}" ] || TZ=$(readlink /etc/localtime | sed 's|.*zoneinfo/||')
export TZ
TTY=(); [ -t 0 ] && [ -t 1 ] || TTY=(-T)
# Use sudo when this account can't reach Docker, rather than joining the root-equivalent docker group.
DOCKER=(docker)
if [ -S /var/run/docker.sock ] && [ ! -w /var/run/docker.sock ]; then
  DOCKER=(sudo env "SCANNER_UID=$SCANNER_UID" "SCANNER_GID=$SCANNER_GID" "TZ=$TZ" docker)
fi

case "${1:-}" in
  pair)
    mac=$(gateway_mac); [ -n "$mac" ] || { echo "could not read the router's address" >&2; exit 1; }
    echo "$mac" > .gateway_mac
    echo "Saved this router as home. Only do this while on your own network."; exit ;;
  lab)
    mkdir -p lab/data; chmod 700 lab/data
    trap '"${DOCKER[@]}" compose -f lab/compose.yaml --profile run down' EXIT
    "${DOCKER[@]}" compose -f lab/compose.yaml up -d target; sleep 15
    "${DOCKER[@]}" compose -f lab/compose.yaml run --rm scanner scan
    "${DOCKER[@]}" compose -f lab/compose.yaml run --rm explain; exit ;;
  setup)
    docker buildx version >/dev/null 2>&1 || sudo apt-get install -y --no-upgrade docker-buildx
    "${DOCKER[@]}" compose build; exit ;;
  stop)
    ids=$("${DOCKER[@]}" ps -q --filter label=com.docker.compose.service=scanner --filter ancestor=homescan:local)
    [ -z "$ids" ] || "${DOCKER[@]}" stop -t 5 $ids; exit ;;
  status)
    systemctl is-active homescan || true
    journalctl -u homescan -n 15 --no-pager -o cat; exit ;;
  ""|-h|--help)
    echo "usage: ./run.sh setup|lab|pair|stop|background|status|check|discover|scan|report|diff [--dry-run] [--ignore-window]"; exit ;;
esac

[ -f scope.yaml ] || { echo "Copy scope.example.yaml to scope.yaml and edit it first." >&2; exit 1; }
[ -f .gateway_mac ] || { echo "Run ./run.sh pair first, while on your home network." >&2; exit 1; }
mac=$(gateway_mac)
[ -n "$mac" ] && [ "$mac" = "$(cat .gateway_mac)" ] || { echo "Not on the home network. Refusing to run." >&2; exit 1; }
if [ ! -d data ]; then mkdir data; chmod 700 data; fi

if [ "$1" = background ]; then
  # A system service keeps going after you log out. Progress: ./run.sh status
  sudo systemd-run --collect --unit=homescan --working-directory="$PWD" \
    -E SCANNER_UID="$SCANNER_UID" -E SCANNER_GID="$SCANNER_GID" ./run.sh scan
  exit
fi
if [ "$1" = scan ] && [[ " $* " != *" --dry-run "* ]] && [ "$(uname)" = Linux ]; then
  # Ping in-scope addresses so quiet devices show up in this server's network table.
  dev=$(ip route show default | awk '{for(i=1;i<NF;i++) if($i=="dev") {print $(i+1); exit}}')
  PYTHONDONTWRITEBYTECODE=1 python3 scanner.py targets --scope scope.yaml --data data | xargs -P 32 -I{} sh -c 'ping -c1 -W1 {} >/dev/null 2>&1 || true'
  sleep 3
  ip -4 neigh show dev "$dev" | awk '/lladdr/ && !/FAILED|INCOMPLETE/ {print $1, $3}' > data/neighbors.txt
  chown "$SCANNER_UID:$SCANNER_GID" data/neighbors.txt
fi
"${DOCKER[@]}" compose run --rm ${TTY[@]+"${TTY[@]}"} scanner "$@"
if [ "$1" = scan ] && [[ " $* " != *" --dry-run "* ]]; then
  "${DOCKER[@]}" compose --profile explain run --rm ${TTY[@]+"${TTY[@]}"} explain
fi
