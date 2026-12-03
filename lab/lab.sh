#!/usr/bin/env bash
# Lab home network in two Linux network namespaces (needs sudo):
#   nwrouter  192.168.50.1   mock_router.py (the "router")
#   nwclient  192.168.50.23  where netcheck.py runs; default gateway = 192.168.50.1; fake nmcli on PATH
# Nothing outside these namespaces is probed: the client namespace has no other route.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ME="$(id -un)"
up() {
  sudo ip netns add nwrouter; sudo ip netns add nwclient
  sudo ip link add nw-r type veth peer name nw-c
  sudo ip link set nw-r netns nwrouter; sudo ip link set nw-c netns nwclient
  sudo ip -n nwrouter addr add 192.168.50.1/24 dev nw-r; sudo ip -n nwclient addr add 192.168.50.23/24 dev nw-c
  for ns in nwrouter nwclient; do sudo ip -n $ns link set lo up; done
  sudo ip -n nwrouter link set nw-r up multicast on; sudo ip -n nwclient link set nw-c up multicast on
  sudo ip -n nwclient route add default via 192.168.50.1
  sudo ip netns exec nwrouter sysctl -qw net.ipv4.ip_unprivileged_port_start=0
  sudo ip -n nwrouter route add 224.0.0.0/4 dev nw-r
  [ -f "$HERE/router_state.json" ] || cp "$HERE/router_state.before.json" "$HERE/router_state.json"
  start
}
start() { sudo ip netns exec nwrouter sudo -u "$ME" nohup python3 "$HERE/mock_router.py" > "$HERE/router.log" 2>&1 & sleep 1; cat "$HERE/router.log"; }
stop() { sudo pkill -f "python3 $HERE/mock_router.py" || true; while pgrep -f "python3 $HERE/mock_router.py" >/dev/null; do sleep 0.2; done; }
down() { stop; sudo ip netns del nwrouter 2>/dev/null || true; sudo ip netns del nwclient 2>/dev/null || true; }
run() { sudo ip netns exec nwclient sudo -u "$ME" env PATH="$HERE/fakebin:$PATH" HOME="$HOME" "$@"; }
case "${1:-}" in
  up) up;; down) down;; restart) stop; sleep 1; start;; run) shift; run "$@";;
  *) echo "usage: lab.sh up|down|restart|run <cmd...>"; exit 2;;
esac
