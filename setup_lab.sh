set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run with sudo: sudo bash setup_lab.sh"
  exit 1
fi

BRIDGE=br-chat
NODES="alice=02:00:00:00:00:0a bob=02:00:00:00:00:0b carol=02:00:00:00:00:0c"

# 1. The virtual switch
if ! ip link show "$BRIDGE" &>/dev/null; then
  ip link add "$BRIDGE" type bridge
fi
ip link set "$BRIDGE" up

# 2. One namespace per chat user, plugged into the switch with a veth "cable"
for entry in $NODES; do
  name=${entry%%=*}
  mac=${entry#*=}

  if ip netns list | grep -qw "$name"; then
    echo "  $name already exists, skipping"
    continue
  fi

  ip netns add "$name"
  ip link add "veth-$name" type veth peer name "tmp-$name"
  ip link set "tmp-$name" netns "$name"
  ip -n "$name" link set "tmp-$name" name eth0
  ip -n "$name" link set eth0 address "$mac"

  # No IP at all: turn off IPv6 so the interface doesn't even get a link-local address
  ip netns exec "$name" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
  ip netns exec "$name" sysctl -qw net.ipv6.conf.default.disable_ipv6=1
  ip netns exec "$name" sysctl -qw net.ipv6.conf.eth0.disable_ipv6=1

  ip -n "$name" link set lo up
  ip -n "$name" link set eth0 up
  ip link set "veth-$name" master "$BRIDGE"
  ip link set "veth-$name" up
  echo "  created $name  (eth0 MAC $mac)"
done

echo
echo "Lab ready. Namespaces:"
ip netns list
echo
echo "Bridge ports:"
bridge link show master "$BRIDGE"
echo
echo "Start a chat user with, for example:"
echo "  sudo ip netns exec alice python3 ethchat.py eth0 --name alice"
