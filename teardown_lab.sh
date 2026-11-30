#!/usr/bin/env bash
# teardown_lab.sh - remove everything setup_lab.sh created.
# Usage: sudo bash teardown_lab.sh
set -uo pipefail
for name in alice bob carol; do
  ip netns del "$name" 2>/dev/null && echo "  removed $name"
done
ip link del br-chat 2>/dev/null && echo "  removed br-chat"
echo "Lab removed."
