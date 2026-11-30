import argparse
import os
import socket
import struct
import sys
import threading
import time

ETH_TYPE = 0x88B5                 # IEEE "local experimental" EtherType
BROADCAST = b"\xff" * 6
VERSION = 1

HELLO, MSG, ACK, BYE = 1, 2, 3, 4
TYPE_NAMES = {HELLO: "HELLO", MSG: "MSG", ACK: "ACK", BYE: "BYE"}

ACK_TIMEOUT = 1.0                 # seconds to wait for an ACK
MAX_RETRIES = 3                   # retransmissions before giving up
MAX_TEXT = 1400                   # keep the whole frame under the 1500-byte MTU

PACKET_OUTGOING = 4               # pkttype Linux gives to frames we sent ourselves


# --------------------------------------------------------------------------
# MAC address helpers
# --------------------------------------------------------------------------

def mac_to_bytes(mac: str) -> bytes:
    parts = mac.replace("-", ":").split(":")
    if len(parts) != 6:
        raise ValueError(f"bad MAC address: {mac}")
    return bytes(int(p, 16) for p in parts)


def mac_to_str(mac: bytes) -> str:
    return ":".join(f"{b:02x}" for b in mac)


def interface_mac(iface: str) -> bytes:
    with open(f"/sys/class/net/{iface}/address") as f:
        return mac_to_bytes(f.read().strip())


# --------------------------------------------------------------------------
# Encoding / decoding the protocol
# --------------------------------------------------------------------------

def build_frame(dst: bytes, src: bytes, ftype: int, seq: int, name: str, text: str = "") -> bytes:
    name_b = name.encode()[:255]
    text_b = text.encode()[:MAX_TEXT]
    eth_header = dst + src + struct.pack("!H", ETH_TYPE)
    chat_header = struct.pack("!BBHB", VERSION, ftype, seq, len(name_b)) + name_b
    payload = struct.pack("!H", len(text_b)) + text_b
    return eth_header + chat_header + payload


def parse_frame(frame: bytes):
    """Return a dict describing the frame, or None if it isn't a valid EthChat frame."""
    if len(frame) < 14 + 5:
        return None
    dst, src = frame[0:6], frame[6:12]
    (eth_type,) = struct.unpack("!H", frame[12:14])
    if eth_type != ETH_TYPE:
        return None
    version, ftype, seq, name_len = struct.unpack("!BBHB", frame[14:19])
    if version != VERSION or ftype not in TYPE_NAMES:
        return None
    pos = 19
    name = frame[pos:pos + name_len].decode(errors="replace")
    pos += name_len
    if len(frame) < pos + 2:
        return None
    (text_len,) = struct.unpack("!H", frame[pos:pos + 2])
    pos += 2
    # msg_len matters: NICs pad short frames to 60 bytes, so we can't just
    # read "to the end of the frame" or we'd get trailing zero bytes.
    text = frame[pos:pos + text_len].decode(errors="replace")
    return {"dst": dst, "src": src, "type": ftype, "seq": seq, "name": name, "text": text}


# --------------------------------------------------------------------------
# The chat node
# --------------------------------------------------------------------------

class EthChat:
    def __init__(self, iface: str, name: str, src_mac: bytes, verbose: bool = False):
        self.iface = iface
        self.name = name
        self.mac = src_mac
        self.verbose = verbose

        # One raw socket for sending and receiving, bound to our EtherType only,
        # so the kernel hands us just our protocol's frames.
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_TYPE))
        self.sock.bind((iface, 0))

        self.peers = {}             # mac bytes -> nickname
        self.target = BROADCAST     # where typed messages go
        self.seq = 0
        self.pending_acks = {}      # seq -> threading.Event
        self.seen = set()           # (src mac, seq) pairs already delivered
        self.lock = threading.Lock()
        self.running = True

    # ---- output -----------------------------------------------------------

    def show(self, line: str):
        # Print above the prompt without mangling what the user is typing.
        sys.stdout.write(f"\r{line}\n> ")
        sys.stdout.flush()

    def debug(self, direction: str, info: dict):
        if self.verbose:
            self.show(f"  [{direction}] {TYPE_NAMES[info['type']]} seq={info['seq']} "
                      f"{mac_to_str(info['src'])} -> {mac_to_str(info['dst'])}")

    # ---- sending ----------------------------------------------------------

    def send_raw(self, dst: bytes, ftype: int, seq: int = 0, text: str = ""):
        frame = build_frame(dst, self.mac, ftype, seq, self.name, text)
        self.sock.send(frame)
        self.debug("TX", parse_frame(frame))

    def next_seq(self) -> int:
        with self.lock:
            self.seq = (self.seq + 1) % 65536
            return self.seq

    def send_message(self, text: str):
        seq = self.next_seq()
        dst = self.target
        if dst == BROADCAST:
            self.send_raw(dst, MSG, seq, text)
            return
        # Unicast: stop-and-wait with retransmission.
        event = threading.Event()
        self.pending_acks[seq] = event
        for attempt in range(1 + MAX_RETRIES):
            if attempt:
                self.show(f"* no ACK for #{seq}, retransmitting ({attempt}/{MAX_RETRIES})")
            self.send_raw(dst, MSG, seq, text)
            if event.wait(ACK_TIMEOUT):
                break
        else:
            self.show(f"* message #{seq} was not delivered to {self.peer_label(dst)}")
        self.pending_acks.pop(seq, None)

    # ---- receiving --------------------------------------------------------

    def receive_loop(self):
        while self.running:
            try:
                frame, addr = self.sock.recvfrom(2048)
            except OSError:
                break
            if addr[2] == PACKET_OUTGOING:      # our own transmission echoed back
                continue
            info = parse_frame(frame)
            if info is None or info["src"] == self.mac:
                continue
            if info["dst"] not in (self.mac, BROADCAST):
                continue                        # addressed to someone else
            self.debug("RX", info)
            self.handle(info)

    def handle(self, info: dict):
        src, ftype = info["src"], info["type"]
        is_new = src not in self.peers
        self.peers[src] = info["name"]

        if ftype == HELLO:
            if is_new:
                self.show(f"* {info['name']} ({mac_to_str(src)}) joined")
                # Answer directly so the newcomer learns about us too.
                self.send_raw(src, HELLO)
        elif ftype == MSG:
            to_me = info["dst"] == self.mac
            if to_me:
                self.send_raw(src, ACK, info["seq"])   # ACK even duplicates (our ACK may have been lost)
            key = (src, info["seq"])
            if key in self.seen:
                return                                  # duplicate from a retransmission
            self.seen.add(key)
            tag = " (private)" if to_me else ""
            self.show(f"[{info['name']}]{tag} {info['text']}")
        elif ftype == ACK:
            event = self.pending_acks.get(info["seq"])
            if event:
                event.set()
        elif ftype == BYE:
            self.peers.pop(src, None)
            self.show(f"* {info['name']} left")

    # ---- user interface ---------------------------------------------------

    def peer_label(self, mac: bytes) -> str:
        if mac == BROADCAST:
            return "everyone"
        return f"{self.peers.get(mac, '?')} ({mac_to_str(mac)})"

    def resolve(self, who: str):
        for mac, nick in self.peers.items():
            if nick == who:
                return mac
        try:
            return mac_to_bytes(who)
        except ValueError:
            return None

    def command(self, line: str):
        parts = line.split(maxsplit=1)
        cmd, arg = parts[0], (parts[1] if len(parts) > 1 else "")
        if cmd == "/peers":
            if not self.peers:
                self.show("* no peers discovered yet")
            for mac, nick in self.peers.items():
                self.show(f"* {nick:<12} {mac_to_str(mac)}")
        elif cmd == "/to":
            mac = self.resolve(arg)
            if mac is None:
                self.show(f"* unknown peer '{arg}' (use a nickname from /peers or a MAC)")
            else:
                self.target = mac
                self.show(f"* now sending to {self.peer_label(mac)}")
        elif cmd == "/all":
            self.target = BROADCAST
            self.show("* now sending to everyone (broadcast)")
        elif cmd == "/hello":
            self.send_raw(BROADCAST, HELLO)
        elif cmd == "/verbose":
            self.verbose = not self.verbose
            self.show(f"* verbose frame log {'on' if self.verbose else 'off'}")
        elif cmd in ("/quit", "/exit"):
            self.running = False
        else:
            self.show("* commands: /peers  /to <name|mac>  /all  /hello  /verbose  /quit")

    def run(self):
        print(f"EthChat on {self.iface} as '{self.name}' ({mac_to_str(self.mac)}), EtherType 0x{ETH_TYPE:04X}")
        print("Type a message and press Enter. /help for commands.")
        threading.Thread(target=self.receive_loop, daemon=True).start()
        self.send_raw(BROADCAST, HELLO)          # announce ourselves
        sys.stdout.write("> ")
        sys.stdout.flush()
        try:
            while self.running:
                line = sys.stdin.readline()
                if not line:                     # EOF
                    break
                line = line.strip()
                if not line:
                    sys.stdout.write("> ")
                    sys.stdout.flush()
                elif line.startswith("/"):
                    self.command(line)
                else:
                    # Send in the background so a slow ACK doesn't freeze typing.
                    threading.Thread(target=self.send_message, args=(line,), daemon=True).start()
                    sys.stdout.write("> ")
                    sys.stdout.flush()
        except KeyboardInterrupt:
            pass
        self.send_raw(BROADCAST, BYE)
        time.sleep(0.2)
        self.running = False
        self.sock.close()
        print("\nbye")


def main():
    p = argparse.ArgumentParser(description="Chat over raw Ethernet frames (Layer 2 only).")
    p.add_argument("interface", help="network interface, e.g. enp0s8 or eth1")
    p.add_argument("--name", default=socket.gethostname(), help="your nickname")
    p.add_argument("--to", help="start in private mode with this peer MAC")
    p.add_argument("--src-mac", help="override the source MAC (only for testing on loopback)")
    p.add_argument("-v", "--verbose", action="store_true", help="log every frame sent/received")
    args = p.parse_args()

    if os.geteuid() != 0:
        sys.exit("Raw sockets need root. Run with: sudo python3 ethchat.py ...")

    src = mac_to_bytes(args.src_mac) if args.src_mac else interface_mac(args.interface)
    chat = EthChat(args.interface, args.name, src, args.verbose)
    if args.to:
        chat.target = mac_to_bytes(args.to)
    chat.run()


if __name__ == "__main__":
    main()
