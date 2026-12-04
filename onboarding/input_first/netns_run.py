#!/usr/bin/env python3
"""netns_run.py <command...>
Run a command in a private network namespace with only loopback, up and with no listeners (unshare -rn re-executes
this file inside it). A harness that connects to 127.0.0.1:<port from input> then always gets "connection refused";
outside, afl-fuzz instances would send fuzz bytes to whatever listens on the host's localhost ports."""
import fcntl, os, socket, struct, sys
if os.environ.get('IN_NETNS') != '1':
    os.execvp('unshare', ['unshare', '-rn', 'env', 'IN_NETNS=1', sys.executable, os.path.abspath(__file__)] + sys.argv[1:])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ifr = struct.pack('16sH', b'lo', 0); flags = struct.unpack('16sH', fcntl.ioctl(s, 0x8913, ifr))[1]      # SIOCGIFFLAGS
fcntl.ioctl(s, 0x8914, struct.pack('16sH', b'lo', flags | 1))                                           # SIOCSIFFLAGS, IFF_UP
os.execvp(sys.argv[1], sys.argv[1:])
