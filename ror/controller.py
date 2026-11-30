# controller.py - v20 (automatic TCP / HTTP / HTTPS transport; one port accepts
#                   every client and every tunnel; direct TLS; Pinggy and ngrok
#                   aware; Ctrl+B background operations, Ctrl+Z stops a command,
#                   a screen share, a screenshot or a screenshot-render;
#                   jobs/stop; several clients
#                   as numbered sessions with 'session' / 'connect session N';
#                   'show options' prints a two-column command cheat sheet;
#                   'exit' leaves only this controller (clients reconnect),
#                   'exit session N' / 'exit session all' stop those client
#                   links on this controller (other servers may keep running);
#                   macOS / Android(Termux) / iOS-viewer aware; --viewer-lan
#                   lets an iPhone/iPad watch a share in Safari; fast send/receive)

import base64
import glob
import hashlib
from collections import deque
from http import server as http_server
import io
import ipaddress
import itertools
import json
import os
import queue
import secrets
import select
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unicodedata
from urllib.parse import unquote

# ---------------------------------------------------------------------------
# Transport selection.  The controller accepts every transport on the same
# port, so this value is only a preference/advertisement:
#     auto   detect TCP, HTTP/1.1, HTTPS, WebSocket, and tunnel traffic
#     tcp    prefer raw TCP on the client (the controller still auto-detects)
#     http   prefer HTTP/1.1 on the client (the controller still auto-detects)
#     https  prefer HTTPS on the client (the controller still auto-detects)
# Both bare names and quoted strings are accepted.  The client can be given a
# bare IP, host:port, or the full URL printed by Pinggy / ngrok; it detects
# the rest itself.  TCP is the fastest LAN choice; public tunnels normally use
# their HTTPS URL (ngrok/Pinggy terminate TLS at the tunnel edge).
# ---------------------------------------------------------------------------
auto = 'auto'
tcp = 'tcp'
http = 'http'
https = 'https'
connection_type = auto         # <- auto / https / http / tcp

HOST = '0.0.0.0'
_port_args = [arg for arg in sys.argv[1:] if not arg.startswith('--')]
try:
    PORT = int(_port_args[0]) if _port_args else 4444
except ValueError:
    print("[!] Invalid port {!r}; using 4444.".format(_port_args[0]))
    PORT = 4444
VIEWER_LAN = ('--viewer-lan' in sys.argv[1:]
              or os.environ.get('SCREEN_VIEWER_LAN') == '1')
# screen-render (alias: screenshot-render): the operator picks the interval in
# seconds.  The client clamps with the same numbers, so both ends agree even on
# a hand-written request.  0.5 s is the fastest sensible silent capture; 1 h is
# the ceiling.
SCREENSHOT_RENDER_MIN_INTERVAL = 0.5
SCREENSHOT_RENDER_MAX_INTERVAL = 3600.0
SCREENSHOT_RENDER_DEFAULT_INTERVAL = 1.0
MAX_MSG = 96 * 1024 * 1024     # sanity bound for one protocol message
TRANSFER_CHUNK = 1024 * 1024   # streamed file bytes carried by one JSON message
MAX_TRANSFER_CHUNK = 4 * 1024 * 1024   # receiver-side sanity bound only
TRANSFER_ENTRY_BATCH = 4096    # huge folder manifests are streamed in batches
TRANSFER_ENTRY_BYTES = 4 * 1024 * 1024   # ... and by encoded size, not only count
CONNECTION_TYPE = str(os.environ.get('TUNNEL_TYPE') or connection_type).strip().lower()
VALID_CONNECTION_TYPES = ('auto', 'tcp', 'http', 'https')
HTTP_HANDSHAKE_TIMEOUT = 10    # seconds for HTTP headers / TLS handshake
HTTP_MAX_HEADER = 32 * 1024    # reject a peer that sends an endless header
HTTP_MAX_LINE = 4096           # one chunk-size/trailer line
HTTP_MAX_CHUNK = MAX_MSG       # one HTTP chunk cannot claim unlimited memory
RECV_STALL_TIMEOUT = 300       # only a genuinely stuck peer is disconnected
OUTPUT_PRINT_LIMIT = 256 * 1024    # bigger replies: print head+tail, save the rest
OUTPUT_PRINT_PART = 48 * 1024

# ---------------------------------------------------------------------------
# Universal connection protocol (shared with client.py)
#
# Raw TCP is deliberately not guessed from application JSON: a new client
# starts with a short line that also carries the shell token.  HTTP and HTTPS
# are recognised from the HTTP method/headers; direct TLS is recognised from
# the TLS ClientHello.  A legacy client that starts with the old 4-byte JSON
# length still works because it is passed through untouched.
# ---------------------------------------------------------------------------
CMON_MAGIC = b'CMON2\n'
CMON_ACK = b'CMON2 OK\n'
CMON_SHELL_PREFIX = b'CMON2 SHELL '
CMON_MARKER_HEADER = 'X-CMon'
CMON_MARKER_VALUE = '1'
CMON_VERSION = '2'
CMON_USER_AGENT = 'cmon-controller/2'
CMON_WS_PROTOCOL = 'cmon.v1'
CMON_WS_MAX_FRAME = 1024 * 1024
CMON_WS_PING = 20.0
CMON_WS_DEAD = 65.0
# A streaming HTTP body has no protocol-level ping/pong.  Both ends therefore
# send a one-byte chunk carrying the harmless "cmon-ping" chunk extension.
# Proxies forward it as normal chunked data, while the tunnel reader discards
# it before the application sees a byte.  This keeps idle shells and control
# links alive through ngrok/Pinggy (whose HTTP idle timeout is minutes).
CMON_HTTP_PING = 20.0
CMON_HTTP_DEAD = 125.0
TUNNEL_PROBE_TIMEOUT = 12.0    # controller must answer the app hello through a tunnel
CMON_HTTP_PATHS = ('/tunnel', '/shell', '/ws', '/shell-ws', '/up', '/down',
                   '/poll/up', '/poll/down', '/probe', '/health', '/')


def _socket_pending(conn):
    """Bytes already decrypted/buffered above the kernel (TLS, adapters).

    select() only sees the raw socket.  An SSLSocket can hold a complete
    application message in its internal buffer while the underlying socket is
    not readable, which used to make a direct-TLS hello look like a timeout.
    """
    # PrefixSocket has already pulled bytes off the raw socket during protocol
    # detection; select() on the raw socket cannot see them.
    prefix = getattr(conn, '_prefix', None)
    if prefix:
        return len(prefix)
    for candidate in (conn, getattr(conn, 'raw', None)):
        if candidate is None:
            continue
        try:
            return int(candidate.pending())
        except (AttributeError, OSError, ValueError):
            continue
    return 0


def recv_exact(conn, n, deadline=None, stall_timeout=None):
    """Read exactly n bytes.

    No timeout (the default) means 'wait for the first byte forever' - an idle
    client is normal. A `deadline` bounds a whole message (the HELLO read);
    `stall_timeout` bounds each wait of a message that has already started, so
    a peer that sends half a message and stops cannot hold the reader thread
    (and therefore the session) forever.

    select() rather than conn.settimeout(): the socket is shared with sender
    threads, and a per-thread timeout would also apply to their send() calls.
    The socket itself stays blocking the whole time."""
    chunks = []
    while n > 0:
        timeout = None
        if deadline is not None:
            timeout = deadline - time.time()
            if timeout <= 0:
                return None
            if stall_timeout is not None:
                timeout = min(timeout, stall_timeout)
        elif stall_timeout is not None:
            timeout = stall_timeout
        if timeout is not None and _socket_pending(conn) <= 0:
            try:
                readable, _, _ = select.select([conn], [], [], timeout)
            except (OSError, ValueError):
                return None
            if not readable:
                return None
        try:
            chunk = conn.recv(min(n, RECV_CHUNK))
        except OSError:
            return None
        if not chunk:
            return None
        chunks.append(chunk)
        n -= len(chunk)
    return b''.join(chunks)


SEND_CHUNK = 512 * 1024          # bounded writes: a stalled peer cannot freeze the prompt
SOCKET_BUFFER = 4 * 1024 * 1024  # kernel TCP/socketpair buffers (file-share tuning)
RECV_CHUNK = 1024 * 1024         # one recv() may hand over this much data
SEND_STALL_TIMEOUT = 30          # seconds a send may make no progress
SEND_TIMEOUT = 2                 # seconds one blocking send() may park in the kernel


def _send_chunked(conn, data):
    """Send one buffer in bounded chunks, judging the peer by progress.

    A 50 MB upload sent as one sendall() could freeze the whole controller on
    a client that stopped reading (the OS retransmits for ~15 minutes).  A
    send timeout is fatal: the kernel may have accepted part of the chunk
    before timing out, and neither sockets nor TLS report that count, so
    retrying would corrupt the next framed message."""
    view = memoryview(data)
    last_progress = time.time()
    while view:
        try:
            sent = conn.send(view[:SEND_CHUNK])
        except (socket.timeout, TimeoutError, BlockingIOError) as exc:
            raise OSError(
                'send timed out with part of a message outstanding; '
                'closing the link') from exc
        if sent:
            view = view[sent:]
            last_progress = time.time()
            continue
        if time.time() - last_progress > SEND_STALL_TIMEOUT:
            raise OSError('send stalled: the client stopped reading')
        time.sleep(0.02)


def send_msg(conn, obj):
    """Send one length-prefixed JSON message in bounded chunks.

Large file chunks are sent as header + payload views: prepending four bytes
must not copy a 1.4 MB base64 message.  Small chatty messages keep the
single-buffer path so a keystroke or reply costs one send(), not two."""
    payload = json.dumps(obj, separators=(',', ':')).encode('utf-8')
    header = len(payload).to_bytes(4, 'big')
    if len(payload) < 256 * 1024:
        _send_chunked(conn, header + payload)
    else:
        _send_chunked(conn, header)
        _send_chunked(conn, payload)


def recv_msg(conn, deadline=None):
    try:
        header = recv_exact(conn, 4, deadline)
        if header is None:
            return None
        size = int.from_bytes(header, 'big')
        if size > MAX_MSG:              # desynced/garbage stream - reconnect
            return None
        # Only the caller's absolute deadline (the hello/handshake) bounds a
        # message.  Ordinary traffic can be arbitrarily slow; a transfer is
        # cancelled by the controller, not by a throughput assumption.
        payload = recv_exact(conn, size, deadline=deadline,
                             stall_timeout=RECV_STALL_TIMEOUT)
        if payload is None:
            return None
        msg = json.loads(payload.decode('utf-8'))
        return msg if isinstance(msg, dict) else None
    except (OSError, ValueError, RecursionError):
        return None


def _recv_header(conn):
    """Read the 4-byte length header, usually in one recv().

    An idle client is normal, so the first byte may wait forever.  Once the
    header starts, a peer that sends a byte and then stops must not hold the
    reader: the remainder is bounded by a short deadline.  Reading 1 + 3 bytes
    cost two recv()s and a select() on every single message; the common case is
    now one recv(4), which matters for command replies, shell keystrokes and
    screen frames alike."""
    try:
        data = conn.recv(4)
    except OSError:
        return None
    if not data:
        return None
    if len(data) == 4:
        return data
    rest = recv_exact(conn, 4 - len(data), deadline=time.time() + 10)
    if rest is None:
        return None
    return data + rest


def recv_any(conn):
    """Read one message from the client: a JSON dict, or a screen-share frame
(marked with b'\\x01') as {'type': 'frame', 'jpeg': ...}. None = the
connection is gone or the stream is out of sync."""
    try:
        header = _recv_header(conn)
        if header is None:
            return None
        size = int.from_bytes(header, 'big')
        if size > MAX_MSG:
            return None
        payload = recv_exact(conn, size, stall_timeout=RECV_STALL_TIMEOUT)
        if payload is None:
            return None
        if payload[:1] == b'\x01':
            return {'type': 'frame', 'jpeg': payload[1:]}
        msg = json.loads(payload.decode('utf-8'))
        return msg if isinstance(msg, dict) else None   # garbage -> dead link
    except (OSError, ValueError, RecursionError):
        return None


# ---------------------------------------------------------------------------
# HTTP / HTTPS transport
#
# The wire protocol above is unchanged.  For http/https it is carried inside a
# single HTTP/1.1 request body and a single chunked response body:
#
#   client ---- POST /tunnel (chunked request body) ----> controller
#   client <--- 200 OK (chunked response body) ---------- controller
#
# Both directions are live at the same time.  The controller answers the HTTP
# headers immediately, so there is no request/response round trip for every
# command.  A small socketpair adapter gives the rest of the program ordinary
# socket-shaped objects, which means commands, uploads, downloads, screenshots,
# screen frames, keepalive and the interactive shell all use the same code.
# ---------------------------------------------------------------------------

def _http_connection_name():
    """Human-readable form of the selected transport."""
    if CONNECTION_TYPE == 'auto':
        return 'AUTO (TCP / HTTP / HTTPS)'
    return CONNECTION_TYPE.upper()


def _read_http_head(sock, timeout=HTTP_HANDSHAKE_TIMEOUT):
    """Read an HTTP header block, returning (text_head, extra_body_bytes).

The peer may send the first request-body chunk in the same TCP packet as
the headers; those bytes are returned rather than discarded.  The header
is bounded so a malicious peer cannot make this allocate forever.
"""
    try:
        sock.settimeout(timeout)
    except (AttributeError, OSError):
        pass
    data = b''
    try:
        while b'\r\n\r\n' not in data:
            if len(data) > HTTP_MAX_HEADER:
                raise OSError('HTTP headers are too large')
            chunk = sock.recv(min(4096, HTTP_MAX_HEADER + 1 - len(data)))
            if not chunk:
                raise OSError('HTTP peer closed during the handshake')
            data += chunk
    except (socket.timeout, TimeoutError):
        raise OSError('HTTP handshake timed out')
    finally:
        try:
            sock.settimeout(None)
        except (AttributeError, OSError):
            pass
    head, _sep, extra = data.partition(b'\r\n\r\n')
    if len(head) > HTTP_MAX_HEADER:
        raise OSError('HTTP headers are too large')
    return head.decode('latin-1', 'replace'), extra


def _http_headers(lines):
    headers = {}
    for line in lines:
        if not line:
            continue
        if line[:1] in (' ', '\t'):
            raise OSError('folded HTTP headers are not accepted')
        if ':' not in line:
            raise OSError('malformed HTTP header')
        key, value = line.split(':', 1)
        key = key.strip().lower()
        if not key:
            raise OSError('empty HTTP header name')
        # Repeated headers are legal.  For the few we use, a comma is the
        # correct combination (notably Transfer-Encoding).
        old = headers.get(key)
        headers[key] = (old + ',' + value.strip()) if old else value.strip()
    return headers


def _http_send(sock, code, reason, body=b'', extra_headers=(),
               version='HTTP/1.1', connection='close'):
    """Send a small normal HTTP response (health check or an error)."""
    headers = [
        ('{} {} {}'.format(version, code, reason), None),
        ('Content-Type', 'text/plain; charset=utf-8'),
        ('Content-Length', str(len(body))),
        ('Connection', connection),
        ('Cache-Control', 'no-store'),
        (CMON_MARKER_HEADER, CMON_MARKER_VALUE),
        ('X-CMon-Version', CMON_VERSION),
    ]
    headers.extend((k, v) for k, v in extra_headers)
    text = ''.join('{}\r\n'.format(line if value is None else '{}: {}'.format(line, value))
                   for line, value in headers)
    sock.sendall(text.encode('latin-1') + b'\r\n' + body)


def _http_send_tunnel_ok(sock, version='HTTP/1.1'):
    """Start the streaming response side of a tunnel."""
    response = (
        '{} 200 OK\r\n'
        'Content-Type: application/octet-stream\r\n'
        'Transfer-Encoding: chunked\r\n'
        'Cache-Control: no-store\r\n'
        'X-Accel-Buffering: no\r\n'
        'X-Content-Type-Options: nosniff\r\n'
        '{marker}: {value}\r\n'
        'X-CMon-Version: {ver}\r\n'
        'Connection: keep-alive\r\n'
        '\r\n'
    ).format(version, marker=CMON_MARKER_HEADER, value=CMON_MARKER_VALUE,
             ver=CMON_VERSION).encode('ascii')
    sock.sendall(response)


def _http_absolute_path(target):
    path = target.split('?', 1)[0]
    if path.startswith('http://') or path.startswith('https://'):
        # An HTTP proxy may send an absolute URI in the request line.
        rest = path.split('://', 1)[1]
        path = '/' + rest.split('/', 1)[1] if '/' in rest else '/'
    return path


def _http_wants_keep_alive(headers):
    """True only when the peer explicitly requested connection reuse.

The tunnel client sends 'Connection: keep-alive' on its persistent /up
connection.  Requiring the explicit token keeps ordinary HTTP/1.1 health
checks, probes and older clients on the simple one-request path."""
    tokens = [item.strip().lower() for item in
              (headers or {}).get('connection', '').split(',') if item.strip()]
    return 'keep-alive' in tokens and 'close' not in tokens


def _half_up_duplicate(session, headers):
    """Return True when this is a retry of the last /up request.

A keep-alive POST can fail after the server has already accepted its
body (for example when a tunnel drops just before the response).  The
client retries with the same sequence number; dropping the duplicate here
makes that retry safe instead of duplicating shell input or file bytes."""
    value = (headers or {}).get('x-cmon-up-seq', '').strip()
    if not value:
        return False
    try:
        sequence = int(value)
    except ValueError:
        return False
    with session.seq_lock:
        if session.last_up_seq is not None and sequence <= session.last_up_seq:
            return True
        session.last_up_seq = sequence
    return False


# ---------------------------------------------------------------------------
# Half-duplex HTTP fallback
#
# Some proxies buffer a complete request body before forwarding it, so the
# streaming POST above cannot work there.  This fallback uses two ordinary
# HTTP exchanges: a long-lived GET /down response for controller->client data
# and short POST /up requests for client->controller data.  Each POST has a
# Content-Length, so even a buffering proxy forwards it.  The body of /down is
# a tiny frame stream (type, length, payload) so HTTP/1.0 close-delimited
# bodies and HTTP/1.1 chunked bodies carry the same bytes.
# ---------------------------------------------------------------------------

HALF_SESSIONS = {}
HALF_LOCK = threading.Lock()
HALF_MAX_SESSIONS = 64
HALF_MAX_UP = 8 * 1024 * 1024
HALF_UP_TIMEOUT = 120           # seconds for one tunneled /up body


class HalfTunnel(object):
    """Controller-side socket-shaped adapter for the half-duplex fallback."""

    def __init__(self, sid, role='control', token='', addr=None):
        self.sid = sid
        self.role = role
        self.token = token
        self.addr = addr
        self._in, self._out = socket.socketpair()
        self._in.settimeout(None)
        self._out.settimeout(1.0)
        try:
            for sock in (self._in, self._out):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER)
        except OSError:
            pass
        self.out_q = queue.Queue(maxsize=128)
        self._closed = False
        self._write_closed = False
        self._down_active = False
        self._resources_closed = False
        self.seq_lock = threading.Lock()
        self.last_up_seq = None

    def fileno(self):
        return self._in.fileno()

    def __getattr__(self, name):
        return getattr(self._in, name)

    def send(self, data):
        if not data:
            return 0
        if self._closed or self._write_closed:
            raise OSError('half-duplex tunnel is closed')
        try:
            self.out_q.put(bytes(data), timeout=30)
        except queue.Full:
            raise OSError('half-duplex tunnel send queue is full')
        return len(data)

    def sendall(self, data):
        self.send(data)

    def feed_in(self, data):
        """Deliver bytes from POST /up to the application side (recv)."""
        if self._closed:
            raise OSError('half-duplex tunnel is closed')
        view = memoryview(data)
        while view:
            try:
                sent = self._out.send(view)
            except (socket.timeout, TimeoutError):
                if self._closed:
                    raise OSError('half-duplex tunnel is closed')
                continue
            if sent <= 0:
                raise OSError('half-duplex tunnel is closed')
            view = view[sent:]

    def attach_down(self):
        if self._down_active:
            raise OSError('a /down stream is already attached')
        self._down_active = True

    def down_finished(self):
        self._down_active = False
        self.close()

    def shutdown(self, how):
        if how in (socket.SHUT_WR, socket.SHUT_RDWR):
            if not self._write_closed:
                self._write_closed = True
                try:
                    self.out_q.put_nowait(None)
                except queue.Full:
                    pass
        if how in (socket.SHUT_RD, socket.SHUT_RDWR):
            try:
                self._in.shutdown(socket.SHUT_RD)
            except OSError:
                pass

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.out_q.put_nowait(None)
        except queue.Full:
            pass
        with HALF_LOCK:
            if HALF_SESSIONS.get(self.sid) is self:
                del HALF_SESSIONS[self.sid]
        if self._resources_closed:
            return
        self._resources_closed = True
        for sock in (self._in, self._out):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# HTTP long-poll fallback
#
# Some proxies buffer an entire response before forwarding it (so /down never
# streams) or refuse a request body that has no length.  The last-resort
# transport therefore uses only short, ordinary requests:
#
#   GET  /poll/down?session=S&ack=N   -> at most POLL_BATCH bytes, or a short
#                                        wait when there is no data
#   POST /poll/up?session=S&seq=N     -> one Content-Length request body
#
# Every response has Content-Length and closes its request, so a buffering
# proxy can delay a batch but cannot lose or reorder it.  The client sends the
# next down request with the number of bytes it already applied; a response
# that is lost in transit is simply served again from that offset.  Up
# requests are idempotent through seq, like the half-duplex /up channel.
# ---------------------------------------------------------------------------

POLL_SESSIONS = {}
POLL_LOCK = threading.Lock()
POLL_MAX_SESSIONS = 64
POLL_MAX_UP = 8 * 1024 * 1024
POLL_UP_TIMEOUT = 30
POLL_WAIT = 8.0
POLL_BATCH = 2 * 1024 * 1024
POLL_MAX_BUFFER = 64 * 1024 * 1024
POLL_DEAD_AFTER = 45.0


class PollTunnel(object):
    """Controller-side byte pipe for the HTTP long-poll fallback."""

    def __init__(self, sid, role='control', token='', addr=None):
        self.sid = sid
        self.role = role
        self.token = token
        self.addr = addr
        self._in, self._out = socket.socketpair()
        self._in.settimeout(None)
        self._out.settimeout(1.0)
        try:
            for sock in (self._in, self._out):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER)
        except OSError:
            pass
        self.cond = threading.Condition()
        self.buf = bytearray()
        self.base = 0               # absolute offset of buf[0]
        self.closed = False
        self._write_closed = False
        self._resources_closed = False
        self.last_seen = time.monotonic()
        self.shell_queued = False
        self.control_started = False
        self.last_up_seq = None
        self.up_lock = threading.Lock()
        self.up_q = queue.Queue(maxsize=1024)
        self.up_thread = threading.Thread(target=self._up_writer,
                                          name='poll-up-writer', daemon=True)
        self.up_thread.start()

    def fileno(self):
        return self._in.fileno()

    def __getattr__(self, name):
        return getattr(self._in, name)

    def send(self, data):
        if not data:
            return 0
        if self.closed or self._write_closed:
            raise OSError('poll tunnel is closed')
        with self.cond:
            if len(self.buf) > POLL_MAX_BUFFER:
                # A client that never polls must not grow the controller
                # without bound.  Closing makes its reader reconnect.
                self.closed = True
                self.cond.notify_all()
                raise OSError('poll tunnel buffer overflow')
            self.buf += bytes(data)
            self.last_seen = time.monotonic()
            self.cond.notify_all()
        return len(data)

    def sendall(self, data):
        self.send(data)

    def feed_in(self, data):
        """Hand a POST /poll/up body to the application side."""
        if not data:
            return
        if self.closed:
            raise OSError('poll tunnel is closed')
        try:
            self.up_q.put(bytes(data), timeout=POLL_UP_TIMEOUT)
        except queue.Full:
            raise OSError('poll upload queue is full')

    def _up_writer(self):
        while True:
            try:
                data = self.up_q.get(timeout=0.5)
            except queue.Empty:
                if self.closed:
                    return
                continue
            if data is None:
                return
            view = memoryview(data)
            while view and not self.closed:
                try:
                    sent = self._out.send(view)
                except (socket.timeout, TimeoutError):
                    continue
                except OSError:
                    self.close()
                    return
                if sent <= 0:
                    self.close()
                    return
                view = view[sent:]

    def poll_down(self, ack, wait):
        """Return (bytes, close) for a client whose received offset is ack."""
        wait = max(0.0, min(float(wait), 30.0))
        with self.cond:
            self.last_seen = time.monotonic()
            if ack < self.base or ack > self.base + len(self.buf):
                raise OSError('poll offset is out of range')
            if ack > self.base:
                del self.buf[:ack - self.base]
                self.base = ack
            deadline = time.monotonic() + wait
            while (not self.buf and not self.closed
                   and time.monotonic() < deadline):
                self.cond.wait(max(0.01, deadline - time.monotonic()))
            data = bytes(self.buf[:POLL_BATCH])
            return data, self.closed

    def _accept_up(self, seq, body):
        # Serialize this client's upload requests.  A retry may arrive while
        # the first attempt is still feeding the application; without the
        # lock both could pass the duplicate check and apply the bytes twice.
        with self.up_lock:
            with self.cond:
                self.last_seen = time.monotonic()
                if self.closed:
                    raise OSError('poll tunnel is closed')
                if seq is not None:
                    if (self.last_up_seq is not None
                            and seq <= self.last_up_seq):
                        return          # response lost; body already applied
                    if (self.last_up_seq is not None
                            and seq != self.last_up_seq + 1):
                        raise OSError('poll upload sequence gap')
            # feed_in may block on a slow application; mark only after it has
            # accepted the bytes so a retry cannot silently drop them.
            self.feed_in(body)
            if seq is not None:
                with self.cond:
                    self.last_up_seq = seq

    def shutdown(self, how):
        if how in (socket.SHUT_WR, socket.SHUT_RDWR):
            self._write_closed = True
            with self.cond:
                self.cond.notify_all()
        if how in (socket.SHUT_RD, socket.SHUT_RDWR):
            try:
                self._in.shutdown(socket.SHUT_RD)
            except OSError:
                pass

    def close(self):
        if self.closed and self._resources_closed:
            return
        self.closed = True
        with self.cond:
            self.cond.notify_all()
        try:
            self.up_q.put_nowait(None)
        except queue.Full:
            pass
        with POLL_LOCK:
            if POLL_SESSIONS.get(self.sid) is self:
                del POLL_SESSIONS[self.sid]
        if self._resources_closed:
            return
        self._resources_closed = True
        for sock in (self._in, self._out):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass


def _poll_gc():
    now = time.monotonic()
    with POLL_LOCK:
        stale = [session for session in POLL_SESSIONS.values()
                 if now - session.last_seen > POLL_DEAD_AFTER]
    for session in stale:
        session.close()


def _poll_get_session(sid, role='control', token='', create=False, addr=None):
    if not sid or len(sid) > 256:
        raise OSError('bad poll session id')
    _poll_gc()
    with POLL_LOCK:
        session = POLL_SESSIONS.get(sid)
        if session is not None and not session.closed:
            if (session.role == 'shell' or role == 'shell'):
                if not token or not secrets.compare_digest(
                        str(session.token), str(token)):
                    raise OSError('bad shell token')
            session.last_seen = time.monotonic()
            return session
        if not create:
            return None
        if len(POLL_SESSIONS) >= POLL_MAX_SESSIONS:
            raise OSError('too many poll sessions')
        session = PollTunnel(sid, role=role, token=token, addr=addr)
        POLL_SESSIONS[sid] = session
        return session


def _poll_queue_shell(session):
    """Give the controller one shell channel after its first poll request."""
    if session.role != 'shell' or session.shell_queued:
        return
    session.shell_queued = True
    try:
        SHELL_CHANNELS.put_nowait((session, session.addr, session.token))
    except queue.Full:
        session.close()
        raise OSError('too many pending shell channels')


def _poll_query(target):
    values = {}
    if '?' not in target:
        return values
    for pair in target.split('?', 1)[1].split('&'):
        key, _sep, value = pair.partition('=')
        values[unquote(key)] = unquote(value)
    return values


def _half_get_session(sid, role='control', token='', addr=None):
    with HALF_LOCK:
        session = HALF_SESSIONS.get(sid)
        if session is not None and not session._closed:
            return session
        if len(HALF_SESSIONS) >= HALF_MAX_SESSIONS:
            raise OSError('too many half-duplex sessions')
        session = HalfTunnel(sid, role=role, token=token, addr=addr)
        HALF_SESSIONS[sid] = session
        return session


def _half_write_chunk(sock, chunked, data):
    if chunked:
        header = ('{:x}\r\n'.format(len(data))).encode('ascii')
        sock.sendall(b''.join((header, data, b'\r\n')))
    else:
        sock.sendall(data)


def _half_down_loop(sock, session, chunked):
    """Stream controller->client frames until the session closes."""
    try:
        session.attach_down()
        next_heartbeat = time.monotonic() + 15
        while not session._closed:
            try:
                # Block on the queue, not on get_nowait()+select(0.5): a frame
                # ack placed here while the stream is live must go out
                # immediately.  The 0.5 s wait is only the idle EOF probe.
                item = session.out_q.get(timeout=0.5)
            except queue.Empty:
                # A write-only loop cannot see the client closing /down.  Poll
                # for EOF so ending a shell (or closing the client) promptly
                # closes the controller-side app socket instead of leaking it.
                try:
                    readable, _, _ = select.select([sock], [], [], 0.5)
                except (OSError, ValueError):
                    break
                if readable:
                    try:
                        incoming = sock.recv(1)
                    except OSError:
                        break
                    if not incoming:
                        break
                    # GET /down has no request body; ignore anything else.
                if time.monotonic() < next_heartbeat:
                    continue
                next_heartbeat = time.monotonic() + 15
                frame = b'\x00'                  # transport heartbeat
            else:
                if item is None:
                    _half_write_chunk(sock, chunked, b'\x02')
                    break
                if not isinstance(item, (bytes, bytearray)):
                    continue
                frame = b'\x01' + len(item).to_bytes(4, 'big') + bytes(item)
            _half_write_chunk(sock, chunked, frame)
        if chunked:
            try:
                sock.sendall(b'0\r\n\r\n')
            except OSError:
                pass
    except OSError:
        pass
    finally:
        if session._down_active:
            session.down_finished()
        try:
            sock.close()
        except OSError:
            pass


def _half_down_response(sock, session, version):
    chunked = version != 'HTTP/1.0'
    headers = [
        '{} 200 OK'.format(version),
        'Content-Type: application/octet-stream',
        'Cache-Control: no-store',
        'X-Accel-Buffering: no',
        'X-Content-Type-Options: nosniff',
        '{marker}: {value}'.format(marker=CMON_MARKER_HEADER, value=CMON_MARKER_VALUE),
        'X-CMon-Version: {}'.format(CMON_VERSION),
    ]
    if chunked:
        headers.append('Transfer-Encoding: chunked')
        headers.append('Connection: keep-alive')
    else:
        headers.append('Connection: close')
    sock.sendall(('\r\n'.join(headers) + '\r\n\r\n').encode('latin-1'))
    thread = threading.Thread(target=_half_down_loop,
                              args=(sock, session, chunked),
                              name='half-down', daemon=True)
    thread.start()


def _read_content_length_body(sock, headers, extra, limit=HALF_MAX_UP):
    """Read a complete Content-Length body (the portable POST /up form)."""
    try:
        length = int(headers.get('content-length', '0'))
    except ValueError:
        raise OSError('invalid Content-Length')
    if length < 0 or length > limit:
        raise OSError('POST /up body is too large')
    data = bytearray(extra[:length])
    remaining = length - len(data)
    while remaining > 0:
        chunk = sock.recv(min(remaining, RECV_CHUNK))
        if not chunk:
            raise OSError('POST /up body ended early')
        data += chunk
        remaining -= len(chunk)
    return bytes(data)


def _http_accept(sock, head=None, extra=b'', addr=None):
    """Parse one client request and turn it into a tunnel.

Returns (kind, path, tunnel, headers):
  kind 'tunnel'  full-duplex HTTP/1.1 chunked POST body
  kind 'ws'      RFC 6455 WebSocket (preferred through tunnels)
  kind 'health'  a plain health response was sent
  kind 'probe'   a streaming request-body probe was answered
  kind None      an error response was sent
The caller owns the socket and must close it on failure.
"""
    try:
        if head is None:
            head, extra = _read_http_head(sock)
        lines = head.split('\r\n')
        if not lines or not lines[0]:
            raise OSError('empty HTTP request')
        parts = lines[0].split()
        if len(parts) < 3:
            raise OSError('malformed HTTP request line')
        method, target, version = parts[0].upper(), parts[1], parts[2].upper()
        headers = _http_headers(lines[1:])
        path = _http_absolute_path(target)
        # A shell token may be in a header or a query parameter.  Some
        # tunnels expose custom headers fine, but a query string is the most
        # portable fallback and is never used for the control channel.
        if '?' in target:
            for pair in target.split('?', 1)[1].split('&'):
                key, _sep, value = pair.partition('=')
                if key == 'token' and not headers.get('x-cmon-token'):
                    headers['x-cmon-token'] = unquote(value)
                elif key == 'session' and not headers.get('x-cmon-session'):
                    headers['x-cmon-session'] = unquote(value)
        if path in ('/health', '/') and method in ('GET', 'HEAD'):
            # Do not use str.format() on this literal: the JSON braces would
            # be parsed as replacement fields.
            body = ('{"ok":true,"transport":"' + CONNECTION_TYPE
                    + '","protocol":"HTTP/1.1","websocket":true,'
                    '"version":"' + CMON_VERSION + '"}\n').encode('utf-8')
            if method == 'HEAD':
                body = b''
            _http_send(sock, 200, 'OK', body, version=version)
            return 'health', path, None, headers

        if path in ('/poll/down', '/poll/up'):
            query = _poll_query(target)
            sid = (query.get('session')
                   or headers.get('x-cmon-session') or '').strip()
            role = (query.get('role') or headers.get('x-cmon-role')
                    or 'control').strip().lower()
            token = (query.get('token')
                     or headers.get('x-cmon-token') or '').strip()
            if not sid:
                _http_send(sock, 400, 'Bad Request',
                           b'a poll request needs session=S\n', version=version)
                return None, None, None, None
            if path == '/poll/down':
                if method not in ('GET', 'HEAD'):
                    _http_send(sock, 405, 'Method Not Allowed',
                               b'use GET /poll/down\n', version=version)
                    return None, None, None, None
                try:
                    session = _poll_get_session(
                        sid, role=role, token=token, create=True, addr=addr)
                except OSError as e:
                    msg = str(e)
                    if 'token' in msg:
                        _http_send(sock, 403, 'Forbidden',
                                   b'bad shell token\n', version=version)
                    elif 'too many' in msg:
                        _http_send(sock, 503, 'Service Unavailable',
                                   ('{}\n'.format(e)).encode('utf-8'),
                                   version=version)
                    else:
                        _http_send(sock, 400, 'Bad Request',
                                   ('{}\n'.format(e)).encode('utf-8'),
                                   version=version)
                    return None, None, None, None
                try:
                    _poll_queue_shell(session)
                except OSError as e:
                    _http_send(sock, 503, 'Service Unavailable',
                               ('{}\n'.format(e)).encode('utf-8'),
                               version=version)
                    return None, None, None, None
                if method == 'HEAD':
                    _http_send(sock, 200, 'OK', b'', version=version)
                    return 'poll', path, None, headers
                try:
                    ack = int(query.get('ack', '0') or '0')
                    wait = float(query.get('wait', str(POLL_WAIT)) or POLL_WAIT)
                except ValueError:
                    _http_send(sock, 400, 'Bad Request',
                               b'ack/wait must be numeric\n', version=version)
                    return None, None, None, None
                if ack < 0:
                    _http_send(sock, 400, 'Bad Request',
                               b'ack must be non-negative\n', version=version)
                    return None, None, None, None
                try:
                    body, closing = session.poll_down(ack, wait)
                except OSError as e:
                    _http_send(sock, 409, 'Conflict',
                               ('{}\n'.format(e)).encode('utf-8'),
                               version=version)
                    return None, None, None, None
                extra_headers = [('X-CMon-Poll', 'down')]
                if closing:
                    extra_headers.append(('X-CMon-Poll-Close', '1'))
                _http_send(sock, 200, 'OK', body,
                           extra_headers=extra_headers, version=version)
                if session.role != 'shell' and not session.control_started:
                    # Hand the byte pipe to the normal control handshake.
                    # Only the first down request may do this: later poll
                    # requests belong to the reader thread already attached.
                    session.control_started = True
                    return 'poll', path, session, headers
                return 'poll', path, None, headers

            # POST /poll/up: one short Content-Length request body.
            if method != 'POST':
                _http_send(sock, 405, 'Method Not Allowed',
                           b'use POST /poll/up\n', version=version)
                return None, None, None, None
            try:
                session = _poll_get_session(
                    sid, role=role, token=token, create=False, addr=addr)
            except OSError as e:
                _http_send(sock, 403, 'Forbidden',
                           ('{}\n'.format(e)).encode('utf-8'), version=version)
                return None, None, None, None
            if session is None:
                _http_send(sock, 404, 'Not Found',
                           b'no poll-down session\n', version=version)
                return None, None, None, None
            try:
                seq_text = (query.get('seq')
                            or headers.get('x-cmon-up-seq') or '').strip()
                seq = int(seq_text) if seq_text else None
            except ValueError:
                _http_send(sock, 400, 'Bad Request',
                           b'seq must be an integer\n', version=version)
                return None, None, None, None
            try:
                sock.settimeout(POLL_UP_TIMEOUT)
                body = _read_content_length_body(
                    sock, headers, extra, limit=POLL_MAX_UP)
                session._accept_up(seq, body)
            except OSError as e:
                _http_send(sock, 409, 'Conflict',
                           ('{}\n'.format(e)).encode('utf-8'), version=version)
                return None, None, None, None
            finally:
                try:
                    sock.settimeout(None)
                except (AttributeError, OSError):
                    pass
            _http_send(sock, 200, 'OK', b'ok\n', version=version)
            if query.get('close') == '1':
                session.close()
            return 'poll', path, None, headers

        if path in ('/down', '/up'):
            sid = (headers.get('x-cmon-session') or '').strip()
            role = (headers.get('x-cmon-role') or 'control').strip().lower()
            token = (headers.get('x-cmon-token') or '').strip()
            if not sid:
                _http_send(sock, 400, 'Bad Request',
                           b'a half-duplex request needs X-CMon-Session\n',
                           version=version)
                return None, None, None, None
            if path == '/down':
                if method not in ('GET', 'HEAD'):
                    _http_send(sock, 405, 'Method Not Allowed', b'use GET /down\n',
                               version=version)
                    return None, None, None, None
                try:
                    session = _half_get_session(sid, role=role, token=token)
                except OSError as e:
                    _http_send(sock, 503, 'Service Unavailable',
                               ('{}\n'.format(e)).encode('utf-8'), version=version)
                    return None, None, None, None
                if session._down_active:
                    session.close()
                    _http_send(sock, 409, 'Conflict',
                               b'that half-duplex session is already attached\n',
                               version=version)
                    return None, None, None, None
                try:
                    _half_down_response(sock, session, version)
                except OSError:
                    session.close()
                    raise
                return 'half', path, session, headers
            # /up is a short POST with a Content-Length body.
            if method != 'POST':
                _http_send(sock, 405, 'Method Not Allowed', b'use POST /up\n',
                           version=version)
                return None, None, None, None
            with HALF_LOCK:
                session = HALF_SESSIONS.get(sid)
            if session is None or session._closed:
                _http_send(sock, 404, 'Not Found',
                           b'no /down stream for that session\n', version=version)
                return None, None, None, None
            if role == 'shell' and (not token or not secrets.compare_digest(
                    str(session.token), str(token))):
                _http_send(sock, 403, 'Forbidden', b'bad shell token\n',
                           version=version)
                return None, None, None, None
            keep_alive = _http_wants_keep_alive(headers)
            try:
                sock.settimeout(HALF_UP_TIMEOUT)
                body = _read_content_length_body(sock, headers, extra)
                if not _half_up_duplicate(session, headers):
                    session.feed_in(body)
            except OSError as e:
                _http_send(sock, 400, 'Bad Request',
                           ('{}\n'.format(e)).encode('utf-8'), version=version)
                return None, None, None, None
            finally:
                try:
                    sock.settimeout(None)
                except (AttributeError, OSError):
                    pass
            _http_send(sock, 200, 'OK', b'ok\n', version=version,
                       connection='keep-alive' if keep_alive else 'close')
            return 'half-up', path, None, headers

        # A WebSocket is a normal HTTP/1.1 upgrade.  It is the safest way to
        # carry a long-lived duplex stream through ngrok, Pinggy, nginx and
        # other reverse proxies: their HTTP request buffering cannot swallow
        # the request body, and the proxy keeps one HTTP request open.
        connection_tokens = [t.strip().lower() for t in
                             headers.get('connection', '').split(',') if t.strip()]
        upgrade = headers.get('upgrade', '').strip().lower()
        if (method == 'GET' and path in ('/tunnel', '/ws', '/shell', '/shell-ws')
                and upgrade == 'websocket' and 'upgrade' in connection_tokens):
            tunnel = _ws_server_upgrade(sock, headers, extra)
            shell = path in ('/shell', '/shell-ws')
            return 'ws', ('/shell' if shell else '/tunnel'), tunnel, headers
        if upgrade == 'websocket':
            _http_send(sock, 404, 'Not Found', b'unknown websocket path\n',
                       (('Allow', 'GET /tunnel, GET /shell'),), version=version)
            return None, None, None, None

        # This endpoint only proves that a proxy forwards a request body
        # before the request is finished.  A client can use it to decide
        # between a streaming-request tunnel and the half-duplex fallback.
        if path == '/probe' and method in ('POST', 'PUT'):
            sock.settimeout(HTTP_HANDSHAKE_TIMEOUT)
            if not extra:
                first = sock.recv(1)
                if not first:
                    raise OSError('probe closed before its first body byte')
            _http_send(sock, 200, 'OK', b'probe ok\n', version=version)
            return 'probe', path, None, headers

        if method != 'POST':
            _http_send(sock, 405, 'Method Not Allowed',
                       b'use POST /tunnel (or POST /shell) with chunked encoding\n',
                       (('Allow', 'POST /tunnel, POST /shell'),), version=version)
            return None, None, None, None
        if version == 'HTTP/1.0':
            # HTTP/1.0 has no chunked request body.  The half-duplex /up and
            # /down endpoints are used by the client fallback instead.
            _http_send(sock, 426, 'Upgrade Required',
                       b'HTTP/1.1 with Transfer-Encoding: chunked is required for this endpoint\n',
                       version=version)
            return None, None, None, None
        if path not in ('/tunnel', '/shell'):
            _http_send(sock, 404, 'Not Found', b'unknown tunnel path\n', version=version)
            return None, None, None, None
        transfer_tokens = [item.strip() for item in
                           headers.get('transfer-encoding', '').lower().split(',')
                           if item.strip()]
        if (not transfer_tokens or transfer_tokens[-1] != 'chunked'
                or any(item not in ('identity', 'chunked')
                       for item in transfer_tokens[:-1])):
            _http_send(sock, 411, 'Length Required',
                       b'Transfer-Encoding: chunked is required\n', version=version)
            return None, None, None, None
        encoding = headers.get('content-encoding', '').strip().lower()
        if encoding not in ('', 'identity'):
            _http_send(sock, 415, 'Unsupported Media Type',
                       b'a compressed request body cannot carry a tunnel\n',
                       version=version)
            return None, None, None, None
        _http_send_tunnel_ok(sock, version=version)
        return 'tunnel', path, HttpTunnel(sock, extra), headers

    except (OSError, ValueError) as e:
        try:
            _http_send(sock, 400, 'Bad Request', ('{}\n'.format(e)).encode('utf-8'))
        except OSError:
            pass
        return None, None, None, None


class HttpTunnel(object):
    """A socket-shaped, full-duplex adapter over one HTTP/1.1 exchange.

A reader thread parses HTTP chunks from the raw connection and forwards
decoded bytes to one end of a socketpair.  The public object is the other
end, so select(), recv(), send(), sendall(), shutdown() and the usual
socket options keep working unchanged.  A chunk is written atomically
(under a lock), keeping multiple sender threads from interleaving HTTP
framing.
"""

    def __init__(self, raw, initial=b'', name='http-tunnel'):
        self.raw = raw
        self.name = name
        self._in, self._out = socket.socketpair()
        self._in.settimeout(None)
        # See the client copy: a timeout here only makes close() able to stop
        # a pump whose application side has stopped reading.
        self._out.settimeout(1.0)
        try:
            for sock in (self._in, self._out):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER)
        except OSError:
            pass
        self._buf = bytearray(initial)
        self._send_lock = threading.Lock()
        self._closed = False
        self._resources_closed = False
        self._write_closed = False
        self._last_rx = time.monotonic()
        self._next_ping = self._last_rx + CMON_HTTP_PING
        # A short recv timeout is what lets an idle tunnel send heartbeats and
        # notice a dead proxy.  It is not an application timeout: _raw_read()
        # loops on socket.timeout instead of treating it as EOF.
        try:
            self.raw.settimeout(1.0)
        except (AttributeError, OSError):
            pass
        self._reader = threading.Thread(target=self._pump,
                                        name=name + '-reader', daemon=True)
        self._reader.start()

    # -- socket-shaped public API -----------------------------------------
    def fileno(self):
        return self._in.fileno()

    def __getattr__(self, name):
        return getattr(self._in, name)

    def send(self, data):
        if not data:
            return 0
        with self._send_lock:
            if self._closed or self._write_closed:
                raise OSError('HTTP tunnel is closed')
            try:
                # One write per chunk.  Three separate sends multiplied the
                # syscall count and let a slow proxy see a partial header.
                header = ('{:x}\r\n'.format(len(data))).encode('ascii')
                self._raw_send(b''.join((header, data, b'\r\n')))
            except OSError:
                self._broken()
                raise
        return len(data)

    def sendall(self, data):
        self.send(data)

    def _end_write(self):
        with self._send_lock:
            if self._closed or self._write_closed:
                return
            self._write_closed = True
            try:
                self._raw_send(b'0\r\n\r\n')
            except OSError:
                self._broken()

    def shutdown(self, how):
        if how in (socket.SHUT_WR, socket.SHUT_RDWR):
            self._end_write()
        if how in (socket.SHUT_RD, socket.SHUT_RDWR):
            try:
                self._in.shutdown(socket.SHUT_RD)
            except OSError:
                pass

    def close(self):
        # _broken() marks the stream closed early, but the descriptors still
        # have to be released: a send failure used to leak the raw socket and
        # both socketpair ends on every reconnect.
        self._closed = True
        if self._resources_closed:
            return
        self._resources_closed = True
        try:
            self.raw.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.raw.close()
        except OSError:
            pass
        for sock in (self._in, self._out):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

    def _broken(self):
        self._closed = True
        try:
            self.raw.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    # -- raw HTTP body writer ---------------------------------------------
    def _raw_send(self, data):
        view = memoryview(data)
        while view:
            try:
                sent = self.raw.send(view)
            except (socket.timeout, TimeoutError) as exc:
                # A timed-out frame may already contain part of this data;
                # retrying from the start would duplicate it.  Close instead.
                raise OSError(
                    'HTTP tunnel send timed out; closing the link') from exc
            if sent <= 0:
                raise OSError('HTTP tunnel closed while sending')
            view = view[sent:]

    def _send_heartbeat(self):
        """Send a no-op chunk with a marker extension (see CMON_HTTP_PING)."""
        with self._send_lock:
            if self._closed or self._write_closed:
                return
            try:
                self._raw_send(b'1;cmon-ping\r\n \r\n')
            except OSError:
                self._broken()

    # -- HTTP body reader / socketpair feeder -----------------------------
    def _read_more(self):
        """Read one wire block, sending heartbeats while the link is idle."""
        while True:
            now = time.monotonic()
            if now >= self._next_ping:
                self._next_ping = now + CMON_HTTP_PING
                self._send_heartbeat()
            if now - self._last_rx > CMON_HTTP_DEAD:
                raise OSError('HTTP tunnel peer stopped answering')
            try:
                chunk = self.raw.recv(RECV_CHUNK)
            except (socket.timeout, TimeoutError):
                continue
            if not chunk:
                raise ConnectionError('HTTP tunnel closed')
            self._last_rx = time.monotonic()
            self._buf += chunk
            return

    def _raw_read(self, n):
        while len(self._buf) < n:
            self._read_more()
        data = bytes(self._buf[:n])
        del self._buf[:n]
        return data

    def _read_line(self):
        # find() scans in C and bytes() copies only the line; the consumed
        # prefix is dropped in O(1) by CPython's bytearray, unlike the old
        # partition()+bytearray(rest) pair which copied the whole tail twice.
        while True:
            end = self._buf.find(b'\r\n')
            if end >= 0:
                break
            if len(self._buf) > HTTP_MAX_LINE:
                raise OSError('HTTP chunk line is too large')
            self._read_more()
        if end > HTTP_MAX_LINE:
            raise OSError('HTTP chunk line is too large')
        line = bytes(self._buf[:end])
        del self._buf[:end + 2]
        return line

    def _write_local(self, data):
        """Feed decoded body bytes to the application side of the pair."""
        view = memoryview(data)
        while view:
            try:
                sent = self._out.send(view)
            except (socket.timeout, TimeoutError):
                if self._closed:
                    raise ConnectionError('HTTP tunnel closed')
                continue
            if sent <= 0:
                raise ConnectionError('HTTP tunnel closed')
            view = view[sent:]

    def _pump(self):
        try:
            while not self._closed:
                line = self._read_line()
                if not line:
                    # Empty lines between chunks are not part of RFC 7230,
                    # but tolerating them costs nothing and helps with a
                    # permissive proxy.
                    continue
                size_text, _sep, extensions = line.partition(b';')
                try:
                    size = int(size_text.strip(), 16)
                except ValueError:
                    raise OSError('invalid HTTP chunk size')
                if size < 0 or size > HTTP_MAX_CHUNK:
                    raise OSError('HTTP chunk is too large')
                if size == 0:
                    # Consume optional trailers, then signal EOF on our side.
                    trailer_bytes = 0
                    trailer_count = 0
                    while True:
                        trailer = self._read_line()
                        trailer_bytes += len(trailer) + 2
                        if trailer_bytes > HTTP_MAX_HEADER:
                            raise OSError('HTTP trailers are too large')
                        if not trailer:
                            break
                        trailer_count += 1
                        if trailer_count > 128:
                            raise OSError('too many HTTP trailers')
                    break
                heartbeat = b'cmon-ping' in extensions.lower()
                remaining = size
                while remaining:
                    piece = self._raw_read(min(remaining, 65536))
                    if not piece:
                        raise ConnectionError('HTTP chunk ended early')
                    if not heartbeat:
                        self._write_local(piece)
                    remaining -= len(piece)
                if self._raw_read(2) != b'\r\n':
                    raise OSError('missing HTTP chunk terminator')
        except (OSError, ValueError, ConnectionError):
            pass
        finally:
            try:
                self._out.shutdown(socket.SHUT_WR)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# WebSocket transport
#
# RFC 6455 is intentionally implemented here with the standard library only.
# A WebSocket is an HTTP/1.1 upgrade, so it passes through ngrok, Pinggy and
# ordinary reverse proxies as one long-lived request.  Unlike a streaming POST
# body, it cannot be delayed by a proxy that buffers request bodies.  Binary
# frames carry the unchanged application stream; ping/pong frames keep middle
# boxes and mobile NATs alive without polluting the application protocol.
# ---------------------------------------------------------------------------

WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'


def _ws_apply_mask(data, mask):
    """Byte-wise RFC 6455 XOR using one big-integer operation.

A Python per-byte loop (and even a per-32-bit-word loop) was the limiting
factor for downloads.  int.from_bytes/xor/to_bytes runs in C and keeps the
same bytewise semantics on little- and big-endian hosts.  WebSocket frames
are already split to CMON_WS_MAX_FRAME by send(), so this stays bounded.
"""
    if not data:
        return b''
    if len(mask) != 4:
        raise OSError('invalid WebSocket mask')
    length = len(data)
    pattern = mask * (length // 4) + mask[:length % 4]
    return (int.from_bytes(data, 'big') ^
            int.from_bytes(pattern, 'big')).to_bytes(length, 'big')

def _ws_accept_value(key):
    return base64.b64encode(hashlib.sha1((key + WS_GUID).encode('ascii')).digest()).decode('ascii')


def _ws_server_upgrade(sock, headers, initial=b''):
    """Finish a server-side WebSocket handshake and return the adapter."""
    key = headers.get('sec-websocket-key', '').strip()
    version = headers.get('sec-websocket-version', '').strip()
    if not key or version not in ('13', '8'):
        raise OSError('missing or unsupported Sec-WebSocket key/version')
    try:
        if len(base64.b64decode(key.encode('ascii'), validate=True)) != 16:
            raise ValueError
    except Exception:
        raise OSError('invalid Sec-WebSocket-Key')
    protocols = [p.strip() for p in headers.get('sec-websocket-protocol', '').split(',') if p.strip()]
    selected = CMON_WS_PROTOCOL if CMON_WS_PROTOCOL in protocols else ''
    response = (
        'HTTP/1.1 101 Switching Protocols\r\n'
        'Upgrade: websocket\r\n'
        'Connection: Upgrade\r\n'
        'Sec-WebSocket-Accept: {accept}\r\n'
        '{protocol}'
        'Cache-Control: no-store\r\n'
        '{marker}: {value}\r\n'
        'X-CMon-Version: {ver}\r\n'
        '\r\n'
    ).format(accept=_ws_accept_value(key),
             protocol=('Sec-WebSocket-Protocol: ' + selected + '\r\n') if selected else '',
             marker=CMON_MARKER_HEADER, value=CMON_MARKER_VALUE,
             ver=CMON_VERSION).encode('ascii')
    sock.sendall(response)
    return WebSocketTunnel(sock, server_side=True, initial=initial)


class WebSocketTunnel(object):
    """Socket-shaped duplex adapter over RFC 6455 binary frames.

The application sees only the byte stream.  Frame boundaries, ping/pong,
close and masking are transport details.  A local socketpair lets the
existing controller/client code keep using select(), recv(), sendall(),
shutdown() and socket options without knowing about WebSockets.
"""

    def __init__(self, raw, server_side=False, initial=b'', name='websocket'):
        self.raw = raw
        self.server_side = server_side
        self.name = name
        self._in, self._out = socket.socketpair()
        self._in.settimeout(None)
        self._out.settimeout(1.0)
        try:
            for sock in (self._in, self._out):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER)
        except OSError:
            pass
        self._buf = bytearray(initial)
        self._send_lock = threading.Lock()
        self._closed = False
        self._resources_closed = False
        self._write_closed = False
        self._last_rx = time.monotonic()
        self._next_ping = self._last_rx + CMON_WS_PING
        try:
            self.raw.settimeout(1.0)
        except (AttributeError, OSError):
            pass
        self._reader = threading.Thread(target=self._pump,
                                        name=name + '-reader', daemon=True)
        self._reader.start()

    # -- socket-shaped public API -----------------------------------------
    def fileno(self):
        return self._in.fileno()

    def __getattr__(self, name):
        return getattr(self._in, name)

    def send(self, data):
        if not data:
            return 0
        with self._send_lock:
            if self._closed or self._write_closed:
                raise OSError('WebSocket tunnel is closed')
            try:
                view = memoryview(data)
                while view:
                    piece = view[:CMON_WS_MAX_FRAME]
                    self._raw_send(self._frame(piece, 0x2))
                    view = view[len(piece):]
            except OSError:
                self._broken()
                raise
        return len(data)

    def sendall(self, data):
        self.send(data)

    def _frame(self, payload, opcode):
        payload = bytes(payload)
        length = len(payload)
        if length > MAX_MSG:
            raise OSError('WebSocket frame is too large')
        first = 0x80 | (opcode & 0x0f)      # FIN + opcode
        mask_bit = 0x00 if self.server_side else 0x80
        if length < 126:
            header = struct.pack('!BB', first, mask_bit | length)
        elif length < 65536:
            header = struct.pack('!BBH', first, mask_bit | 126, length)
        else:
            header = struct.pack('!BBQ', first, mask_bit | 127, length)
        if self.server_side:
            return header + payload
        mask = os.urandom(4)
        return header + mask + _ws_apply_mask(payload, mask)

    def _end_write(self):
        with self._send_lock:
            if self._closed or self._write_closed:
                return
            self._write_closed = True
            try:
                self._raw_send(self._frame(b'', 0x8))
            except OSError:
                self._broken()

    def shutdown(self, how):
        if how in (socket.SHUT_WR, socket.SHUT_RDWR):
            self._end_write()
        if how in (socket.SHUT_RD, socket.SHUT_RDWR):
            try:
                self._in.shutdown(socket.SHUT_RD)
            except OSError:
                pass

    def close(self):
        self._closed = True
        self._end_write()
        if self._resources_closed:
            return
        self._resources_closed = True
        try:
            self.raw.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.raw.close()
        except OSError:
            pass
        for sock in (self._in, self._out):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

    def _broken(self):
        self._closed = True
        try:
            self.raw.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    # -- raw socket writer / reader ---------------------------------------
    def _raw_send(self, data):
        view = memoryview(data)
        while view:
            try:
                sent = self.raw.send(view)
            except (socket.timeout, TimeoutError) as exc:
                raise OSError(
                    'WebSocket send timed out; closing the link') from exc
            if sent <= 0:
                raise OSError('WebSocket closed while sending')
            view = view[sent:]

    def _send_control(self, opcode, payload=b''):
        with self._send_lock:
            if self._closed:
                return
            try:
                self._raw_send(self._frame(payload, opcode))
            except OSError:
                self._broken()

    def _raw_read(self, n):
        while len(self._buf) < n:
            if self._closed:
                raise ConnectionError('WebSocket tunnel closed')
            now = time.monotonic()
            if now >= self._next_ping:
                self._next_ping = now + CMON_WS_PING
                self._send_control(0x9, b'cmon')
            if now - self._last_rx > CMON_WS_DEAD:
                raise OSError('WebSocket peer stopped answering')
            try:
                chunk = self.raw.recv(RECV_CHUNK)
            except (socket.timeout, TimeoutError):
                continue
            if not chunk:
                raise ConnectionError('WebSocket tunnel closed')
            self._buf += chunk
            self._last_rx = time.monotonic()
        data = bytes(self._buf[:n])
        del self._buf[:n]
        return data

    def _write_local(self, data):
        view = memoryview(data)
        while view:
            try:
                sent = self._out.send(view)
            except (socket.timeout, TimeoutError):
                if self._closed:
                    raise ConnectionError('WebSocket tunnel closed')
                continue
            if sent <= 0:
                raise ConnectionError('WebSocket tunnel closed')
            view = view[sent:]

    def _read_frame(self):
        first, second = struct.unpack('!BB', self._raw_read(2))
        fin = bool(first & 0x80)
        opcode = first & 0x0f
        masked = bool(second & 0x80)
        length = second & 0x7f
        if length == 126:
            length = struct.unpack('!H', self._raw_read(2))[0]
        elif length == 127:
            length = struct.unpack('!Q', self._raw_read(8))[0]
        if length > MAX_MSG:
            raise OSError('WebSocket peer sent an oversized frame')
        mask = self._raw_read(4) if masked else b''
        payload = self._raw_read(length) if length else b''
        if masked:
            payload = _ws_apply_mask(payload, mask)
        self._last_rx = time.monotonic()
        return fin, opcode, payload

    def _pump(self):
        try:
            while not self._closed:
                fin, opcode, payload = self._read_frame()
                if opcode == 0x8:              # close
                    self._send_control(0x8, payload[:125])
                    break
                if opcode == 0x9:              # ping
                    self._send_control(0xa, payload[:125])
                    continue
                if opcode == 0xa:              # pong
                    continue
                if opcode in (0x0, 0x1, 0x2):
                    if payload:
                        self._write_local(payload)
                    if fin:
                        continue
                    continue
                # Reserved control/data opcodes are ignored; the connection
                # can continue because our stream framing does not depend on
                # message boundaries.
        except (OSError, ValueError, ConnectionError, struct.error):
            pass
        finally:
            try:
                self._out.shutdown(socket.SHUT_WR)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# HTTPS certificate handling.  A self-signed certificate is generated once if
# OpenSSL is available; explicit PEM files can be supplied with
# CONTROLLER_TLS_CERT / CONTROLLER_TLS_KEY (or CONTROLLER_TLS_DIR).
# ---------------------------------------------------------------------------

def _tls_paths():
    base = (os.environ.get('CONTROLLER_TLS_DIR')
            or os.path.join(os.path.expanduser('~'), '.controller-tls'))
    cert = os.environ.get('CONTROLLER_TLS_CERT') or os.path.join(base, 'cert.pem')
    key = os.environ.get('CONTROLLER_TLS_KEY') or os.path.join(base, 'key.pem')
    return os.path.abspath(cert), os.path.abspath(key)


def _make_self_signed_cryptography(cert, key, ips, dns_names=None):
    """Optional pure-Python certificate generation for machines without the
openssl executable (notably a default Windows Python install).

Returns True when it generated the pair, False when `cryptography` is not
installed.  The same SANs as the OpenSSL path are used, so a client can
verify the certificate with CONTROLLER_TLS_VERIFY=1 and the generated cert
as its CA bundle."""
    try:
        import datetime
        import ipaddress
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    except ImportError:
        return False

    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    key_obj = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, 'controller'),
    ])
    san = [x509.DNSName(value) for value in (dns_names or ['localhost'])]
    for value in ips or ['127.0.0.1']:
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(value)))
        except ValueError:
            continue
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key_obj.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False,
                          key_encipherment=True, data_encipherment=False,
                          key_agreement=False, key_cert_sign=False,
                          crl_sign=False, encipher_only=False,
                          decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                       critical=False)
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
    )
    cert_obj = builder.sign(key_obj, hashes.SHA256())
    cert_pem = cert_obj.public_bytes(serialization.Encoding.PEM)
    key_pem = key_obj.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption())
    with open(cert, 'wb') as f:
        f.write(cert_pem)
    with open(key, 'wb') as f:
        f.write(key_pem)
    try:
        os.chmod(key, 0o600)
    except OSError:
        pass
    try:
        os.chmod(cert, 0o644)
    except OSError:
        pass
    return True


def _make_self_signed(cert, key):
    """Generate a self-signed certificate with openssl, falling back to the
optional `cryptography` module when the openssl executable is absent.

OpenSSL 1.0+ accepts the configuration form used here.  The fallback makes
the one-line HTTPS switch usable on a stock Windows Python install too;
neither path requires a third-party package in the normal server case."""
    for path in (cert, key):
        base = os.path.dirname(path)
        try:
            os.makedirs(base, mode=0o700, exist_ok=True)
        except OSError as e:
            raise OSError('cannot create TLS directory {}: {}'.format(base, e))

    ips = []
    for value in ['127.0.0.1'] + local_ipv4_addresses():
        value = str(value)
        if value and value not in ips:
            ips.append(value)
    ips = ips or ['127.0.0.1']
    dns_names = []
    for value in ('localhost', socket.gethostname(), socket.getfqdn()):
        value = str(value or '').strip()
        if value and value not in dns_names:
            dns_names.append(value)

    openssl = shutil.which('openssl')
    if not openssl:
        if _make_self_signed_cryptography(cert, key, ips, dns_names):
            return
        raise OSError(
            'HTTPS needs a certificate, but openssl was not found and the '
            'Python cryptography module is not installed. Install OpenSSL, '
            'install cryptography (pip install cryptography), or set '
            'CONTROLLER_TLS_CERT and CONTROLLER_TLS_KEY to PEM files (for '
            'example from an internal CA).')
    alt = ['DNS.{} = {}'.format(index, value)
           for index, value in enumerate(dns_names or ['localhost'], 1)]
    for index, value in enumerate(ips, 1):
        alt.append('IP.{} = {}'.format(index, value))
    config = (
        '[req]\n'
        'prompt = no\n'
        'distinguished_name = distinguished_name\n'
        'x509_extensions = v3_req\n'
        '[distinguished_name]\n'
        'CN = controller\n'
        '[v3_req]\n'
        'basicConstraints = CA:FALSE\n'
        'keyUsage = digitalSignature,keyEncipherment\n'
        'extendedKeyUsage = serverAuth\n'
        'subjectAltName = @alt_names\n'
        '[alt_names]\n'
        + '\n'.join(alt) + '\n'
    )
    cfg_fd, cfg_path = tempfile.mkstemp(prefix='controller-tls-', suffix='.cnf')
    try:
        with os.fdopen(cfg_fd, 'w') as f:
            f.write(config)
        cmd = [openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-sha256',
               '-days', '3650', '-nodes', '-keyout', key, '-out', cert,
               '-config', cfg_path]
        try:
            result = subprocess.run(cmd, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=45)
        except (OSError, subprocess.SubprocessError) as e:
            raise OSError('could not run openssl: {}'.format(e))
        if result.returncode != 0:
            detail = result.stderr.decode('utf-8', 'replace').strip()
            raise OSError('openssl could not create the HTTPS certificate: {}'
                          .format(detail[-400:] or 'unknown error'))
    except OSError:
        # OpenSSL may be present but broken/minimal (some Windows packages).
        # Use the optional Python implementation as a second chance.
        if _make_self_signed_cryptography(cert, key, ips, dns_names):
            return
        raise
    finally:
        try:
            os.remove(cfg_path)
        except OSError:
            pass
    try:
        os.chmod(key, 0o600)
    except OSError:
        pass
    try:
        os.chmod(cert, 0o644)
    except OSError:
        pass


def _server_tls_context():
    """Load (or create) the HTTPS server certificate and return a context."""
    cert, key = _tls_paths()
    if not (os.path.isfile(cert) and os.path.isfile(key)):
        _make_self_signed(cert, key)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    except AttributeError:
        pass
    # Set the same safe modern defaults on every platform, and keep the
    # negotiated version dynamic (TLS 1.2 and 1.3 are both accepted).
    try:
        context.options |= ssl.OP_NO_COMPRESSION
    except AttributeError:
        pass
    try:
        context.load_cert_chain(cert, key)
    except (OSError, ssl.SSLError) as e:
        raise OSError('cannot load HTTPS certificate {} / {}: {}'
                      .format(cert, key, e))
    try:
        context.set_alpn_protocols(['http/1.1'])
    except (AttributeError, NotImplementedError):
        pass
    return context, cert, key


def _sanitize_env(env):
    """Never trust the JSON a client sent. Non-string scalars become strings
and 'helpers' must be a dict of flags, so a malformed hello cannot crash a
printer or the accept thread (it used to: one bad field disabled all
future connections)."""
    if not isinstance(env, dict):
        return {}
    clean = {}
    for key in ('os', 'distro', 'distro_name', 'session', 'desktop', 'python'):
        value = env.get(key)
        clean[key] = value if isinstance(value, str) else ('' if value is None else str(value))
    helpers = env.get('helpers')
    clean['helpers'] = ({str(k): bool(v) for k, v in helpers.items()}
                        if isinstance(helpers, dict) else {})
    return clean


def split_args(line):
    """Split a command line into arguments: quotes group words together.

Backslashes are kept as-is, so Windows paths (C:\\Users\\boss\\my shot.png)
survive when quoted, and a single quote only groups when it starts an
argument, so names like O'Brien still work unquoted."""
    args, current, quote, has = [], '', None, False
    for ch in line:
        if quote:
            if ch == quote:
                quote = None
            else:
                current += ch
                has = True
        elif ch == '"' or (ch == "'" and not current and not has):
            quote = ch
            has = True
        elif ch.isspace():
            if current or has:
                args.append(current)
                current, has = '', False
        else:
            current += ch
            has = True
    if current or has:
        args.append(current)
    return args


CLIENT_ENV = {}          # environment report of the active client (hello)

# Sessions: every connected client is a numbered session. All of them stay
# connected; commands are sent to the active one and 'connect session N'
# switches. This is controller-side only - the client, the protocol, the
# request ids and the command hot paths are untouched, so nothing gets slower.
SESSIONS = {}            # number -> ClientLink (live sessions)
INSTANCE_LINKS = {}      # client instance id -> its current ClientLink
INSTANCE_NUMBERS = {}    # instance id -> (last session number, last seen)
INSTANCE_NUMBER_LIMIT = 512
SESSIONS_COND = threading.Condition()
CURRENT_LINK = [None]    # the session commands are sent to (None = no client)
TRANSFER_SERIAL = itertools.count(1)   # stable numbers shown by 'cancel'
SESSION_COUNTER = [0]    # monotonic session numbers; a resume keeps its number
STOPPING = False         # the controller is exiting: no disconnect notices
KEEPALIVE_IDLE = 5       # notice a powered-off client/VM in ~15 seconds
KEEPALIVE_INTERVAL = 3
KEEPALIVE_COUNT = 3

CAPTURE_HELPERS = {
'pillow': 'Pillow',
'pyautogui': 'pyautogui',
'grim': 'grim',
'spectacle': 'spectacle',
'gnome_dbus': 'gnome-shell (built-in)',
'gnome_screenshot': 'gnome-screenshot',
'imagemagick': 'ImageMagick',
'scrot': 'scrot',
'maim': 'maim',
'screencapture': 'screencapture (macOS)',
'screencap': 'screencap (Android, root)',
}

# Install package name per helper and package-manager family
CAPTURE_PACKAGES = {
'pacman': {'pillow': 'python-pillow', 'grim': 'grim', 'spectacle': 'spectacle',
               'gnome_screenshot': 'gnome-screenshot', 'imagemagick': 'imagemagick'},
# Debian 13 / Ubuntu 26.04 renamed the KDE tool package to kde-spectacle.
'apt': {'pillow': 'python3-pil', 'grim': 'grim', 'spectacle': 'kde-spectacle',
            'gnome_screenshot': 'gnome-screenshot', 'imagemagick': 'imagemagick'},
'dnf': {'pillow': 'python3-pillow', 'grim': 'grim', 'spectacle': 'spectacle',
            'gnome_screenshot': 'gnome-screenshot', 'imagemagick': 'ImageMagick'},
'zypper': {'pillow': 'python3-Pillow', 'grim': 'grim', 'spectacle': 'spectacle',
               'gnome_screenshot': 'gnome-screenshot', 'imagemagick': 'ImageMagick'},
}

PM_COMMAND = {
'pacman': 'sudo pacman -S {}',
'apt': 'sudo apt install {}',
'dnf': 'sudo dnf install {}',
'zypper': 'sudo zypper install {}',
}

# distro ID (from the client's /etc/os-release) -> package-manager family
DISTRO_FAMILY = {
'arch': 'pacman', 'omarchy': 'pacman', 'manjaro': 'pacman', 'endeavouros': 'pacman',
'garuda': 'pacman', 'cachyos': 'pacman', 'artix': 'pacman',
'ubuntu': 'apt', 'debian': 'apt', 'kali': 'apt', 'linuxmint': 'apt', 'lmde': 'apt',
'pop': 'apt', 'zorin': 'apt', 'elementary': 'apt', 'raspbian': 'apt', 'devuan': 'apt',
'fedora': 'dnf', 'nobara': 'dnf', 'rhel': 'dnf', 'centos': 'dnf', 'rocky': 'dnf',
'almalinux': 'dnf', 'ol': 'dnf',
'opensuse-leap': 'zypper', 'opensuse-tumbleweed': 'zypper', 'opensuse': 'zypper',
'sles': 'zypper',
}


def capture_ok(env):
    """Best guess whether screen capture can work on the client right now."""
    if not env:
        return True            # unknown (older client) - do not warn
    os_name = (env.get('os') or '').lower()
    if os_name in ('ios', 'android'):
        # Stock iOS cannot capture at all; Android needs root. print_client_env
        # explains both in one line instead of a repeated warning block.
        return True
    if os_name == 'linux' and (env.get('session') or '') == 'none':
        return False
    helpers = env.get('helpers') or {}
    if any(helpers.get(k) for k in ('pillow', 'pyautogui', 'grim', 'spectacle',
                                    'gnome_screenshot', 'imagemagick', 'scrot',
                                    'maim', 'screencapture')):
        return True
    return 'gnome' in (env.get('desktop') or '').lower() and bool(helpers.get('gnome_dbus'))


def fix_capture_lines(env, category=None):
    """'How to fix screen capture on the client' lines, tailored to its OS,
distro, session and the helpers it is missing."""
    env = env or {}
    os_name = (env.get('os') or '').lower()
    distro = (env.get('distro') or '').lower()
    name = env.get('distro_name') or 'the client'
    session = env.get('session') or ''
    desktop = (env.get('desktop') or '').lower()
    helpers = env.get('helpers') or {}
    lines = []

    if os_name == 'macos':
        lines.append("macOS screen capture needs Pillow and Screen & System Audio")
        lines.append("Recording permission (called Screen Recording on older macOS).")
        lines.append("On the client:  python3 -m pip install --break-system-packages --user pillow")
        lines.append("Then open System Settings > Privacy & Security > Screen & System")
        lines.append("Audio Recording, enable your terminal app (and Python, if it")
        lines.append("runs as a LaunchAgent), and quit/reopen it.")
        if session == 'ssh':
            lines.append("This client runs over SSH: macOS only captures the logged-in")
            lines.append("desktop, so start it from Terminal on the Mac (or persist it).")
        lines.append("Fallback tool:  /usr/sbin/screencapture -x -m -t jpg <file>")
        return lines

    if os_name == 'ios':
        lines.append("Stock iOS/iPadOS cannot capture the screen from a Python app,")
        lines.append("and an app is suspended about 30 seconds after backgrounding.")
        lines.append("Only a jailbroken device with a full Python + screencapture works.")
        lines.append("On stock iOS use the device's screenshot buttons. To watch a share,")
        lines.append("run controller.py --viewer-lan and open the LAN URL in Safari.")
        return lines

    if os_name == 'android':
        lines.append("Android 9+ blocks screen capture for normal apps (READ_FRAME_BUFFER")
        lines.append("is a system permission). Capture works only with root:")
        lines.append("  - root with Magisk/KernelSU, then allow Termux's su request")
        lines.append("  - install Pillow for JPEG conversion:  pkg install python-pillow")
        lines.append("Without root, use the phone's screenshot buttons or adb screencap.")
        return lines

    if os_name == 'windows':
        lines.append("Screen capture needs Pillow on the Windows client.")
        lines.append("Run on the client:  py -m pip install pillow")
        lines.append("Then run the command again.")
        return lines

    if os_name and os_name != 'linux':
        lines.append("Install Pillow on the client (pip install pillow), then retry.")
        return lines

    if session == 'none':
        lines.append("This is a headless session (DISPLAY / WAYLAND_DISPLAY are not")
        lines.append("set) - normal on Ubuntu Server, RHEL Server and SSH-only boxes.")
        lines.append("Screenshots and screen sharing need a real desktop; commands,")
        lines.append("upload/download and the interactive shell work normally.")
        return lines

    wanted = ['pillow']
    if session == 'wayland':
        if 'kde' in desktop or 'plasma' in desktop:
            wanted.append('spectacle')
        elif 'gnome' in desktop:
            pass          # GNOME 49+ allows only the portal - see the tip below
        else:
            wanted.append('grim')          # Hyprland, Sway, ...
    else:
        wanted.append('imagemagick')
    missing = [k for k in wanted if not helpers.get(k)]

    if category == 'all_failed':
        lines.append("Every capture method on the client failed (see the attempts above).")
    elif missing:
        lines.append("Screen capture dependencies are missing on the client ({}).".format(name))
    else:
        lines.append("Screen capture is failing on the client ({}) - see the attempts above.".format(name))

    if missing:
        family = DISTRO_FAMILY.get(distro)
        table = CAPTURE_PACKAGES.get(family, {})
        pkgs = [table[k] for k in missing if k in table]
        if family == 'dnf' and distro in ('rhel', 'centos', 'rocky', 'almalinux', 'ol'):
            # Stock RHEL does not carry an epel-release package until EPEL is
            # enabled; point at the official release RPM instead.
            lines.append("RHEL: Pillow, ImageMagick and spectacle are in EPEL. Enable it")
            lines.append("with the epel-release RPM from dl.fedoraproject.org, then rerun.")
        if pkgs and family in PM_COMMAND:
            lines.append("To fix, on the client:  {}".format(PM_COMMAND[family].format(' '.join(pkgs))))
        if 'pillow' in missing:
            lines.append("(without sudo:  python3 -m pip install --break-system-packages pillow)")

    if session == 'wayland':
        if 'kde' in desktop or 'plasma' in desktop:
            lines.append("Tip: KDE captures via spectacle (it ships with Plasma).")
        elif 'gnome' in desktop:
            lines.append("Tip: GNOME 49+ captures only through the desktop portal:")
            lines.append("install python3-gi (Debian/Ubuntu) or python3-gobject (Fedora/RHEL).")
            lines.append("The first capture may ask once: 'Allow screenshots?'")
        else:
            lines.append("Tip: on Wayland, Hyprland/Sway need grim; KDE and GNOME have their own tools.")
    else:
        lines.append("Tip: on X11, Pillow alone is enough (scrot or ImageMagick also work).")

    lines.append("After installing, run the command again - no client restart needed.")
    return lines


def print_capture_fix(diag, out=None):
    """Show what the client tried, plus how to fix it."""
    out = out or sys.stdout
    env = _sanitize_env(diag.get('env') or CLIENT_ENV or {})
    print("[!] Screen capture failed on the client. What was tried:", file=out)
    for attempt in diag.get('attempts') or []:
        print("      - {}".format(attempt), file=out)
    for line in fix_capture_lines(env, diag.get('category')):
        print("    " + line, file=out)


def print_client_error(msg, out=None):
    """One error line, plus the fix block when it was screen capture."""
    out = out or sys.stdout
    data = msg.get('data', '')
    if not isinstance(data, str):
        data = str(data)
    print("[!] Client error: {}".format(data), file=out)
    diag = msg.get('diag') or {}
    if not isinstance(diag, dict):
        diag = {}
    if diag.get('kind') == 'capture':
        print_capture_fix(diag, out)


def relevant_helpers(env):
    """Which capture helpers matter for this client's session and desktop
(so the connect banner does not list tools that are irrelevant, like
grim on a GNOME box)."""
    os_name = (env.get('os') or '').lower()
    session = env.get('session') or ''
    desktop = (env.get('desktop') or '').lower()
    if os_name == 'macos':
        return ['pillow', 'screencapture', 'pyautogui']
    if os_name == 'ios':
        return ['pillow', 'screencapture']
    if os_name == 'android':
        return ['pillow', 'screencap']
    keys = ['pillow', 'pyautogui']
    if session == 'wayland':
        if 'kde' in desktop or 'plasma' in desktop:
            keys.append('spectacle')
        elif 'gnome' in desktop:
            pass          # GNOME 49+ captures only through the portal (PyGObject)
        else:
            keys.append('grim')            # Hyprland, Sway, ...
    elif session == 'x11':
        keys += ['imagemagick', 'scrot', 'maim']
    return keys


def print_client_env(env, out=None):
    """Show what the client reported on connect, warning early when screen
capture is missing dependencies."""
    out = out or sys.stdout
    if not env:
        return
    name = env.get('distro_name') or env.get('os') or 'unknown'
    session = env.get('session') or '?'
    desktop = env.get('desktop') or ''
    label = session
    if session == 'wayland' and desktop:
        label = 'wayland [{}]'.format(desktop)
    print("[+] Client environment: {} ({})".format(name, env.get('distro') or '?'), file=out)
    print("    Session: {} | Python {}".format(label, env.get('python') or '?'), file=out)
    helpers = env.get('helpers') or {}
    relevant = relevant_helpers(env)
    have = [pretty for key, pretty in CAPTURE_HELPERS.items() if helpers.get(key)]
    missing = [pretty for key, pretty in CAPTURE_HELPERS.items()
               if key in relevant and not helpers.get(key)]
    print("    Capture helpers: {} | missing: {}".format(
        ', '.join(have) if have else 'none',
        ', '.join(missing) if missing else 'none'), file=out)
    os_name = (env.get('os') or '').lower()
    if os_name == 'android':
        print("    Note: screen capture needs root on Android; shell, commands and", file=out)
        print("          files work without it. Android 17+ needs Nearby devices access.", file=out)
    elif os_name == 'ios':
        print("    Note: stock iOS cannot run a background shell or capture the screen;", file=out)
        print("          a jailbreak is required. The live viewer works in Safari.", file=out)
    elif os_name == 'macos' and session == 'ssh':
        print("    Note: screenshots need the logged-in desktop session, not SSH.", file=out)
    elif os_name == 'linux' and session == 'none':
        print("    Note: headless server session - commands, files and the shell work;", file=out)
        print("          there is no screen to capture or share.", file=out)
    if not capture_ok(env) and session != 'none':
        print("[!] Heads-up: screen capture is not ready on this client:", file=out)
        for line in fix_capture_lines(env, None):
            print("    " + line, file=out)


def _ingest_hello(msg, link=None):
    """Store and show the environment report a client sends on connect (and
again if an older client sends it late). It belongs to that session, not
to whichever session happens to be active."""
    global CLIENT_ENV
    env = _sanitize_env(msg.get('env') or {})
    try:
        env_text = _capture_text(print_client_env, env)
    except Exception as e:
        env_text = "[!] Bad environment report from the client: {}".format(e)
    if link is not None:
        link.env = env
        if CURRENT_LINK[0] is link:
            CLIENT_ENV = env
        link.say(env_text)
        return
    CLIENT_ENV = env
    _async_print(env_text)


def read_hello(conn, timeout=1.5, require=False):
    """Read the hello a fresh client sends right after connecting and return
its environment report ({} when an older client sends none).  New
transports use a longer budget and require the hello: this is also the
proof that a tunnel really forwards the request body in both directions.
The 10 s read budget is for the whole message: a peer sending one byte
every few seconds used to hold the only accept thread for minutes."""
    if _socket_pending(conn) <= 0:
        try:
            readable, _, _ = select.select([conn], [], [], timeout)
        except OSError:
            return (None if require else {}), {}
        if conn not in readable:
            return (None if require else {}), {}
    try:
        msg = recv_msg(conn, deadline=time.time() + max(10, timeout))
    except OSError:
        msg = None
    finally:
        try:
            conn.settimeout(None)
        except OSError:
            pass
    if isinstance(msg, dict) and msg.get('type') == 'hello':
        instance = msg.get('instance')
        if not isinstance(instance, str):
            instance = ''
        instance = instance.strip()
        if (len(instance) > 128
                or any(not (ch.isalnum() or ch in '_.-') for ch in instance)):
            instance = ''          # ignore hostile/unusable ids
        features = {'frame_ack': bool(msg.get('frame_ack')),
                    'instance': instance}
        return _sanitize_env(msg.get('env') or {}), features
    return (None if require else {}), {}


def _show_output(text, out=None):
    """Print a command's output.

A really large blob (a flood, a big 'cat', a 20 MB build log, ...) is
printed as its first and last part and saved in full to a file. Blasting
megabytes at a terminal is slow on every OS/window manager - that was
making the controller look like a slow receiver."""
    out = out or sys.stdout
    if len(text) <= OUTPUT_PRINT_LIMIT:
        print("[+] Received output: {}".format(text), file=out)
        return
    saved = None
    try:
        # mkstemp: two large outputs in the same second used to overwrite each
        # other (timestamp-only name).
        fd, name = tempfile.mkstemp(prefix='controller_output_',
                                    suffix='.txt', dir=tempfile.gettempdir())
        with os.fdopen(fd, 'w', encoding='utf-8',
                       errors='backslashreplace') as f:
            f.write(text)
        saved = os.path.abspath(name)
    except (OSError, UnicodeError):
        saved = None
    head = text[:OUTPUT_PRINT_PART]
    tail = text[-OUTPUT_PRINT_PART:]
    print("[+] Received output: {} bytes - showing the first and last part".format(len(text)), file=out)
    print(head, file=out)
    print("... [{} bytes omitted] ...".format(len(text) - len(head) - len(tail)), file=out)
    print(tail, file=out)
    if saved:
        print("[+] Full output saved: {}".format(saved), file=out)


def _next_free_path(path):
    """First unused variant of path: path, path_2, path_3, ...

    Screenshots used to reuse one second-resolution name, so a second shot
    within the same second silently overwrote the first one.  Explicit user
    names are never rewritten by this helper - the caller decides."""
    if not os.path.exists(path):
        return path
    stem, ext = os.path.splitext(path)
    for index in range(2, 10000):
        candidate = '{}_{}{}'.format(stem, index, ext)
        if not os.path.exists(candidate):
            return candidate
    return path


def show_reply(reply, save_as=None, out=None):
    """Print one client reply (the display half of an answer)."""
    out = out or sys.stdout
    rtype = reply.get('type')
    if rtype == 'output':
        data = reply.get('data', '')
        if not isinstance(data, str):
            data = str(data)
        _show_output(data, out)
    elif rtype == 'error':
        print_client_error(reply, out)
    elif rtype == 'file':
        if save_as:
            name = os.path.expanduser(save_as)
        else:
            # The client picks this name: never let it write outside the
            # current directory (absolute paths, "..", backslashes).
            name = os.path.basename(str(reply.get('name') or '').replace('\\', '/'))
            name = name.replace('\x00', '_')
            if name in ('', '.', '..'):
                name = 'downloaded.bin'
            if os.name == 'nt':
                # A hostile client must not choose CON/NUL or an NTFS stream.
                stem = name.split('.', 1)[0].rstrip(' .').upper()
                reserved = {'CON', 'PRN', 'AUX', 'NUL'} \
                    | {'COM{}'.format(i) for i in range(1, 10)} \
                    | {'LPT{}'.format(i) for i in range(1, 10)}
                if stem in reserved or ':' in name:
                    name = '_' + name.replace(':', '_')
                name = name.rstrip(' .') or 'downloaded.bin'
        try:
            data = base64.b64decode(reply.get('data', ''))
            with open(name, 'wb') as f:
                f.write(data)
            print("[+] File saved: {} ({} bytes)".format(os.path.abspath(name), len(data)), file=out)
        except Exception as e:
            print("[!] Could not save file: {}".format(e), file=out)
    elif rtype == 'image':
        # Default screenshots land next to controller.py (the current working
        # directory), never overwrite each other, and still honour an explicit
        # "screenshot <name>" argument unchanged.
        name = save_as or _next_free_path(
            time.strftime('screenshot_%Y%m%d_%H%M%S.jpg'))
        try:
            data = base64.b64decode(reply.get('data', ''))
            with open(name, 'wb') as f:
                f.write(data)
            path = os.path.abspath(name)
            print("[+] Screenshot saved: {} ({} bytes)".format(path, len(data)), file=out)
            if not os.environ.get('SCREEN_NO_BROWSER') and desktop_available():
                open_default_app(path)
        except Exception as e:
            print("[!] Could not save the screenshot: {}".format(e), file=out)
    else:
        print("[?] Unknown reply: {}".format(reply), file=out)


# ---------------------------------------------------------------------------
# Messages that arrive on their own (answers to background operations, notices
# from the reader thread) must not be printed in the middle of the prompt: GNU
# readline redraws the line on every keypress and would wipe them out. They are
# queued instead and flushed as soon as the screen belongs to the terminal
# again - before/after the prompt, and whenever a foreground operation ends.
# ---------------------------------------------------------------------------

ASYNC_LOCK = threading.Lock()
ASYNC_QUEUE = []
PROMPT_ACTIVE = False           # read_command_line() is showing the prompt
SHELL_ACTIVE = False            # an interactive shell session owns the terminal
_BELLED = False                 # already rang for the queued messages


def _capture_text(func, *args):
    """Run a display function and return the text it would have printed."""
    buf = io.StringIO()
    func(*args, out=buf)
    return buf.getvalue().rstrip('\n')


def _harden_console():
    """Make stdout/stderr able to print anything a client sends.

JSON strings may contain lone surrogates and a terminal may be ASCII;
without this, printing such a filename/reply raised UnicodeEncodeError,
which killed a session (or the whole controller). backslashreplace shows
the character as an escape instead of losing the rest of the line."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors='backslashreplace')
        except (AttributeError, OSError, ValueError):
            pass


def _quiet_write(text):
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Live transfer dashboard.  Uploads and downloads run in the background, so
# the prompt comes back immediately.  On a terminal the numbered rows are
# redrawn above the prompt (with an animated progress bar); on a pipe they
# are printed as a snapshot every few seconds.  The controller is the only
# side that displays or controls them.
# ---------------------------------------------------------------------------
try:
    import readline as _readline
except ImportError:                     # Windows without pyreadline
    _readline = None

LIVE_LOCK = threading.RLock()
LIVE_LINES = 0
LIVE_TICK = 0
LIVE_MENU_ACTIVE = False
LIVE_WANTED = False
LIVE_THREAD = None
LIVE_PROMPT = 'controller> '
LIVE_LAST_PLAIN = 0.0


def _live_tty():
    try:
        return bool(sys.stdout.isatty()) and os.environ.get('TERM') != 'dumb'
    except Exception:
        return False


def _safe_console_text(text):
    """Keep a filename from breaking the dashboard/prompt layout."""
    return ''.join(ch if ch >= ' ' and ch != '\x7f' else ' '
                   for ch in str(text or ''))


def _display_width(text):
    total = 0
    for ch in str(text):
        if unicodedata.combining(ch):
            continue
        total += 2 if unicodedata.east_asian_width(ch) in ('W', 'F') else 1
    return total


def _clip_display(text, width):
    """Clip text to terminal columns without splitting a wide character."""
    out = []
    used = 0
    for ch in str(text):
        ch_width = 0 if unicodedata.combining(ch) else (
            2 if unicodedata.east_asian_width(ch) in ('W', 'F') else 1)
        if used + ch_width > width:
            break
        out.append(ch)
        used += ch_width
    return ''.join(out)


def _live_short(text, width=30):
    text = _safe_console_text(text)
    if _display_width(text) <= width:
        return text
    limit = max(1, width - 2)
    out = []
    used = 0
    for ch in text:
        ch_width = 0 if unicodedata.combining(ch) else (
            2 if unicodedata.east_asian_width(ch) in ('W', 'F') else 1)
        if used + ch_width > limit:
            break
        out.append(ch)
        used += ch_width
    return ''.join(out) + '..'


def _live_row(op, width=None):
    if width is None:
        try:
            width = max(40, shutil.get_terminal_size((100, 24)).columns - 1)
        except Exception:
            width = 99
    direction = 'DOWNLOAD' if op.kind == 'download' else 'UPLOAD'
    kind = op.transfer_kind or 'pending'
    name = op.transfer_name or op.label
    if op.transfer_files and op.transfer_files > 1:
        name = '{} ({}f)'.format(name, op.transfer_files)
    done = _transfer_done_bytes(op)
    total = op.transfer_total
    if total is None:
        percent = 0.0
        amount = '{}/?'.format(_compact_bytes(done))
    elif total <= 0:
        percent = 100.0
        amount = '{}/empty'.format(_compact_bytes(done))
    else:
        percent = min(100.0, 100.0 * done / float(total))
        amount = '{}/{}'.format(_compact_bytes(done), _compact_bytes(total))
    bar_width = 8
    filled = int(bar_width * percent / 100.0)
    bar = '#' * filled + '.' * (bar_width - filled)
    if op.canceled:
        extra = ' canceling'
    elif op.transfer_status in ('scanning', 'starting'):
        extra = ' ' + op.transfer_status
    else:
        extra = ''
    number = op.transfer_serial if op.transfer_serial is not None else '?'
    prefix = '{}) {:<8} {:<6} '.format(number, direction, kind)
    suffix = ' [{}] {:5.1f}% {}{}'.format(bar, percent, amount, extra)
    indent = '    '
    # Use terminal columns, not Python characters: a wide CJK filename must
    # not make the row wrap on a narrow terminal.
    fixed = (_display_width(indent) + _display_width(prefix)
             + _display_width(suffix))
    name_width = max(6, min(40, width - fixed))
    line = '{}{}{}{}'.format(indent, prefix, _live_short(name, name_width),
                             suffix)
    if _display_width(line) > width:
        line = _clip_display(line, width)
    return line


def _live_block():
    if LIVE_MENU_ACTIVE:
        return []
    link = _active_link()
    if link is None:
        return []
    rows = _active_transfers(link)
    if not rows:
        return []
    try:
        size = shutil.get_terminal_size((100, 24))
        # Keep the dashboard shorter than the terminal so moving the cursor
        # up N rows remains reliable even with many concurrent transfers.
        max_rows = max(3, size.lines - 5)
        width = max(40, size.columns - 1)
    except Exception:
        max_rows = 18
        width = 99
    shown = rows
    hidden = 0
    if len(rows) > max_rows:
        shown = rows[:max_rows - 1]
        hidden = len(rows) - len(shown)
    dots = '.' * (LIVE_TICK % 4)
    header = '[+] Transfers (live{})'.format(dots)
    if width >= 60:
        header += " - 'cancel' lists/stops"
    lines = [header]
    for op in shown:
        try:
            lines.append(_live_row(op, width))
        except Exception:
            continue
    if hidden:
        lines.append("    ... {} more active; 'cancel' lists all".format(hidden))
    return lines


def _live_typed():
    if _readline is None:
        return ''
    try:
        return _readline.get_line_buffer()
    except Exception:
        return ''


def _live_clear_and_reprompt_locked():
    """Erase the dashboard+prompt, then reprint the prompt and typed text."""
    global LIVE_LINES
    if not LIVE_LINES:
        return
    _quiet_write('\033[{}A\r\033[J'.format(LIVE_LINES))
    LIVE_LINES = 0
    _quiet_write(LIVE_PROMPT + _live_typed())


def _live_begin_prompt(prompt='controller> '):
    global LIVE_PROMPT, LIVE_LINES
    if not _live_tty():
        return
    with LIVE_LOCK:
        LIVE_PROMPT = prompt
        LIVE_LINES = 0
        block = _live_block()
        if block:
            _quiet_write('\n'.join(block) + '\n')
            LIVE_LINES = len(block)


def _live_end_prompt(after_input=True):
    global LIVE_LINES
    if not _live_tty():
        return
    with LIVE_LOCK:
        if not LIVE_LINES:
            return
        up = LIVE_LINES + (1 if after_input else 0)
        _quiet_write('\033[{}A\r\033[J'.format(up))
        LIVE_LINES = 0


def _live_redraw_locked():
    global LIVE_LINES
    if not _live_tty() or not PROMPT_ACTIVE:
        return
    if _readline is None:
        # Without readline we cannot recover the text the user has typed,
        # so never overwrite the prompt line on Windows/limited Pythons.
        return
    block = _live_block()
    typed = _live_typed()
    if LIVE_LINES:
        _quiet_write('\033[{}A\r'.format(LIVE_LINES))
    _quiet_write('\033[J')
    if block:
        _quiet_write('\n'.join(block) + '\n')
    _quiet_write(LIVE_PROMPT + typed)
    LIVE_LINES = len(block)


def _live_loop():
    global LIVE_WANTED, LIVE_THREAD, LIVE_TICK, LIVE_LAST_PLAIN
    while True:
        time.sleep(0.45)
        with LIVE_LOCK:
            if not LIVE_WANTED:
                return
            LIVE_TICK += 1
            if LIVE_MENU_ACTIVE:
                continue
            try:
                rows = _live_block()
            except Exception:
                rows = []
            if not rows:
                if PROMPT_ACTIVE:
                    _live_clear_and_reprompt_locked()
                LIVE_WANTED = False
                LIVE_THREAD = None
                return
            if not _live_tty():
                now = time.monotonic()
                if now - LIVE_LAST_PLAIN >= 2.0:
                    LIVE_LAST_PLAIN = now
                    text = '\n'.join(rows)
                    try:
                        if PROMPT_ACTIVE:
                            _quiet_write('\n')
                        print(text)
                    except (OSError, UnicodeError):
                        pass
                continue
            if PROMPT_ACTIVE and not SHELL_ACTIVE and _readline is not None:
                _live_redraw_locked()


def _live_start():
    global LIVE_WANTED, LIVE_THREAD
    with LIVE_LOCK:
        LIVE_WANTED = True
        if LIVE_THREAD is None or not LIVE_THREAD.is_alive():
            LIVE_THREAD = threading.Thread(
                target=_live_loop, name='transfer-dashboard', daemon=True)
            LIVE_THREAD.start()


def _async_print(text):
    """Show a message that came in on its own (background output, notes).

A background operation must not have to wait for Enter before the user can
see its output, so the message is printed straight away - on a new line, so
the line GNU readline is editing is not wiped out (the half-typed command
itself survives: readline keeps it and returns it on Enter). Only during an
interactive shell session, where the terminal belongs to the remote shell,
is the message kept back until the session ends."""
    global _BELLED, LIVE_LINES
    if not text:
        return
    if SHELL_ACTIVE:
        with ASYNC_LOCK:
            ASYNC_QUEUE.append(text)
        if not _BELLED:                 # so the user knows something happened
            _BELLED = True
            _quiet_write('\a')
        return
    if (PROMPT_ACTIVE and _live_tty() and _readline is not None
            and (LIVE_LINES or LIVE_MENU_ACTIVE)):
        # Redraw the dashboard (or the cancel-menu prompt) above the prompt
        # after showing the message, so the user's half-typed line survives.
        with LIVE_LOCK:
            if LIVE_LINES:
                _quiet_write('\033[{}A\r\033[J'.format(LIVE_LINES))
                LIVE_LINES = 0
            else:
                _quiet_write('\r\033[J')
            try:
                print(text)
            except (UnicodeError, OSError):
                pass
            if _active_link() is not None:
                _live_redraw_locked()
            else:
                _quiet_write(LIVE_PROMPT + _live_typed())
        return
    if PROMPT_ACTIVE:
        _quiet_write('\n')              # do not collide with the prompt line
    try:
        print(text)
    except UnicodeError:
        # _harden_console() normally makes this impossible; this keeps an
        # unusual redirected/closed stream from killing the reader thread.
        try:
            print(str(text).encode('ascii', 'backslashreplace').decode('ascii'))
        except OSError:
            pass
    except OSError:
        pass                        # stdout pipe closed (e.g. piped to head)


def flush_async():
    """Print everything that was queued while the terminal was busy."""
    global _BELLED
    with ASYNC_LOCK:
        items = ASYNC_QUEUE[:]
        del ASYNC_QUEUE[:]
        _BELLED = False
    for text in items:
        try:
            print(text)
        except Exception:
            pass


BROWSER_PAGE = b"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Client screen (live)</title>
<style>
 body { margin:0; background:#101010; color:#ddd; font-family:-apple-system,system-ui,sans-serif; text-align:center; }
 img { display:block; width:100%; max-width:1280px; height:auto; margin:0 auto; }
 button { margin:14px; padding:12px 24px; font-size:16px; border-radius:10px; border:0; background:#2d7ef7; color:#fff; }
 p { margin:0 0 20px; }
</style></head><body>
<h3>Live screen of the client</h3>
<img src="/stream" alt="live screen" onerror="document.querySelector('h3').textContent='Stream ended - you can close this tab';">
<p><button onclick="fetch('/stop').then(()=>{document.querySelector('h3').textContent='stopping...'})">Stop sharing</button></p>
</body></html>
"""


def _lan_ip():
    """The address an iPhone/iPad on the same LAN should use (no packets are
sent: a UDP connect only selects the default route)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(('192.0.2.1', 9))          # TEST-NET-1
        ip = sock.getsockname()[0]
        if ip and not ip.startswith('127.'):
            return ip
    except OSError:
        pass
    finally:
        sock.close()
    try:
        ip = socket.gethostbyname(socket.gethostname())
        return ip if ip and not ip.startswith('127.') else None
    except OSError:
        return None


def _render_interval(value, default=None):
    """Parse a screenshot-render interval (seconds) and clamp it.

    Anything that is not a positive number is rejected (None) unless a
    ``default`` is supplied.  Both ends clamp to the same 0.5..3600 range."""
    if value is None or value == '':
        return default
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return None
    if seconds <= 0 or seconds != seconds:      # <= 0 or NaN
        return None
    return max(SCREENSHOT_RENDER_MIN_INTERVAL,
               min(seconds, SCREENSHOT_RENDER_MAX_INTERVAL))


class BrowserViewer:
    """Tiny local web server. Serves the newest received frame as an MJPEG
stream so the controller's own browser can watch the client's screen."""

    def __init__(self):
        self.jpeg = None            # newest frame (already JPEG)
        self.seq = 0                # bumped on every new frame
        self.stop_requested = False
        self.on_stop = None         # called when the page's Stop button is used
        self.cond = threading.Condition()
        self.server = None
        self.url = None
        self.lan_url = None

    def feed(self, jpeg):
        with self.cond:
            self.jpeg = jpeg
            self.seq += 1
            self.cond.notify_all()

    def request_stop(self):
        """The page's Stop button.  Ask the operation immediately instead of
        waiting for the next frame - a screenshot-render may be minutes away."""
        self.stop_requested = True
        with self.cond:
            self.cond.notify_all()
        callback = self.on_stop
        if callback is not None:
            try:
                callback()
            except Exception:
                pass

    def start(self):
        viewer = self

        class Handler(http_server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass                # keep the console quiet

            def do_GET(self):
                if self.path.startswith('/stream'):
                    # Keep this side of the MJPEG stream from becoming another
                    # multi-second buffer.  A small send buffer holds at most
                    # one or two frames, and TCP_NODELAY avoids Nagle delays.
                    try:
                        self.connection.setsockopt(
                            socket.SOL_SOCKET, socket.SO_SNDBUF, 128 * 1024)
                    except OSError:
                        pass
                    try:
                        self.connection.setsockopt(
                            socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except OSError:
                        pass
                    self.send_response(200)
                    self.send_header('Content-Type', 'multipart/x-mixed-replace; boundary=frame')
                    self.send_header('Cache-Control', 'no-store')
                    self.end_headers()
                    # A browser tab that stops reading must not hold a frame
                    # for 15 s; close that one viewer instead.
                    self.connection.settimeout(5)
                    last = -1
                    try:
                        while not viewer.stop_requested:
                            with viewer.cond:
                                if not viewer.cond.wait_for(
                                        lambda: viewer.seq != last or viewer.stop_requested,
                                        timeout=1.0):
                                    continue    # no new frame: never resend the same one
                                # Always publish the newest picture.  If more
                                # frames arrived while the previous write was
                                # blocked, the old ones are dropped, not queued.
                                last = viewer.seq
                                frame = viewer.jpeg
                            if frame is None:
                                continue
                            self.wfile.write(
                                b'--frame\r\nContent-Type: image/jpeg\r\nContent-Length: '
                                + str(len(frame)).encode() + b'\r\n\r\n'
                                + frame + b'\r\n')
                    except (OSError, socket.timeout):
                        pass        # browser tab closed or stopped reading
                    return
                if self.path.startswith('/stop'):
                    viewer.request_stop()
                    body = b'<html><body><h3>Stopped. You can close this tab.</h3></body></html>'
                    self.send_response(200)
                    self.send_header('Content-Type', 'text/html')
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(BROWSER_PAGE)))
                self.end_headers()
                self.wfile.write(BROWSER_PAGE)

        self.server = http_server.ThreadingHTTPServer(
            ('0.0.0.0' if VIEWER_LAN else '127.0.0.1', 0), Handler)
        self.server.daemon_threads = True
        port = self.server.server_address[1]
        self.url = 'http://127.0.0.1:{}/'.format(port)
        if VIEWER_LAN:
            ip = _lan_ip()
            if ip:
                self.lan_url = 'http://{}:{}/'.format(ip, port)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.stop_requested = True
        with self.cond:
            self.cond.notify_all()
        try:
            self.server.shutdown()
            self.server.server_close()
        except Exception:
            pass


def desktop_available():
    """True when opening a browser/file window makes sense on this machine.

A headless controller (Ubuntu Server, RHEL Server, SSH-only box) has no
GUI: launching a text browser for an image or a viewer URL can block the
prompt, so there we only print the path/URL."""
    if os.name == 'nt' or sys.platform == 'darwin':
        return True
    if (os.environ.get('PREFIX') or '').startswith('/data/data/com.termux'):
        return True
    return bool(os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY')
                or os.environ.get('BROWSER'))


def open_default_app(target):
    """Open a URL or file with the desktop's default app. False if that failed."""
    if sys.platform == 'darwin':
        commands = [['open', target]]
    elif (os.environ.get('PREFIX') or '').startswith('/data/data/com.termux'):
        commands = [['termux-open', target]]     # Android/Termux
    elif sys.platform.startswith('linux'):
        commands = [['xdg-open', target]]
    else:
        commands = []
    for cmd in commands:
        try:
            # stdin=DEVNULL: a content-sniffed handler (e.g. a text editor for
            # a mislabelled picture) must not eat the controller's input.
            subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        except OSError:
            continue
    try:
        import webbrowser
        return webbrowser.open(target)
    except Exception:
        return False


def announce_viewer(viewer, seconds=None, out=None):
    """Print the viewer's URL and try to open the browser - called only after
the first frame arrived, so the page can never load into a dead server."""
    out = out or sys.stdout
    print("[+] Live view: {}".format(viewer.url), file=out)
    if getattr(viewer, 'lan_url', None):
        print("[+] iPhone/iPad view: {}".format(viewer.lan_url), file=out)
        print("[!] --viewer-lan is on: anyone on this network can watch/stop", file=out)
        print("    this share until it ends. Use it only on a trusted network.", file=out)
    elif VIEWER_LAN:
        print("[!] --viewer-lan: no LAN address found. On the Mac try:", file=out)
        print("    ipconfig getifaddr en0   (then open http://<that-ip>:<port>/)", file=out)
    if VIEWER_LAN and not desktop_available():
        # A server controller has no browser of its own; the viewer's ephemeral
        # port still has to be allowed before another machine can open it.
        try:
            view_port = viewer.url.rsplit(':', 1)[1].rstrip('/')
        except (AttributeError, IndexError):
            view_port = None
        if view_port:
            print("[i] Viewer not reachable from another machine? Allow TCP {}:".format(
                view_port), file=out)
            print("    RHEL: sudo firewall-cmd --add-port={}/tcp".format(view_port),
                  file=out)
            print("    Ubuntu: sudo ufw allow {}/tcp".format(view_port), file=out)
    print("[+] No browser opened? Paste that URL into any browser to watch the live screen.", file=out)
    if not os.environ.get('SCREEN_NO_BROWSER'):
        if desktop_available():
            open_default_app(viewer.url)  # silent attempt to pop the default browser
        elif not VIEWER_LAN:
            print("[i] No desktop here: that URL only works on this machine. Start", file=out)
            print("    controller.py with --viewer-lan to watch from another machine.", file=out)
    print("[+] Streaming - press the Stop button in the page to stop.", file=out)
    if seconds:
        print("[+] Auto-stop after {} seconds.".format(seconds), file=out)


# ---------------------------------------------------------------------------
# Requests and their answers.
#
# Every request carries an id and the client echoes it back, so one reader
# thread can own the control socket and hand each message to the operation it
# belongs to. That is what makes Ctrl+B possible: an operation keeps running
# (and keeps being answered) while the prompt is free, and a late answer from
# a canceled operation can never be mistaken for the answer to a newer one.
# ---------------------------------------------------------------------------

_ID_LOCK = threading.Lock()
_ID_SEQ = [0]


def next_request_id():
    with _ID_LOCK:
        _ID_SEQ[0] += 1
        return _ID_SEQ[0]


_WINDOWS_RESERVED_NAMES = (
    {'CON', 'PRN', 'AUX', 'NUL'}
    | {'COM{}'.format(i) for i in range(1, 10)}
    | {'LPT{}'.format(i) for i in range(1, 10)})

# One C-level translate() replaces the per-character Python loop; this runs
# once per entry of every uploaded/downloaded folder.
_TRANSFER_PATH_BAD = {ord(c): '_' for c in '<>:"|?*'}
for _code in range(32):
    _TRANSFER_PATH_BAD[_code] = '_'
_TRANSFER_PATH_BAD[0x7f] = '_'
del _code


def _safe_transfer_rel(value):
    """Return a portable, relative path safe for a remote receiver.

    Folder names come from another machine.  Backslashes are treated as
    separators (a Windows client must not see them as part of a POSIX name),
    absolute paths and ".." cannot escape the destination, and characters a
    Windows destination cannot create are rewritten.  None means reject.
    """
    if not isinstance(value, str):
        return None
    value = value.replace('\\', '/').replace('\x00', '')
    if value.startswith('/'):
        value = value.lstrip('/')
    parts = []
    for part in value.split('/'):
        if part in ('', '.'):
            continue
        if part == '..':
            return None
        # Replace every character Windows rejects in a file name, plus control
        # characters.  Backslash is already a separator; colon would create an
        # alternate data stream.  This also keeps a Linux -> Windows transfer
        # from failing halfway through a folder with such a name.
        part = part.translate(_TRANSFER_PATH_BAD).rstrip(' .')
        if not part:
            continue
        stem = part.split('.', 1)[0].upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            part = '_' + part
        if len(part) > 240:
            return None
        parts.append(part)
    if not parts:
        return None
    result = '/'.join(parts)
    return result if len(result) <= 3000 else None


def _scan_transfer_tree(path, top_name=None, cancel=None):
    """Describe a local file/folder for the streamed transfer protocol.

    Returns {'kind', 'root', 'entries', 'total_files', 'total_bytes',
    'warnings'}, or None when ``cancel`` was set while scanning.  Symlinks and
    special files are skipped rather than followed: a remote recipient must
    never be able to pull an unrelated file through a link planted in a
    shared folder.
    """
    def stopped():
        return cancel is not None and cancel.is_set()

    if stopped():
        return None
    source = os.path.abspath(os.path.expanduser(path))
    warnings = []
    if os.path.islink(source):
        raise OSError('symbolic links are not uploaded; send the real folder instead')
    if os.path.isfile(source):
        info = os.stat(source)
        root = _safe_transfer_rel(top_name or os.path.basename(source))
        if not root:
            raise OSError('the file name is not safe to send')
        return {'source': source, 'kind': 'file', 'root': root, 'entries': [],
                'files': [(root, source, int(info.st_size),
                           stat.S_IMODE(info.st_mode))],
                'total_files': 1, 'total_bytes': info.st_size,
                'warnings': warnings}
    if not os.path.isdir(source):
        raise OSError('not a regular file or folder')
    root = _safe_transfer_rel(top_name or os.path.basename(source.rstrip(
        os.sep))) or 'upload'
    entries = []
    files = []
    seen = set()
    total_files = 0
    total_bytes = 0

    def walk(base, rel_parent):
        """Depth-first and sorted exactly like os.walk(), but each directory
        entry is stat'ed at most once.

        os.walk() already calls scandir, and the old body then called
        os.path.islink() plus os.lstat() for every file: three filesystem
        lookups per entry.  DirEntry carries the same data from one scandir,
        so a huge folder is O(n) with a much smaller constant.
        """
        nonlocal total_files, total_bytes
        try:
            with os.scandir(base) as scan:
                dirs = []
                files_here = []
                for entry in scan:
                    try:
                        is_dir = entry.is_dir()      # follows links, like os.walk
                    except OSError:
                        is_dir = False
                    if is_dir:
                        try:
                            is_link = entry.is_symlink()
                        except OSError:
                            is_link = False
                        dirs.append((entry.name, entry.path, is_link))
                        continue
                    try:
                        is_link = entry.is_symlink()
                    except OSError:
                        is_link = False
                    info = error = None
                    if not is_link:
                        try:
                            info = entry.stat(follow_symlinks=False)
                        except OSError as exc:
                            error = exc
                    files_here.append((entry.name, entry.path, is_link, info, error))
        except OSError:
            return True                  # os.walk(onerror=None) silently skips it
        kept = []
        for name, full, is_link in sorted(dirs, key=lambda item: item[0]):
            if stopped():
                return False
            # A directory link is never followed (followlinks=False) and must
            # not appear as an empty remote folder.
            if is_link:
                warnings.append('skipped symlink {}'.format(full))
                continue
            rel = _safe_transfer_rel(
                name if rel_parent is None else rel_parent + '/' + name)
            if not rel:
                warnings.append('skipped unsafe folder {}'.format(full))
                continue
            if rel in seen:
                warnings.append('skipped colliding folder {}'.format(full))
                continue
            seen.add(rel)
            entries.append({'path': rel, 'kind': 'dir'})
            kept.append((full, rel))
        for name, full, is_link, info, error in sorted(
                files_here, key=lambda item: item[0]):
            if stopped():
                return False
            if is_link:
                warnings.append('skipped symlink {}'.format(full))
                continue
            if error is not None:
                warnings.append('skipped {}: {}'.format(full, error))
                continue
            if not stat.S_ISREG(info.st_mode):
                warnings.append('skipped special file {}'.format(full))
                continue
            rel = _safe_transfer_rel(
                name if rel_parent is None else rel_parent + '/' + name)
            if not rel:
                warnings.append('skipped unsafe name {}'.format(full))
                continue
            if rel in seen:
                warnings.append('skipped colliding file {}'.format(full))
                continue
            seen.add(rel)
            mode = stat.S_IMODE(info.st_mode)
            entries.append({'path': rel, 'kind': 'file',
                            'size': int(info.st_size), 'mode': mode})
            files.append((rel, full, int(info.st_size), mode))
            total_files += 1
            total_bytes += int(info.st_size)
        for full, rel in kept:
            if not walk(full, rel):
                return False
        return True

    if not walk(source, None):
        return None
    if stopped():
        return None
    return {'source': source, 'kind': 'dir', 'root': root, 'entries': entries,
            'files': files, 'total_files': total_files,
            'total_bytes': total_bytes, 'warnings': warnings}


def _ensure_transfer_dir(base, rel=None):
    """Create a directory below base without traversing an existing symlink."""
    current = base
    if rel:
        parts = rel.split('/')
    else:
        parts = []
    for part in parts:
        current = os.path.join(current, part)
        if os.path.islink(current):
            raise OSError('refusing to write through symlink: {}'.format(current))
        if os.path.exists(current):
            if not os.path.isdir(current):
                raise OSError('not a directory: {}'.format(current))
        else:
            os.mkdir(current)
    return current


def _transfer_destination(base, rel):
    """Safe target path for one file below base (parents must not be links)."""
    parts = rel.split('/')
    parent = _ensure_transfer_dir(base, '/'.join(parts[:-1]) or None)
    target = os.path.join(parent, parts[-1])
    return target


class TransferOpState(object):
    """Controller-side receive state for one streamed download."""

    def __init__(self, op, msg):
        self.op = op
        # The reader thread feeds chunks while the prompt thread may cancel
        # and close the temp file; every state change is serialized.
        self.lock = threading.RLock()
        self.kind = 'dir' if msg.get('kind') == 'dir' else 'file'
        self.entries = msg.get('entries') if isinstance(msg.get('entries'), list) else []
        try:
            self.total_files = max(0, int(msg.get('total_files') or 0))
        except (TypeError, ValueError):
            self.total_files = 0
        try:
            self.total_bytes = max(0, int(msg.get('total_bytes') or 0))
        except (TypeError, ValueError):
            self.total_bytes = 0
        self.received = 0
        self.files_done = 0
        self.error = ''
        self.tmp = None
        self.handle = None
        self.target = None
        self.expected_size = 0
        self.expected_hash = ''
        self.digest = None
        self.mode = None
        self.base = None
        self.single_target = None
        self.seen_targets = set()
        root = _safe_transfer_rel(msg.get('root') or '')
        if not root:
            self.error = 'the client sent an unsafe destination name'
            return
        op.transfer_name = root
        op.transfer_kind = 'folder' if self.kind == 'dir' else 'file'
        op.transfer_total = self.total_bytes
        op.transfer_files = self.total_files
        op.transfer_status = 'downloading'
        save_as = op.save_as
        if self.kind == 'dir':
            if save_as:
                base = os.path.abspath(os.path.expanduser(save_as))
            else:
                base = os.path.abspath(os.path.join(os.getcwd(), root))
            try:
                if os.path.islink(base):
                    raise OSError('destination is a symlink: {}'.format(base))
                if os.path.exists(base) and not os.path.isdir(base):
                    raise OSError('destination exists and is not a folder: {}'.format(base))
                os.makedirs(base, exist_ok=True)
                self.base = base
                # Pre-create the folders included with the begin message.
                # Unusually large manifests follow in transfer_entries
                # batches, so the protocol message itself has no item limit.
                self._add_entries(self.entries)
            except OSError as e:
                self.error = str(e)
        else:
            if save_as:
                target = os.path.abspath(os.path.expanduser(save_as))
                if os.path.isdir(target):
                    target = os.path.join(target, root)
            else:
                target = os.path.abspath(os.path.join(os.getcwd(), root))
            parent = os.path.dirname(target) or os.getcwd()
            try:
                if os.path.islink(parent):
                    raise OSError('destination folder is a symlink: {}'.format(parent))
                os.makedirs(parent, exist_ok=True)
                if os.path.islink(target):
                    raise OSError('destination is a symlink: {}'.format(target))
                self.single_target = target
            except OSError as e:
                self.error = str(e)

    def add_entries(self, msg):
        with self.lock:
            self._add_entries(msg.get('entries'))

    def _add_entries(self, entries):
        if self.error or self.kind != 'dir' or not self.base:
            return
        if not isinstance(entries, list):
            return
        try:
            for entry in entries:
                if isinstance(entry, dict) and entry.get('kind') == 'dir':
                    rel = _safe_transfer_rel(entry.get('path'))
                    if rel:
                        _ensure_transfer_dir(self.base, rel)
        except OSError as e:
            self.error = str(e)

    def start_file(self, msg):
        with self.lock:
            self._start_file(msg)

    def _start_file(self, msg):
        if self.error:
            return
        rel = _safe_transfer_rel(msg.get('path'))
        if not rel:
            self.error = 'the client sent an unsafe file path'
            return
        try:
            self.expected_size = max(0, int(msg.get('size') or 0))
        except (TypeError, ValueError):
            self.expected_size = 0
            self.error = 'invalid file size in transfer metadata'
            return
        self.expected_hash = str(msg.get('hash') or '')
        try:
            self.mode = int(msg.get('mode') or 0) & 0o777
        except (TypeError, ValueError):
            self.mode = None
        target = None
        try:
            if self.kind == 'file':
                target = self.single_target or os.path.abspath(
                    os.path.join(os.getcwd(), rel))
                parent = os.path.dirname(target) or os.getcwd()
                os.makedirs(parent, exist_ok=True)
            else:
                if not self.base:
                    self.error = 'no destination folder for this transfer'
                    return
                target = _transfer_destination(self.base, rel)
            identity = os.path.normcase(os.path.abspath(target))
            if identity in self.seen_targets:
                self.error = 'duplicate destination path: {}'.format(rel)
                return
            self.seen_targets.add(identity)
            self.target = target
            fd, self.tmp = tempfile.mkstemp(
                prefix='.cmon-in-', dir=os.path.dirname(target) or os.getcwd())
            self.handle = os.fdopen(fd, 'wb')
            self.digest = hashlib.sha256()
        except OSError as e:
            self.error = 'could not create {}: {}'.format(
                target or rel, e)
            self._discard_file()

    def add_chunk(self, data):
        with self.lock:
            self._add_chunk(data)

    def _add_chunk(self, data):
        if self.error or self.handle is None:
            return
        try:
            raw = base64.b64decode(data, validate=True) if isinstance(data, str) else b''
        except Exception:
            self.error = 'invalid base64 in transfer'
            self._discard_file()
            return
        if not raw or len(raw) > MAX_TRANSFER_CHUNK:
            self.error = 'invalid transfer chunk size'
            self._discard_file()
            return
        try:
            self.handle.write(raw)
            self.digest.update(raw)
            self.received += len(raw)
        except OSError as e:
            self.error = 'write failed: {}'.format(e)
            self._discard_file()

    def end_file(self, msg=None):
        with self.lock:
            self._end_file(msg)

    def _end_file(self, msg=None):
        if self.handle is None:
            return
        try:
            self.handle.flush()
            os.fsync(self.handle.fileno())
        except OSError:
            pass
        try:
            self.handle.close()
        except OSError:
            pass
        self.handle = None
        actual_hash = self.digest.hexdigest() if self.digest else ''
        ok = not self.error
        if ok and self.target is None:
            ok = False
            self.error = 'no destination for file'
        if ok:
            try:
                actual_size = os.path.getsize(self.tmp)
            except OSError:
                actual_size = -1
            if actual_size != self.expected_size:
                ok = False
                self.error = ('size mismatch for {} (expected {}, got {})'
                              .format(self.target, self.expected_size, actual_size))
            if ok and self.expected_hash and actual_hash != self.expected_hash:
                ok = False
                self.error = 'checksum mismatch for {}'.format(self.target)
        if ok:
            if self.mode is not None and os.name != 'nt':
                try:
                    os.chmod(self.tmp, self.mode)
                except OSError:
                    pass            # a FAT/network mount may not support modes
            try:
                os.replace(self.tmp, self.target)
                self.tmp = None
                self.files_done += 1
            except OSError as e:
                ok = False
                self.error = 'could not save {}: {}'.format(self.target, e)
        if not ok:
            self._discard_file()
        else:
            self.target = None
        self.expected_size = 0
        self.expected_hash = ''
        self.digest = None

    def _discard_file(self):
        with self.lock:
            self._discard_file_unlocked()

    def _discard_file_unlocked(self):
        if self.handle is not None:
            try:
                self.handle.close()
            except OSError:
                pass
            self.handle = None
        if self.tmp:
            try:
                os.remove(self.tmp)
            except OSError:
                pass
            self.tmp = None
        self.digest = None

    def abort(self, msg):
        with self.lock:
            self._abort(msg)

    def _abort(self, msg):
        if not self.error:
            self.error = str(msg.get('reason') or 'the client aborted the transfer')
        self._discard_file()

    def finish(self):
        with self.lock:
            self._finish()

    def _finish(self):
        if self.handle is not None and not self.error:
            self.error = 'the transfer ended in the middle of a file'
        self._discard_file()
        if not self.error:
            if self.kind == 'file' and self.files_done != 1:
                self.error = 'the file was not completed'
            elif (self.kind == 'dir' and self.total_files
                  and self.files_done != self.total_files):
                self.error = ('folder transfer incomplete ({} of {} files)'
                              .format(self.files_done, self.total_files))
        op = self.op
        op.transfer = None
        op.done.set()
        if self.error:
            op.link.say(op._tag("[!] Transfer failed: {}".format(self.error)))
        elif self.kind == 'dir':
            op.link.say(op._tag(
                "[+] Folder saved: {} ({} file{}, {} bytes)".format(
                    self.base, self.files_done,
                    '' if self.files_done == 1 else 's', self.received)))
        else:
            op.link.say(op._tag(
                "[+] File saved: {} ({} bytes)".format(
                    self.single_target, self.received)))


def _stray_message(msg):
    """Text for a message from the client that nothing is waiting for."""
    mtype = msg.get('type')
    if mtype == 'frame':
        return "[?] A screen frame arrived with no screen share running - ignored."
    data = msg.get('data')
    if isinstance(data, str) and len(data) > 300:
        data = data[:300] + '...'
    if mtype in ('output', 'error'):
        return "[?] Late answer from the client: {}".format(data)
    return "[?] Unexpected message from the client: {}".format(msg)


class Op(object):
    """One request sent to the client, waiting for its answer.

The reader thread calls handle(); the prompt waits on done. Ctrl+B turns
it into a background job (it keeps running, the prompt comes back) and
Ctrl+Z cancels it on the client."""

    def __init__(self, kind, req_id, label=None, save_as=None):
        self.kind = kind            # cmd / simple / screenshot / download / screenshare
        self.id = req_id
        self.label = label or kind
        self.save_as = save_as
        self.done = threading.Event()
        self.background = False     # the prompt is not waiting for it any more
        self.canceled = False       # the user stopped it (Ctrl+Z)
        self.ok = True              # False: the client is gone
        self.succeeded = False      # final output/error was a success
        self.link = None
        # screen share bookkeeping
        self.viewer = None
        self.frames = 0
        self.viewer_announced = False
        self.seconds = None
        self.render = False         # True: screen-render (interval, not fps)
        self.stream_start = time.time()
        self.stopping = False
        self.stop_sent_at = None
        # streamed folder/file transfer (direction download = client -> here)
        self.transfer = None
        self.cancel_event = threading.Event()
        self.started = time.time()
        self.transfer_serial = None     # stable number shown by 'cancel'
        self.transfer_name = None       # shown by 'cancel' and 'jobs'
        self.transfer_kind = None       # 'file' / 'folder'
        self.transfer_total = None      # bytes
        self.transfer_files = None      # number of files
        self.transfer_sent = 0          # bytes of an upload handed to the link
        self.transfer_status = 'starting'

    # -- called by the reader thread ---------------------------------------
    def handle(self, msg):
        """Consume one message from the client. False = it is not for us."""
        mtype = msg.get('type')
        if mtype == 'frame':
            return self._frame(msg)
        if not self._is_mine(msg):
            return False
        if mtype == 'search_chunk':
            # A search streams its findings while it runs; print each chunk
            # as-is (the client already formatted it exactly like search.py).
            data = msg.get('data', '')
            if isinstance(data, str) and data:
                self.link.say(data.rstrip('\n'))
            return True
        if mtype == 'search_done':
            code = msg.get('exit_code')
            self.succeeded = not (isinstance(code, int) and code != 0)
            self.done.set()
            return True
        if mtype == 'transfer_progress':
            if self.transfer is not None:
                try:
                    self.transfer.received = int(msg.get('received') or
                                                 self.transfer.received)
                except (TypeError, ValueError):
                    pass
            return True
        if mtype in ('transfer_begin', 'transfer_entries',
                     'transfer_file_begin', 'transfer_chunk',
                     'transfer_file_end', 'transfer_abort', 'transfer_end'):
            return self._handle_transfer(msg)
        if self.kind == 'screenshare':
            if mtype not in ('output', 'error'):
                return False
            if mtype == 'error':
                self.link.say(_capture_text(print_client_error, msg))
            elif not (self.stopping or self.canceled):
                self.link.say(_capture_text(show_reply, msg))
            self._end_stream()
            return True
        if (self.canceled and self.kind in ('upload', 'download')
                and mtype in ('output', 'error')):
            # The client reports an aborted upload as an error.  The user
            # already saw the cancellation note; do not print a scary failure.
            self.done.set()
            return True
        if mtype in ('output', 'error') or \
                (mtype == 'file' and self.kind == 'download') or \
                (mtype == 'image' and self.kind == 'screenshot'):
            text = self._tag(_capture_text(show_reply, msg, self.save_as))
            # For a transfer, retire the row before printing its final line:
            # the live dashboard then disappears cleanly instead of briefly
            # redrawing a stale 100% row around the completion message.
            if self.kind in ('upload', 'download'):
                self.succeeded = (mtype == 'output')
                self.done.set()
            else:
                # A upex reply is a normal 'output' even when the app failed;
                # its exit_code is the authoritative success signal.  Without
                # this, '-all' reported every target as done.
                code = msg.get('exit_code')
                failed = (mtype != 'output'
                          or (isinstance(code, int) and code != 0))
                self.succeeded = not failed
            self.link.say(text)
            self.done.set()
            return True
        return False

    def _handle_transfer(self, msg):
        mtype = msg.get('type')
        if self.kind not in ('download', 'upload'):
            return False
        if self.canceled:
            # Ctrl+Z/stop won the race against the first transfer message:
            # consume the stream without creating folders or temp files, and
            # finish the (already backgrounded) operation at transfer_end.
            if mtype == 'transfer_end':
                self.transfer = None
                self.done.set()
            return True
        if mtype == 'transfer_begin':
            if self.transfer is not None:
                self.transfer._discard_file()
            self.transfer = TransferOpState(self, msg)
            return True
        state = self.transfer
        if mtype == 'transfer_entries':
            if state is not None:
                state.add_entries(msg)
            return True
        if state is None:
            # An abort/end for a transfer whose begin was lost or already
            # finalized: swallow it so it cannot be misread as another op.
            if mtype == 'transfer_end':
                self.done.set()
            return True
        if mtype == 'transfer_file_begin':
            state.end_file()            # a previous file was truncated
            state.start_file(msg)
            return True
        if mtype == 'transfer_chunk':
            state.add_chunk(msg.get('data'))
            return True
        if mtype == 'transfer_file_end':
            state.end_file(msg)
            return True
        if mtype == 'transfer_abort':
            state.abort(msg)
            return True
        if mtype == 'transfer_end':
            state.finish()
            return True
        return True

    def _is_mine(self, msg):
        rid = msg.get('id')
        if rid is None:
            return True             # older client: answers arrive in order
        return self.id is not None and rid == self.id

    def _tag(self, text):
        """Mark answers that arrive after the user moved on."""
        if self.kind in ('upload', 'download'):
            # Transfers always run in the background; the dashboard already
            # gives them their context.  Don't add noise to their final line.
            return text
        if getattr(self, 'gui', False):
            # Browser-console commands answer like typed ones; the prompt is
            # not "waiting" for them anywhere, so the tag would be noise.
            return text
        if self.background or self.canceled:
            return '[background] {}'.format(text)
        return text

    # -- screen shares ------------------------------------------------------
    def _frame(self, msg):
        if self.kind != 'screenshare':
            return False
        self.frames += 1
        if self.link.frame_ack:
            # Acknowledge before touching the viewer: this tiny reverse-channel
            # credit signal is what keeps the client from queueing seconds of
            # stale frames behind a slow browser/tunnel.  The count is this
            # operation's own frame count, so a late ack from an older share
            # can never grant credit to a newer one.
            try:
                self.link.send({'type': 'frame_ack', 'id': self.id,
                                'seq': self.frames})
            except OSError:
                self.link.mark_lost()
        jpeg = msg.get('jpeg')
        if not isinstance(jpeg, (bytes, bytearray)):
            # A malformed frame cannot become a JPEG; ignore it instead of
            # handing a list/dict to the browser writer thread.
            return True
        if isinstance(jpeg, bytearray):
            jpeg = bytes(jpeg)
        viewer = self.viewer
        if viewer is None or self.stopping:
            # Frames still in flight from a stream that is stopping. Once the
            # stop is clearly old, let a *newer* screen share take them instead
            # of eating its first frames (which left its view blank/URL never
            # announced).
            if (self.stopping and self.stop_sent_at
                    and (time.time() - self.stop_sent_at) > 1.0
                    and self.link is not None
                    and any(op is not self and op.kind == 'screenshare'
                            and not op.done.is_set() for op in self.link.snapshot())):
                return False
            return True
        if jpeg:
            viewer.feed(jpeg)
        if not self.viewer_announced:
            self.viewer_announced = True
            self.link.say(_capture_text(announce_viewer, viewer, self.seconds))
        if viewer.stop_requested:           # the Stop button in the page
            self.ask_stop()
        elif self.seconds and (time.time() - self.stream_start) >= self.seconds:
            self.ask_stop()
        return True

    def ask_stop(self):
        """Tell the client to stop streaming (frames still in flight are
    drained until its closing message arrives)."""
        if self.stopping or self.done.is_set():
            return                  # already stopping, or it already ended
        self.stopping = True
        self.stop_sent_at = time.time()
        try:
            # The id lets the client's "nothing is running" reply find *this*
            # operation; without it the reply could be claimed by a background
            # command that accepts output.
            self.link.send({'type': 'screenshare_stop', 'id': self.id})
        except OSError:
            self.link.mark_lost()

    def _end_stream(self):
        if self.viewer is not None:
            viewer = self.viewer
            self.viewer = None
            viewer.on_stop = None       # a late page Stop must not re-ask
            viewer.stop()
        if self.frames:
            what = ('Screenshot render'
                    if getattr(self, 'render', False) else 'Screen share')
            self.link.say("[+] {} ended ({} frames).".format(what, self.frames))
        self.done.set()

    # -- what the user can do to a running operation -------------------------
    def detach(self):
        """Ctrl+B: keep it running on the client, give the prompt back."""
        if self.background:
            return
        self.background = True
        self.link.say("[+] Moved to the background: {}. It keeps running on the "
                      "client - 'jobs' shows it, 'stop' ends it.".format(self.label))
        if self.kind == 'screenshare':
            view = ('screen render' if getattr(self, 'render', False)
                    else 'screen share')
            self.link.say("[+] The live view keeps updating. 'stop' (or Ctrl+Z then "
                          "Enter) ends the {}.".format(view))

    def cancel(self, why='Ctrl+Z'):
        """Stop this operation on the client and give the prompt back."""
        if self.canceled:
            return
        self.canceled = True
        self.cancel_event.set()
        self.background = True          # the prompt is not waiting for it any more
        if self.kind in ('upload', 'download'):
            self.transfer_status = 'canceling'
            what = '{} {}'.format(self.kind, self.transfer_name or self.label)
        elif self.kind == 'screenshare':
            what = ('the screen render' if getattr(self, 'render', False)
                    else 'the screen share')
        else:
            what = 'this operation'
        self.link.say("[+] {}: stopping {} on the client...".format(why, what))
        if self.kind == 'screenshare':
            self.ask_stop()
            return
        # A download has a partial temp file open on this side; close it now
        # instead of waiting for a possibly slow client to acknowledge.  Late
        # chunks are swallowed while the transfer state reports the abort.
        if self.transfer is not None:
            try:
                self.transfer.abort({'reason': 'canceled by the controller'})
            except Exception:
                pass
        paused = False
        if self.kind == 'upload' and self.link is not None:
            self.link.pause_transfer_senders()
            paused = True
        try:
            self.link.send({'type': 'cancel', 'id': self.id, 'why': why})
        except OSError:
            self.link.mark_lost()
        finally:
            if paused:
                self.link.resume_transfer_senders()

    def describe(self):
        if self.kind in ('upload', 'download'):
            return _transfer_row_text(self)
        if self.done.is_set():
            state = 'finished'
        elif self.canceled:
            state = 'stopping'
        elif self.background:
            state = 'background'
        else:
            state = 'running'
        if self.kind == 'screenshare':
            state += ', {} frames'.format(self.frames)
        return '{} ({})'.format(self.label, state)


def _entry_batches(entries):
    """Yield manifest batches bounded by both item count and rough bytes."""
    batch = []
    size = 0
    for entry in entries:
        try:
            item_size = len(entry.get('path') or '') + 96
        except Exception:
            item_size = 128
        if batch and (len(batch) >= TRANSFER_ENTRY_BATCH
                      or size + item_size > TRANSFER_ENTRY_BYTES):
            yield batch
            batch = []
            size = 0
        batch.append(entry)
        size += item_size
    if batch:
        yield batch


def _upload_transfer(link, op, local_path=None, remote_name=None, plan=None):
    """Scan (if needed) and stream any file or folder without base64-ing it.

    Every file, including tiny ones, uses this path: there is no legacy
    50 MB branch and no size threshold.  Each file is sent as metadata,
    bounded 1 MiB chunks and a checksum footer.  The worker is separate from
    the prompt and the reader thread, so the prompt comes back immediately
    even while a very large folder is still being scanned.
    """
    def send(msg):
        # Yield to a controller cancellation being written to this link.
        while link.pause_uploads.is_set() and not op.cancel_event.is_set():
            time.sleep(0.01)
        link.send(msg)

    if plan is None:
        op.transfer_status = 'scanning'
        try:
            plan = _scan_transfer_tree(local_path, remote_name,
                                       cancel=op.cancel_event)
        except Exception as e:
            op.done.set()
            link.say("[!] Could not prepare upload {}: {}".format(local_path, e))
            return
        if plan is None or op.cancel_event.is_set():
            op.done.set()
            return
        op.transfer_name = plan['root']
        op.transfer_kind = 'folder' if plan['kind'] == 'dir' else 'file'
        op.transfer_total = plan['total_bytes']
        op.transfer_files = plan['total_files']
        warnings = plan.get('warnings') or []
        if warnings:
            text = '\n'.join('[i] {}'.format(w) for w in warnings[:8])
            if len(warnings) > 8:
                text += '\n[i] ... {} more skipped items.'.format(
                    len(warnings) - 8)
            link.say(text)

    transfer_id = op.id
    entries = plan.get('entries') or []
    # The wire message is bounded but a folder is not: huge manifests are
    # streamed in transfer_entries batches before the first file.
    # Always send the manifest in transfer_entries batches: an empty begin
    # message is tiny, and no single JSON message can grow with the folder.
    stream_entries = bool(entries)
    op.transfer_status = 'uploading'
    try:
        send({'type': 'transfer_begin', 'id': transfer_id,
              'direction': 'upload', 'kind': plan['kind'],
              'root': plan['root'],
              'entries': [] if stream_entries else entries,
              'entries_streamed': stream_entries,
              'total_files': plan['total_files'],
              'total_bytes': plan['total_bytes']})
        if stream_entries:
            for batch in _entry_batches(entries):
                if op.cancel_event.is_set():
                    send({'type': 'transfer_abort', 'id': transfer_id,
                          'reason': 'canceled by the controller'})
                    send({'type': 'transfer_end', 'id': transfer_id})
                    return
                send({'type': 'transfer_entries', 'id': transfer_id,
                      'entries': batch})
        if op.cancel_event.is_set():
            send({'type': 'transfer_abort', 'id': transfer_id,
                  'reason': 'canceled by the controller'})
            send({'type': 'transfer_end', 'id': transfer_id})
            return
        for rel, source, size, mode in plan.get('files', []):
            if op.cancel_event.is_set():
                send({'type': 'transfer_abort', 'id': transfer_id,
                      'reason': 'canceled by the controller'})
                send({'type': 'transfer_end', 'id': transfer_id})
                return
            send({'type': 'transfer_file_begin', 'id': transfer_id,
                  'path': rel, 'size': size, 'mode': mode})
            digest = hashlib.sha256()
            sent = 0
            try:
                with open(source, 'rb') as f:
                    while True:
                        if op.cancel_event.is_set():
                            send({'type': 'transfer_abort', 'id': transfer_id,
                                  'reason': 'canceled by the controller'})
                            send({'type': 'transfer_end', 'id': transfer_id})
                            return
                        chunk = f.read(TRANSFER_CHUNK)
                        if not chunk:
                            break
                        digest.update(chunk)
                        sent += len(chunk)
                        send({'type': 'transfer_chunk', 'id': transfer_id,
                              'data': base64.b64encode(chunk).decode('ascii')})
                        op.transfer_sent += len(chunk)
            except OSError as e:
                send({'type': 'transfer_abort', 'id': transfer_id,
                      'reason': 'could not read {}: {}'.format(source, e)})
                send({'type': 'transfer_end', 'id': transfer_id})
                return
            send({'type': 'transfer_file_end', 'id': transfer_id,
                  'path': rel, 'size': sent,
                  'hash': digest.hexdigest()})
        send({'type': 'transfer_end', 'id': transfer_id})
    except (OSError, ValueError):
        # There is no channel left for a final error message.  Retire the
        # link now instead of leaving the operation waiting forever.
        link.mark_lost()
        return


class ClientLink(object):
    """The control connection plus the reader thread that serves it.

Messages go to the waiting operations in the order their requests were
sent; the request id decides. Older clients (no ids) simply get the
front-most operation that accepts that kind of message, which is exactly
the order their answers arrive in."""

    def __init__(self, conn, addr=None):
        self.conn = conn
        self.addr = addr
        self.number = None              # session number, assigned on accept
        self.env = {}                   # this client's hello (for 'session')
        self.instance = ''              # stable id from hello (reconnect resume)
        self.resumed = False            # replaced an older link of the same client
        self.frame_ack = False          # controller may ack every consumed frame
        self.on_dead = None             # registry hook: this session went away
        self.lock = threading.Lock()
        self.send_lock = threading.Lock()   # the reader thread can send too
        # Upload senders can be paused briefly while a cancellation is being
        # delivered.  Without this, dozens of large uploads can starve the
        # control message behind their data chunks, making 'cancel' appear
        # stuck even though the control connection is healthy.
        self.pause_uploads = threading.Event()
        self._pause_count = 0
        self._pause_lock = threading.Lock()
        self.ops = []                   # in request order
        self.dead = False
        self.notified = False
        self.reader = threading.Thread(target=self._read_loop, name='client-reader')
        self.reader.daemon = True
        self.reader.start()

    # -- sending -------------------------------------------------------------
    def pause_transfer_senders(self):
        with self._pause_lock:
            self._pause_count += 1
            self.pause_uploads.set()

    def resume_transfer_senders(self):
        with self._pause_lock:
            self._pause_count = max(0, self._pause_count - 1)
            if not self._pause_count:
                self.pause_uploads.clear()

    def send(self, msg):
        # The reader thread sends as well (the Stop button in the live view
        # ends a share), so two threads could be writing at the same time -
        # without the lock their length headers and payloads would interleave.
        with self.send_lock:
            send_msg(self.conn, msg)

    def say(self, text):
        """Print a note from this session, tagged when another session is active."""
        if not text:
            return
        current = CURRENT_LINK[0]
        if self.number is not None and current is not None and current is not self:
            first, sep, rest = text.partition('\n')
            text = '[session {}] {}{}{}'.format(self.number, first, sep, rest)
        _gui_note(text)   # terminal (async-safe) + browser, even during a shell

    # -- operation bookkeeping -------------------------------------------------
    def add(self, op):
        op.link = self
        with self.lock:
            self.ops.append(op)
        return op

    def drop(self, op):
        with self.lock:
            if op in self.ops:
                self.ops.remove(op)

    def snapshot(self):
        with self.lock:
            return list(self.ops)

    def jobs(self):
        """Operations running in the background (finished ones excluded)."""
        return [op for op in self.snapshot() if op.background and not op.done.is_set()]

    def mark_lost(self, note=True):
        """The client is gone: finish every operation waiting for it."""
        with self.lock:
            if self.dead:
                return
            self.dead = True
            pending = self.ops
            self.ops = []
            notify = note and not self.notified
            self.notified = True
        for op in pending:
            op.ok = False
            # Stop an upload sender and remove a download's partial temp file:
            # a disconnect must not leave a hidden .cmon-in-* handle open.
            try:
                op.cancel_event.set()
            except Exception:
                pass
            transfer = getattr(op, 'transfer', None)
            if transfer is not None:
                if not transfer.error:
                    transfer.error = 'the client disconnected'
                try:
                    transfer._discard_file()
                except Exception:
                    pass
                op.transfer = None
            if op.viewer is not None:
                op.viewer.stop()
                op.viewer = None
            op.done.set()
        if notify and not STOPPING:
            try:
                self.say("[!] Client disconnected.")
            except Exception:
                pass            # a closed stdout must not break bookkeeping
        _wake_main()
        if self.on_dead is not None:
            try:
                self.on_dead(self)
            except Exception as e:
                _async_print("[!] Internal error while updating the session list: {}".format(e))

    def close(self):
        """Shut the connection down without calling it a surprise."""
        self.mark_lost(note=False)
        try:
            self.conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.conn.close()
        except OSError:
            pass

    # -- the reader thread -----------------------------------------------------
    def _read_loop(self):
        while True:
            try:
                msg = recv_any(self.conn)
            except Exception:
                # A parser failure (RecursionError from hostile JSON, ...) must
                # retire the link, never leave a zombie session whose reader
                # thread is gone and whose commands can never be answered.
                msg = None
            if msg is None:
                self.mark_lost()
                # Do not leave an HttpTunnel's raw socket, reader thread and
                # socketpair open until the garbage collector happens to run.
                self.close()
                return
            try:
                if msg.get('type') == 'hello':      # a late environment report
                    _ingest_hello(msg, self)
                    continue
                consumed = False
                for op in self.snapshot():
                    try:
                        if op.handle(msg):
                            consumed = True
                            break
                    except Exception as e:
                        self.say("[!] Internal error while handling a client message: {}".format(e))
                if not consumed:
                    self.say(_stray_message(msg))
                    continue
                for op in self.snapshot():
                    if op.done.is_set():
                        self.drop(op)
                _wake_main()
            except Exception as e:
                # Whatever happens next, this link must not become a zombie:
                # without mark_lost() the session stayed in the list, no other
                # session could take over, and every later command waited for
                # an answer that could never come.
                try:
                    self.say("[!] Internal error while reading from a client: {}".format(e))
                except Exception:
                    pass
                self.mark_lost()
                self.close()
                return


# ---------------------------------------------------------------------------
# Session bookkeeping (controller side only). Commands are only ever sent to
# the active session, so an inactive client's reader thread just waits in
# recv() - no polling, no timers, nothing that could slow a command down.
# ---------------------------------------------------------------------------

def _fmt_addr(addr):
    if isinstance(addr, tuple) and len(addr) >= 2:
        return '{}:{}'.format(addr[0], addr[1])
    return str(addr) if addr else '?'


def _active_link():
    return CURRENT_LINK[0]


def _session_env_label(link):
    """A short one-line description of a session's machine."""
    env = link.env or {}
    name = env.get('distro_name') or env.get('os') or 'unknown'
    distro = env.get('distro') or ''
    label = '{} ({})'.format(name, distro) if distro else str(name)
    session = env.get('session') or ''
    desktop = env.get('desktop') or ''
    if session == 'wayland' and desktop:
        label += ' - wayland [{}]'.format(desktop)
    elif session and session not in ('none', 'desktop', 'android', 'ios'):
        label += ' - {}'.format(session)
    return label


def _register_link(link):
    """Add an accepted link to the session list. Returns True when it became
the active session (the caller's prompt then shows the help).

A client that reconnects with the same instance id resumes its old session
instead of opening a new one.  The stale link is retired *after* the lock and
without its on_dead callback, so it cannot make another session active or
print a second disconnect notice.  This fixes both the delayed first
connection (new link stuck behind a half-dead old link) and the
"screenshare opens session 3" report.
"""
    global CLIENT_ENV
    became_active = False
    previous = None
    with SESSIONS_COND:
        if link.dead:
            return False
        if link.number is None:
            remembered = (INSTANCE_NUMBERS.get(link.instance)
                          if link.instance else None)
            if link.instance:
                previous = INSTANCE_LINKS.get(link.instance)
                if previous is link:
                    previous = None
                if previous is not None and previous.dead:
                    previous = None
                if previous is None and remembered:
                    # The registry callback may not have run yet: a dead link
                    # can still occupy its number (and the active slot).  It is
                    # still this client's old link, so resume it instead of
                    # opening a new inactive session behind the stale one.
                    occupant = SESSIONS.get(remembered[0])
                    if (occupant is not None
                            and occupant.instance == link.instance):
                        previous = occupant
            if previous is not None and previous.number is not None:
                # Keep the number the user already knows (and any browser tab
                # that still points at that session).
                link.number = previous.number
                link.resumed = True
                if SESSIONS.get(previous.number) is previous:
                    del SESSIONS[previous.number]
            elif remembered:
                # The old link may already have been reaped by _link_died.
                # Remember the number beyond the connection so a quick
                # reconnect still resumes session 2 instead of creating 3.
                number = remembered[0]
                occupant = SESSIONS.get(number)
                if occupant is None or (occupant.instance == link.instance
                                        and occupant.dead):
                    if occupant is not None:
                        del SESSIONS[number]
                    link.number = number
                    link.resumed = True
            if link.number is None:
                # Never overwrite a live session if a remembered number was
                # rejected or a fake/old client left the counter behind.
                while True:
                    SESSION_COUNTER[0] += 1
                    if SESSION_COUNTER[0] not in SESSIONS:
                        break
                link.number = SESSION_COUNTER[0]
        SESSIONS[link.number] = link
        if link.instance:
            INSTANCE_LINKS[link.instance] = link
            INSTANCE_NUMBERS[link.instance] = (link.number, time.monotonic())
            if len(INSTANCE_NUMBERS) > INSTANCE_NUMBER_LIMIT:
                # Bound a long-lived controller's memory; live instances keep
                # their entry because their link is in INSTANCE_LINKS.
                stale = [key for key in INSTANCE_NUMBERS
                         if key not in INSTANCE_LINKS]
                excess = len(INSTANCE_NUMBERS) - INSTANCE_NUMBER_LIMIT
                for key in sorted(stale,
                                  key=lambda k: INSTANCE_NUMBERS[k][1])[:excess]:
                    INSTANCE_NUMBERS.pop(key, None)
        was_active = previous is not None and CURRENT_LINK[0] is previous
        if CURRENT_LINK[0] is None or was_active:
            CURRENT_LINK[0] = link
            CLIENT_ENV = link.env or {}
            became_active = True
        SESSIONS_COND.notify_all()
    if previous is not None:
        # Suppress its "Client disconnected." note and its registry callback:
        # the replacement is already registered and active.
        previous.on_dead = None
        previous.close()
    return became_active


def _link_died(link):
    """A session's connection ended: drop it and make another one active."""
    global CLIENT_ENV, PENDING_INPUT
    if STOPPING:
        return
    replacement = None
    with SESSIONS_COND:
        if SESSIONS.get(link.number) is link:
            del SESSIONS[link.number]
        if link.instance and INSTANCE_LINKS.get(link.instance) is link:
            # Only the current connection for this client owns the mapping; a
            # late death of a replaced link must not erase its successor.
            del INSTANCE_LINKS[link.instance]
        if CURRENT_LINK[0] is link:
            # Oldest *live* session: another one that died but whose callback
            # is still waiting for the lock must not be picked (the user would
            # see a bogus "now active" for a dead session).
            replacement = next((SESSIONS[n] for n in sorted(SESSIONS)
                                if not SESSIONS[n].dead), None)
            CURRENT_LINK[0] = replacement
            if replacement is not None:
                CLIENT_ENV = replacement.env or {}
            else:
                CLIENT_ENV = {}
        SESSIONS_COND.notify_all()
    if PENDING_LINK[0] is link:
        # Commands typed while this session was running belong to it. Running
        # them on whichever session takes over could hit the wrong machine.
        had_pending = bool(PENDING_INPUT)
        PENDING_INPUT = ''
        PENDING_LINK[0] = None
        if had_pending:
            _async_print("[i] Discarded a command typed for session {} - it "
                         "disconnected.".format(link.number))
    if replacement is not None:
        _async_print("[+] Session {} is now active ({}). "
                     "'session' lists all sessions.".format(
                         replacement.number, _fmt_addr(replacement.addr)))


def _wait_for_session():
    """Block until a client is connected.

While waiting, complete lines are read as they are typed: 'exit'/'quit'
leave the controller right away (before, they sat in the terminal queue and
caused a surprise shutdown once a client connected), and any other command
is queued for that client instead of being replayed as if just typed.
Returns (link, leave); leave=True means the user typed exit/quit or
stdin was closed."""
    global WAIT_FRAGMENT
    while True:
        eof = False
        with SESSIONS_COND:
            if CURRENT_LINK[0] is not None:
                # A partial line typed before the client connected was never
                # entered; do not let it merge with a later command.
                WAIT_FRAGMENT = ''
                return CURRENT_LINK[0], False
            # The timeout keeps Ctrl+C responsive on Windows consoles; it never
            # runs while commands are being served.
            SESSIONS_COND.wait(0.2)
            lines = _poll_waiting_lines()
            if lines is None:
                eof = True
                lines = []
        if eof:
            print("[i] Standard input closed - leaving the controller "
                  "(clients keep running).")
            return None, True
        # Print/queue outside the lock: a slow terminal must never block the
        # accept thread that wants to register a new session.
        for line in lines:
            text = line.strip()
            if text in ('exit', 'quit'):
                return None, True
            if _handle_local_command(text):
                continue
            if text:
                QUEUED_COMMANDS.append(text)
        # Commands sent from the browser are handled by the GUI dispatcher
        # thread (started with the dashboard): local commands answer here
        # through it, the rest waits in the prompt queue for the first client.
        # This loop no longer touches GUI_PENDING_COMMANDS, so a line is never
        # consumed twice.


def _print_sessions():
    with SESSIONS_COND:
        current = CURRENT_LINK[0]
        rows = [(number, SESSIONS[number]) for number in sorted(SESSIONS)
                if not SESSIONS[number].dead]
    if not rows:
        print("[+] No sessions connected.")
        return
    print("[+] Sessions:")
    for number, link in rows:
        marker = 'active  ' if link is current else '        '
        print("     {}. {} {:<36} {:>22}  jobs: {}".format(
            number, marker, _session_env_label(link),
            _fmt_addr(link.addr), len(link.jobs())))
    print("[+] 'connect session <number>' (or 'session <number>') switches to that session.")


def _switch_session(number):
    """Make session `number` active. Returns (link, error_text)."""
    global CLIENT_ENV
    with SESSIONS_COND:
        link = SESSIONS.get(number)
        if link is None:
            return None, "[!] No session {}. Type 'session' to list them.".format(number)
        if link.dead:
            return None, "[!] Session {} just disconnected. Type 'session' to list them.".format(number)
        if CURRENT_LINK[0] is link:
            return link, None
        CURRENT_LINK[0] = link
        CLIENT_ENV = link.env or {}
    return link, None


def _send_exit_request(link, number):
    """Ask one client to stop for good (its reconnect loop then ends). Returns
the Op, or None when the connection dropped while sending."""
    op = Op('simple', next_request_id(), label='exit session {}'.format(number))
    link.add(op)
    try:
        link.send({'type': 'exit', 'id': op.id})
    except OSError:
        link.mark_lost()
        return None
    return op


def _wait_stopped(pairs, timeout):
    """Wait (bounded - a wedged client must never park the prompt) until every
(link, op) pair stopped. 'Stopped' means the client acknowledged the exit
(its goodbye output) or the connection already ended. Returns the count."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if all(link.dead or op.done.is_set() for link, op in pairs):
            break
        time.sleep(0.05)
    return sum(1 for link, op in pairs if link.dead or op.done.is_set())


def _settle_dying_prompt(link):
    """After a stop request the served session may still be closing: give the
EOF a moment (bounded - this never hangs) so the prompt is not left
reading from a dying connection and eating the next command."""
    if link.dead:
        return
    deadline = time.monotonic() + 1.5
    while not link.dead and time.monotonic() < deadline:
        time.sleep(0.02)


def _stop_all_sessions(timeout=3.0):
    """'exit session all': stop every client session on this controller.

    With multiple servers on one client, the client process may keep serving
    its other controller links; only this controller's links are ended."""
    with SESSIONS_COND:
        targets = [(number, SESSIONS[number]) for number in sorted(SESSIONS)
                   if not SESSIONS[number].dead]
    if not targets:
        print("[+] No sessions connected.")
        return
    waiting = []
    for number, link in targets:
        op = _send_exit_request(link, number)
        if op is not None:
            waiting.append((link, op))
    stopped = _wait_stopped(waiting, timeout)
    print("[+] {}/{} client session(s) stopped - they will not reconnect "
          "to this controller. It stays running ('exit' or Ctrl+C leaves "
          "it); a client may still serve its other servers.".format(
              stopped, len(targets)))


def _shutdown_sessions():
    """Close every session on exit (clients then reconnect on their own)."""
    global STOPPING
    STOPPING = True
    with SESSIONS_COND:
        links = list(SESSIONS.values())
        SESSIONS.clear()
        INSTANCE_LINKS.clear()
        INSTANCE_NUMBERS.clear()
        CURRENT_LINK[0] = None
        SESSIONS_COND.notify_all()
    for link in links:
        link.close()


def _tune_link_socket(sock):
    """Low latency and dead-client detection (a powered-off VM sends no FIN).

Without keepalives a session whose machine vanished would look alive
forever - and a foreground command would wait for a reply that can never
arrive. This only sets socket options; it costs nothing per command."""
    # select() only promises that *some* buffer space is free; the blocking
    # send() after it can still park inside the kernel for ~15 minutes when the
    # peer stopped reading. A short send timeout turns that into a clean
    # OSError (the caller drops the link) and leaves recv semantics alone.
    try:
        if os.name == 'nt':
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO,
                            SEND_TIMEOUT * 1000)              # Windows: milliseconds
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO,
                            struct.pack('ll', SEND_TIMEOUT, 0))   # POSIX: timeval
    except OSError:
        pass
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    # Large kernel buffers keep a fast LAN/VMware transfer from stalling on
    # small window updates.  Best effort: some platforms cap the value.
    for option in (socket.SO_SNDBUF, socket.SO_RCVBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, option, SOCKET_BUFFER)
        except OSError:
            pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        return
    # Each knob independently: macOS has TCP_KEEPALIVE (idle) plus
    # TCP_KEEPINTVL/TCP_KEEPCNT, Linux has TCP_KEEPIDLE+INTVL+CNT. The old
    # if/elif left a vanished Mac with the default 75 s interval and count 8,
    # so its commands waited ~10 minutes instead of ~15 seconds.
    if hasattr(socket, 'TCP_KEEPIDLE'):            # Linux
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, KEEPALIVE_IDLE)
        except OSError:
            pass
    if hasattr(socket, 'TCP_KEEPALIVE'):           # macOS (legacy name for idle)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPALIVE, KEEPALIVE_IDLE)
        except OSError:
            pass
    if hasattr(socket, 'TCP_KEEPINTVL'):
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, KEEPALIVE_INTERVAL)
        except OSError:
            pass
    if hasattr(socket, 'TCP_KEEPCNT'):
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, KEEPALIVE_COUNT)
        except OSError:
            pass
    if os.name == 'nt':
        try:
            sock.ioctl(socket.SIO_KEEPALIVE_VALS,
                       (1, KEEPALIVE_IDLE * 1000, KEEPALIVE_INTERVAL * 1000))
        except (AttributeError, OSError):
            pass


# ---------------------------------------------------------------------------
# Interactive shell ("shell" command): shellcontrol.py injected here. A
# temporary listener opens, the client connects a fresh PTY to it, and this
# terminal switches to raw mode and pipes keystrokes until the session ends.
# ---------------------------------------------------------------------------

SHELL_PORT = 0                  # 0 = pick a free port; set a fixed one behind a firewall
SHELL_ACCEPT_TIMEOUT = 35       # a tunnel's second connection can be slow to appear
SHELL_ESCAPE = b'\x1d'          # Ctrl+] here: force the shell session closed
SHELL_CHANNELS = queue.Queue(maxsize=8)  # http/https shell channels on PORT


def get_terminal_size():
    try:
        size = os.get_terminal_size()
        return size.lines, size.columns
    except OSError:
        return 24, 80


def _shell_backspace_byte(client_os):
    """The byte the client's PTY erases with: 0x7f on Unix, 0x08 on Windows."""
    if client_os in ('linux', 'macos', 'ios', 'android'):
        return b'\x7f'
    return b'\x08'


_SHELL_WIN_STDIN_TABLES = {}


def _shell_windows_stdin_table(erase):
    """Cached 256-byte translation table for Windows console input."""
    table = _SHELL_WIN_STDIN_TABLES.get(erase)
    if table is None:
        buf = bytearray(range(256))
        buf[0x0a] = 0x0d       # lone LF -> CR
        buf[0x08] = erase      # BS  -> destination erase byte
        buf[0x7f] = erase      # DEL -> destination erase byte
        table = bytes(buf)
        _SHELL_WIN_STDIN_TABLES[erase] = table
    return table


def _shell_windows_stdin_bytes(data, client_os=None):
    """Translate raw terminal bytes to what a Windows console PTY expects.

    Enter reaches a byte reader as CR or LF (or CRLF); send one CR so a Unix
    client gets exactly one NL and a Windows console gets exactly one Enter.
    Both backspace bytes become the destination's erase byte.

    CRLF collapse and translation run in C instead of a per-byte Python loop;
    the result is byte-identical to the previous implementation.
    """
    if not data:
        return b''
    erase = 0x7f if client_os in ('linux', 'macos', 'ios', 'android') else 0x08
    data = bytes(data)
    if b'\r\n' in data:
        data = data.replace(b'\r\n', b'\r')
    return data.translate(_shell_windows_stdin_table(erase))


def _shell_stdout(data):
    """Portable stdout write - survives redirected stdout."""
    try:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    except Exception:
        os.write(sys.stdout.fileno(), data)


class _CRLFNormalizer(object):
    """Turn the client PTY's CRLF into LF while output post-processing is on.

A Unix shell PTY already maps NL to CRLF.  The controller keeps
OPOST|ONLCR enabled so a bare NL (and its own diagnostic lines) renders
correctly, so passing CRLF through unchanged produced CR CR LF.  One
trailing CR is held back because a read can split the pair.
"""

    def __init__(self):
        self.pending = b''

    def feed(self, data):
        data = self.pending + data
        self.pending = b''
        if data.endswith(b'\r'):
            self.pending = b'\r'
            data = data[:-1]
        return data.replace(b'\r\n', b'\n')

    def flush(self):
        data, self.pending = self.pending, b''
        return data


class _ShellInputWriter(object):
    """Send keystrokes from a daemon thread.

    A blocked/proxied tunnel send must never freeze the controller's keyboard
    loop: while a write is stalled the user must still be able to press Ctrl+]
    (or keep seeing client output).  The bounded buffer also stops a huge
    paste from exhausting memory; Ctrl+C cancels queued input and jumps
    ahead of a paste, so an interrupt is not stuck behind typed text.

    Sends are bounded: a raw socket has SO_SNDTIMEO set by
    _tune_link_socket(), and this thread additionally gives up when no byte
    has moved for SEND_STALL_TIMEOUT seconds.  A dead link therefore shuts
    the socket down instead of parking this writer (and its buffer) forever.
    """
    MAX_PENDING = 4 * 1024 * 1024

    def __init__(self, conn):
        self.conn = conn
        self.stop = threading.Event()
        self.failed = threading.Event()
        self.dropped = 0
        self._cond = threading.Condition()
        self._parts = deque()            # queued keystroke chunks (FIFO)
        self._pending = 0                # bytes in _parts
        self._ctrl = 0                   # pending Ctrl+C presses (priority)
        self.thread = threading.Thread(target=self._run,
                                       name='shell-input-writer', daemon=True)
        self.thread.start()

    def send(self, data):
        if not data or self.failed.is_set():
            return
        last_ctrl = data.rfind(b'\x03')
        with self._cond:
            if last_ctrl >= 0:
                # Ctrl+C cancels the line; discard paste that was queued
                # before it so old characters do not trail the fresh prompt.
                self._parts.clear()
                self._pending = 0
                self._ctrl = min(self._ctrl + data.count(b'\x03'), 64)
                data = data[last_ctrl + 1:]
            if data:
                room = max(0, self.MAX_PENDING - self._pending)
                take = min(len(data), room)
                if take:
                    self._parts.append(data[:take])
                    self._pending += take
                if take < len(data):
                    self.dropped += len(data) - take
            self._cond.notify()

    def _send_all(self, data):
        """Send one chunk, aborting if the link stops accepting bytes."""
        view = memoryview(data)
        last_progress = time.time()
        while view and not self.stop.is_set():
            try:
                sent = self.conn.send(view[:65536])
            except (socket.timeout, TimeoutError, BlockingIOError):
                # The write may have partially succeeded; stop the writer
                # rather than retrying and duplicating keystrokes.
                return False
            except (OSError, ValueError):
                return False
            if sent:
                view = view[sent:]
                last_progress = time.time()
                continue
            if time.time() - last_progress > SEND_STALL_TIMEOUT:
                return False
            time.sleep(0.02)
        return not view

    def _run(self):
        while not self.stop.is_set():
            with self._cond:
                while (not self.stop.is_set() and not self._ctrl
                       and not self._parts):
                    self._cond.wait(0.2)
                if self.stop.is_set():
                    return
                if self._ctrl:
                    # Ctrl+C first: queued paste must not delay an interrupt.
                    self._ctrl -= 1
                    data = b'\x03'
                else:
                    data = self._parts.popleft()
                    self._pending -= len(data)
            try:
                ok = self._send_all(data)
            except Exception:
                ok = False
            if not ok:
                self.failed.set()
                try:
                    self.conn.shutdown(socket.SHUT_RDWR)
                except (OSError, ValueError):
                    pass
                return

    def close(self, wait=0.25):
        with self._cond:
            self.stop.set()
            self._cond.notify()
        try:
            self.thread.join(wait)
        except Exception:
            pass


def _shell_session_unix(conn, client_os=None):
    """Raw-mode pipeline: this terminal <-> the client's PTY (shellcontrol.py).

client_os lets Backspace use the byte the destination PTY expects: a Unix
PTY normally erases with 0x7f, a Windows console with 0x08."""
    import termios
    import tty

    fd = sys.stdin.fileno()
    try:
        old = termios.tcgetattr(fd)
    except termios.error as e:                  # not a terminal for termios
        print("\n[!] The shell needs a real terminal: {}".format(e))
        return
    try:
        tty.setraw(fd, termios.TCSANOW)         # TCSANOW: don't discard pending input
        try:
            # Raw input must not imply raw *output*.  Without OPOST/ONLCR a
            # client shell's newline moves down but leaves the cursor in the
            # old column, so prompts and command output overwrite each other.
            # Keep output post-processing on; only input is raw.
            attrs = termios.tcgetattr(fd)
            attrs[1] |= termios.OPOST | termios.ONLCR
            termios.tcsetattr(fd, termios.TCSANOW, attrs)
        except (AttributeError, termios.error):
            pass
        writer = _ShellInputWriter(conn)
        normalizer = _CRLFNormalizer()
        if client_os == 'windows':
            # A Windows client's ConPTY may have drawn its prompt before this
            # channel was ready; one Enter makes it redraw immediately.
            writer.send(b'\r')
        while True:
            if writer.failed.is_set():
                break
            readable, _, _ = select.select([conn, sys.stdin], [], [])
            if sys.stdin in readable:
                data = os.read(fd, 4096)
                if not data:
                    break
                if SHELL_ESCAPE in data:        # Ctrl+]: leave from this side
                    before = data.split(SHELL_ESCAPE, 1)[0]
                    if before:
                        writer.send(before)
                    print("\n[+] Shell session closed (Ctrl+]).")
                    break
                if client_os == 'windows':
                    # Also collapse CRLF and lone LF: a Unix paste can carry
                    # either, and two line endings would submit an extra empty
                    # command to the Windows console.
                    data = _shell_windows_stdin_bytes(data, client_os)
                elif client_os:
                    data = data.replace(b'\x08', _shell_backspace_byte(client_os))
                writer.send(data)
            if conn in readable:
                data = conn.recv(RECV_CHUNK)
                if not data:                    # shell exited on the client
                    break
                _shell_stdout(normalizer.feed(data))
    except (KeyboardInterrupt, OSError, termios.error):
        pass
    finally:
        try:
            _shell_stdout(normalizer.flush())
        except (UnboundLocalError, NameError):
            pass
        try:
            writer.close()
            if writer.dropped:
                _shell_stdout(("\r\n[i] Dropped {} bytes of shell input: the "
                               "link was slower than the paste.\r\n"
                               .format(writer.dropped)).encode('utf-8', 'replace'))
        except UnboundLocalError:
            pass
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
        except (OSError, termios.error):
            pass


def _windows_stdin_usable():
    """Windows: stdin is a console or pipe, not a redirected disk file.

    Native Windows Python sees MinTTY's stdin as a pipe, so isatty() is
    False even though keystrokes are available.  Allowing FILE_TYPE_CHAR
    and FILE_TYPE_PIPE lets that setup reach the stdin byte reader, while
    still rejecting `controller.py < script.txt` (FILE_TYPE_DISK).
    """
    try:
        import ctypes
        import msvcrt

        handle = msvcrt.get_osfhandle(sys.stdin.fileno())
        if handle == -1:
            return False
        k32 = ctypes.windll.kernel32
        k32.GetFileType.argtypes = [ctypes.c_void_p]
        k32.GetFileType.restype = ctypes.c_uint32
        return k32.GetFileType(handle) in (2, 3)   # FILE_TYPE_CHAR / PIPE
    except Exception:
        return False


def _interactive_stdin_ok():
    """True when the controller has an input source a shell can use."""
    try:
        if sys.stdin is not None and sys.stdin.isatty():
            return True
    except (AttributeError, OSError, ValueError):
        pass
    return os.name == 'nt' and _windows_stdin_usable()


def _shell_session_windows_stdin(conn, client_os=None):
    """Windows fallback for a non-console stdin (MSYS2/MinTTY, redirection).

    msvcrt.kbhit() only works with a real Win32 console input handle.  Inside
    MinTTY, or when stdin is redirected, GetConsoleMode() fails and the key
    loop would spin forever with a blank screen.  Read raw bytes from file
    descriptor 0 instead; the client's PTY still performs the echo, so the
    controller must not echo locally.
    """
    import ctypes
    import msvcrt

    stop = threading.Event()
    writer = _ShellInputWriter(conn)
    try:
        fd = sys.stdin.fileno()
    except (AttributeError, OSError, ValueError):
        print("\n[!] The shell needs readable stdin.")
        writer.close()
        return
    old_mode = None
    try:
        # Stop the CRT from translating CR/LF or treating Ctrl+Z as EOF.
        # Remember the old mode: fd 0 is shared with the controller prompt
        # that takes over after the shell session ends.
        old_mode = msvcrt.setmode(fd, os.O_BINARY)
    except (AttributeError, OSError, ValueError):
        pass

    k32 = ctypes.windll.kernel32
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k32.WaitForSingleObject.restype = ctypes.c_uint32
    k32.PeekNamedPipe.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
    k32.PeekNamedPipe.restype = ctypes.c_int
    try:
        in_handle = msvcrt.get_osfhandle(fd)
    except (AttributeError, OSError, ValueError):
        in_handle = None

    def pump():
        try:
            while not stop.is_set():
                data = conn.recv(RECV_CHUNK)
                if not data:                # shell exited on the client
                    break
                _shell_stdout(data)
        except (OSError, ValueError):
            pass
        finally:
            stop.set()

    def read_keys():
        try:
            while not stop.is_set():
                if in_handle is not None:
                    # Peek first, then read exactly the bytes already
                    # available.  A blocking os.read() on a Windows pipe
                    # cannot be interrupted: after Ctrl+] that thread would
                    # stay parked and steal keystrokes from the controller
                    # prompt that takes over next.
                    available = ctypes.c_uint32(0)
                    if not k32.PeekNamedPipe(
                            in_handle, None, 0, None,
                            ctypes.byref(available), None):
                        break               # pipe closed / not a pipe
                    if available.value == 0:
                        stop.wait(0.05)
                        continue
                    data = os.read(fd, min(4096, available.value))
                else:
                    data = os.read(fd, 4096)
                if not data:
                    break
                if SHELL_ESCAPE in data:    # Ctrl+]: leave from this side
                    before = data.split(SHELL_ESCAPE, 1)[0]
                    if before:
                        writer.send(_shell_windows_stdin_bytes(before,
                                                               client_os))
                    _shell_stdout(b"\r\n[+] Shell session closed (Ctrl+]).\r\n")
                    break
                writer.send(_shell_windows_stdin_bytes(data, client_os))
        except (OSError, ValueError):
            pass
        finally:
            stop.set()

    out_thread = threading.Thread(target=pump, daemon=True,
                                  name='shell-output')
    out_thread.start()
    key_thread = threading.Thread(target=read_keys, daemon=True,
                                  name='shell-keys')
    key_thread.start()
    # Force the client to redraw its prompt even if the first frame was
    # produced before this terminal was ready.  Only Windows clients need
    # it; a Unix login shell already draws its own prompt.
    if client_os == 'windows':
        writer.send(b'\r')
    try:
        while not stop.is_set() and not writer.failed.is_set():
            stop.wait(0.2)
    except KeyboardInterrupt:
        # A non-console terminal may still deliver Ctrl+C as a signal; pass
        # it on as keystrokes instead of leaving the remote shell.
        writer.send(b'\x03')
        while not stop.is_set() and not writer.failed.is_set():
            stop.wait(0.2)
    finally:
        stop.set()
        writer.close()
        # The reader notices stop within one WaitForSingleObject tick; join
        # briefly so restoring the CRT mode cannot race a pending read.
        try:
            key_thread.join(0.5)
        except Exception:
            pass
        if old_mode is not None:
            try:
                msvcrt.setmode(fd, old_mode)
            except (OSError, ValueError):
                pass
        if writer.dropped:
            print("\n[i] Dropped {} bytes of shell input: the link was "
                  "slower than the paste.".format(writer.dropped))


def _shell_session_windows(conn, client_os=None):
    """Windows console equivalent: read keys with msvcrt, print the replies.

Enter is sent as a lone CR (ICRNL turns it into one NL on a Unix client,
and it is Enter on a Windows console). Backspace is 0x7f for Unix clients
and 0x08 for Windows ones."""
    import ctypes
    import msvcrt

    k32 = ctypes.windll.kernel32
    # Declare the 64-bit handle signatures explicitly: ctypes defaults to a
    # 32-bit int return and 32-bit integer arguments, which can truncate a
    # console handle and make GetConsoleMode/SetConsoleMode fail or touch the
    # wrong handle.
    k32.GetStdHandle.argtypes = [ctypes.c_uint32]
    k32.GetStdHandle.restype = ctypes.c_void_p
    k32.GetConsoleMode.argtypes = [ctypes.c_void_p,
                                   ctypes.POINTER(ctypes.c_uint32)]
    k32.GetConsoleMode.restype = ctypes.c_int
    k32.SetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k32.SetConsoleMode.restype = ctypes.c_int

    handle = k32.GetStdHandle(0xFFFFFFF6)       # STD_INPUT_HANDLE (-10)
    mode = ctypes.c_uint()
    if not handle or not k32.GetConsoleMode(handle, ctypes.byref(mode)):
        # MinTTY/MSYS2, a pipe, or any other redirected stdin: there is no
        # console input handle, so msvcrt would never see a keystroke.
        _shell_session_windows_stdin(conn, client_os)
        return
    # Disable ENABLE_PROCESSED_INPUT so Ctrl+C is delivered as input.
    k32.SetConsoleMode(handle, mode.value & ~0x0001)

    # Enable ENABLE_VIRTUAL_TERMINAL_PROCESSING on the console so the client's
    # ANSI output (colours, cursor moves, clear screen) renders properly.
    out_handle = k32.GetStdHandle(0xFFFFFFF5)   # STD_OUTPUT_HANDLE (-11)
    out_mode = ctypes.c_uint()
    vt_enabled = bool(out_handle and
                      k32.GetConsoleMode(out_handle, ctypes.byref(out_mode)))
    if vt_enabled:
        k32.SetConsoleMode(out_handle, out_mode.value | 0x0004)

    stop = threading.Event()
    writer = _ShellInputWriter(conn)

    def pump():
        try:
            while not stop.is_set():
                data = conn.recv(RECV_CHUNK)
                if not data:
                    break
                _shell_stdout(data)
        except OSError:
            pass
        finally:
            stop.set()

    threading.Thread(target=pump, daemon=True).start()
    # Redraw the prompt in case the client produced its first frame before
    # this console was ready; a lone CR is Enter on both clients.  Only a
    # Windows client needs the nudge.
    if client_os == 'windows':
        writer.send(b'\r')

    # Windows scan codes -> ANSI escape sequences
    arrow_map = {
        'H': b'\x1b[A',     # Up
        'P': b'\x1b[B',     # Down
        'M': b'\x1b[C',     # Right
        'K': b'\x1b[D',     # Left
        'S': b'\x1b[3~',    # Delete
        'G': b'\x1b[H',     # Home
        'O': b'\x1b[F',     # End
    }

    try:
        while not stop.is_set() and not writer.failed.is_set():
            if not msvcrt.kbhit():
                time.sleep(0.005)
                continue
            ch = msvcrt.getwch()
            if ch in ('\x00', '\xe0'):
                seq = arrow_map.get(msvcrt.getwch())
                if seq:
                    writer.send(seq)
                continue
            if ch == '\x1d':                    # Ctrl+]: leave from this side
                print('\n[+] Shell session closed (Ctrl+]).')
                break
            if ch == '\r':
                # One CR: ICRNL makes it one NL on Unix, and it is Enter on
                # Windows. Sending CRLF submitted an extra empty line on Unix.
                writer.send(b'\r')
            elif ch in ('\x08', '\x7f'):        # Backspace
                writer.send(_shell_backspace_byte(client_os))
            elif ch == '\x03':                  # Ctrl+C (if delivered)
                writer.send(b'\x03')
            else:
                writer.send(ch.encode('utf-8', 'replace'))
    except (KeyboardInterrupt, OSError):
        pass
    finally:
        stop.set()
        writer.close()
        if writer.dropped:
            print("\n[i] Dropped {} bytes of shell input: the link was "
                  "slower than the paste.".format(writer.dropped))
        k32.SetConsoleMode(handle, mode.value)
        if vt_enabled:
            k32.SetConsoleMode(out_handle, out_mode.value)


def run_shell_session(conn, client_os=None):
    """Terminal-size handshake, then pipe this terminal to the client's PTY."""
    try:
        _tune_link_socket(conn)             # a vanished client errors in ~15 s
        rows, cols = get_terminal_size()
        conn.sendall(struct.pack('!HH', rows, cols))
    except OSError:
        print("[!] The client's shell connection went away.")
        return
    if os.name == 'nt':
        _shell_session_windows(conn, client_os)
    else:
        _shell_session_unix(conn, client_os)


def start_interactive_shell(link):
    """Open an interactive shell on the client (shellcontrol.py, injected).

The shell always reuses the public endpoint the client already reached:
raw TCP/TLS opens a second connection with an authenticated CMON2 line,
while HTTP/HTTPS/WebSocket uses /shell on the same listener.  No temporary
listener is created, so the same code works on a LAN, through a VMware NAT,
and through a Pinggy/ngrok TCP or HTTP tunnel.  Type 'exit' (or Ctrl+D) in
that shell to return to this prompt; press Ctrl+] here to force it closed.
Returns False only when the client's main connection is gone."""
    global SHELL_ACTIVE
    if not _interactive_stdin_ok():
        print("[!] The interactive shell needs a real terminal (stdin is not a TTY).")
        return True
    STOP_REQUEST.clear()                # a stray Ctrl+Z must not stop a later job

    op = None
    token = secrets.token_urlsafe(24)
    try:
        # A stale channel from an earlier timed-out request must not be
        # mistaken for this shell.  The token check below is the real guard;
        # closing stale adapters also keeps their descriptors from leaking.
        while True:
            try:
                stale = SHELL_CHANNELS.get_nowait()
            except queue.Empty:
                break
            try:
                stale[0].close()
            except (OSError, IndexError):
                pass

        # The answer to this request (a refusal, e.g. "a shell is already
        # running") arrives on the reader thread like any other answer.
        op = link.add(Op('simple', next_request_id(), label='interactive shell'))
        try:
            link.send({'type': 'shell', 'id': op.id, 'token': token,
                       'version': 2})
        except OSError:
            link.mark_lost()
            return False

        print("[+] Opening an interactive shell on the client...")
        conn = None
        addr = None
        deadline = time.time() + SHELL_ACCEPT_TIMEOUT
        while conn is None:
            if link.dead:
                return False
            if op.done.is_set():            # the client refused (see the note above)
                flush_async()
                return True
            remaining = deadline - time.time()
            if remaining <= 0:
                print("[!] The client did not open the shell channel. "
                      "A tunnel may have dropped the second connection.")
                return True
            try:
                candidate, candidate_addr, candidate_token = SHELL_CHANNELS.get(
                    timeout=min(0.2, remaining))
            except (queue.Empty, ValueError):
                continue
            if not candidate_token or not secrets.compare_digest(
                    str(candidate_token), token):
                # A shell channel must prove it belongs to this control link.
                # Address matching alone is useless behind a tunnel, where
                # every connection appears to come from 127.0.0.1.
                try:
                    candidate.close()
                except OSError:
                    pass
                print("[!] Refused an unauthenticated shell connection.")
                continue
            conn, addr = candidate, candidate_addr

        client_os = ((link.env or {}).get('os') or '').lower()
        print("[+] Shell connected from {} - everything you type now goes to".format(addr))
        if client_os == 'windows':
            print("    the client's shell. Type 'exit' there to come back "
                  "(Ctrl+] forces it closed).")
        else:
            print("    the client's shell. Type 'exit' (or Ctrl+D) there to come back.")
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        SHELL_ACTIVE = True                 # keep background notes off the screen
        try:
            run_shell_session(conn, client_os)
        finally:
            SHELL_ACTIVE = False
            try:
                conn.close()
            except OSError:
                pass
            flush_async()
        print("[+] Interactive shell ended - back at the controller prompt.")
        return True
    except OSError as e:
        print("[!] Shell session failed: {}".format(e))
        return True
    finally:
        STOP_REQUEST.clear()
        if op is not None:
            link.drop(op)                   # the shell session is its own channel


# ---------------------------------------------------------------------------
# Command control: while an operation runs on the client, Ctrl+B moves it to
# the background and Ctrl+Z stops it - both without pressing Enter. On POSIX
# the terminal goes into cbreak mode for that wait (single keys arrive at
# once) while ISIG stays on, so Ctrl+Z still raises SIGTSTP (turned into a
# "stop that" request here) and Ctrl+C still interrupts. On Windows the keys
# are read with msvcrt instead.
# ---------------------------------------------------------------------------

PENDING_INPUT = ''                # type-ahead typed while something was running
PENDING_LINK = [None]             # which session that type-ahead was meant for
STOP_REQUEST = threading.Event()  # set by Ctrl+Z (SIGTSTP) while something runs
DISPATCH_LOCK = threading.Lock()   # one command at a time: terminal or browser
REPL_DISPATCHING = False           # the terminal prompt is inside a command
WAKEUP_R = WAKEUP_W = None        # self-pipe: makes select() obey Ctrl+Z instantly
OP_R = OP_W = None                # self-pipe: the reader thread wakes the prompt


def _make_pipe():
    """A (read, write) pair of non-blocking pipes, or (None, None)."""
    try:
        r, w = os.pipe()
        os.set_blocking(r, False)
        os.set_blocking(w, False)
        return r, w
    except OSError:
        return None, None


def _setup_wakeup():
    """POSIX: Ctrl+Z must stop the running operation *now*.

The terminal delivers Ctrl+Z as SIGTSTP. Python retries an interrupted
select() automatically (PEP 475), so without help the loop would only
notice the request when its timeout expired (up to 300 ms). A self-pipe
wired to signal.set_wakeup_fd() makes select() return the instant the
signal arrives, so the stop request is handled right away."""
    global WAKEUP_R, WAKEUP_W
    if os.name == 'nt':
        return
    WAKEUP_R, WAKEUP_W = _make_pipe()
    if WAKEUP_W is not None:
        try:
            signal.set_wakeup_fd(WAKEUP_W)
        except (AttributeError, OSError, ValueError):
            WAKEUP_R = WAKEUP_W = None


def _setup_op_pipe():
    """The reader thread writes here when an operation finishes, so the prompt
notices at once instead of on its next poll tick. (Not on Windows: select()
cannot watch pipes there, so the prompt polls instead.)"""
    global OP_R, OP_W
    if os.name == 'nt':
        return
    OP_R, OP_W = _make_pipe()


def _wake_main():
    """Wake the prompt's select() from the reader thread."""
    if OP_W is None:
        return
    try:
        os.write(OP_W, b'x')
    except OSError:
        pass


def _drain_op_pipe():
    if OP_R is None:
        return
    try:
        while os.read(OP_R, 4096):
            pass
    except (BlockingIOError, InterruptedError):
        pass
    except OSError:
        pass


def _drain_wakeup():
    """Throw away the wakeup bytes a signal left in the self-pipe."""
    if WAKEUP_R is None:
        return
    try:
        while os.read(WAKEUP_R, 4096):
            pass
    except (BlockingIOError, InterruptedError):
        pass
    except OSError:
        pass


def _handle_tstp(signum, frame):
    """Ctrl+Z: remember the request instead of suspending the controller."""
    STOP_REQUEST.set()


def _poll_keyboard(raw=False):
    """On Windows: the keyboard text typed since the last call ('' = none).
On POSIX nothing is read here - the wait loop reads the terminal itself
(cbreak mode), so keys such as Ctrl+B arrive without pressing Enter.
raw=True leaves backspaces in the text for the caller's line buffer."""
    if os.name != 'nt':
        return ''
    try:
        import msvcrt
    except ImportError:
        return ''
    try:
        if not msvcrt.kbhit():
            return ''
        chars = []
        while msvcrt.kbhit():
            ch = msvcrt.getwch()
            if ch in ('\x00', '\xe0'):      # arrow/function key: skip its code
                msvcrt.getwch()
                continue
            if ch == '\x08' and not raw:    # backspace (raw: caller keeps it)
                if chars:
                    chars.pop()
                continue
            if ch == '\r':
                ch = '\n'
            chars.append(ch)
        return ''.join(chars)
    except OSError:
        return ''


QUEUED_COMMANDS = deque()         # commands typed while waiting for a client
WAIT_FRAGMENT = ''                # partial line from _poll_waiting_lines


def _poll_waiting_lines():
    """Complete lines typed while no client is connected, without blocking.

POSIX reads stdin only when select() says a line arrived (the terminal
echoes it, and canonical mode hands over finished lines only). Windows
reads msvcrt, whose characters the console has already echoed. A partial
line stays buffered until its Enter arrives."""
    global WAIT_FRAGMENT
    if os.name == 'nt':
        chunk = _poll_keyboard(raw=True)
    else:
        try:
            if not select.select([sys.stdin], [], [], 0)[0]:
                return []
            chunk = os.read(sys.stdin.fileno(), 4096).decode('utf-8', 'replace')
        except (OSError, ValueError, AttributeError):
            return []
        if chunk == '':
            # EOF on stdin (Ctrl+D at an empty prompt, /dev/null, a closed
            # pipe). Without this the wait loop spun forever and only left
            # once a client connected.
            return None
    if not chunk:
        return []
    for ch in chunk:
        if ch in ('\x7f', '\x08'):
            WAIT_FRAGMENT = WAIT_FRAGMENT[:-1]
        elif ch == '\r':
            WAIT_FRAGMENT += '\n'
        else:
            WAIT_FRAGMENT += ch
    lines = WAIT_FRAGMENT.split('\n')
    WAIT_FRAGMENT = lines.pop()
    return lines


def read_command_line(link=None, prompt='controller> ', live=True):
    """input('controller> '), but type-ahead caught while an operation was
running - and commands typed while waiting for a client - are used first,
so nothing the user typed is lost.

Type-ahead belongs to the session that was active when it was typed: if
that session died before the prompt returned, the line is discarded
instead of being executed on the replacement session."""
    global PENDING_INPUT, PROMPT_ACTIVE, LIVE_PROMPT
    flush_async()                       # show what the background produced
    if QUEUED_COMMANDS:
        text = QUEUED_COMMANDS.popleft()
        print("{}{}".format(prompt, text))
        return text
    PROMPT_ACTIVE = True
    while PENDING_INPUT:
        line, sep, rest = PENDING_INPUT.partition('\n')
        if not sep:
            # Only an unfinished line (no Enter) typed while an operation ran
            # and then stopped with Ctrl+Z/Ctrl+B. Ctrl+Z is not Enter: never
            # run half a command by surprise.
            PENDING_INPUT = ''
            PENDING_LINK[0] = None
            print("[i] Ignored an unfinished command line: {!r}".format(line))
            break
        origin = PENDING_LINK[0]
        PENDING_INPUT = rest
        if not rest:
            PENDING_LINK[0] = None
        text = line.rstrip('\r').strip()
        if origin is not None and link is not None and origin is not link:
            successor = _successor_link(origin)
            if successor is link:
                # The same client reconnected while this operation was
                # running (screenshare/command).  The machine did not change,
                # so run the typed command on its resumed link instead of
                # throwing it away.
                print("[i] Session {} reconnected; running that command on "
                      "the resumed link.".format(origin.number))
            else:
                print("[i] Discarded a command typed for session {} - it "
                      "disconnected, so it was not sent to session {}.".format(
                          origin.number, link.number))
                continue
        print("{}{}".format(prompt, text))
        return text
    PROMPT_ACTIVE = True
    entered = False
    try:
        # Draw the live transfer rows just above the prompt.  On a pipe the
        # dashboard prints periodic snapshots instead.  The cancel menu
        # passes live=False so its questions are not overwritten.
        LIVE_PROMPT = prompt
        if live:
            _live_begin_prompt(prompt)
        # GNU readline is only used when stdout is a terminal; with the output
        # redirected Python reads plain lines, and then a stray Ctrl+B/Ctrl+Z
        # pressed at the prompt would end up *inside* the command. They mean
        # nothing here (and SIGTSTP is already handled), so drop them.
        try:
            line = input(prompt)
        except EOFError:
            entered = False
            raise
        except BaseException:
            # Ctrl+C prints '^C' and a newline, so the cursor is already one
            # row below the prompt.
            entered = True
            raise
        else:
            entered = True
        if '\x02' in line or '\x1a' in line:
            line = line.replace('\x02', '').replace('\x1a', '')
        return line.strip()
    finally:
        PROMPT_ACTIVE = False
        if live:
            _live_end_prompt(entered)
        flush_async()


def _type_ahead(text, link=None):
    """Echo what the user types while an operation runs and keep it for the
next prompt. The terminal is in cbreak mode, so it does not echo itself -
and escape sequences (arrow keys, function keys) are swallowed.

`link` records which session this text was typed for, so a session that
dies cannot cause its queued command to run on another machine."""
    global PENDING_INPUT
    out = []
    i = 0
    while i < len(text):
        ch = text[i]
        i += 1
        if ch == '\x1b':                        # arrow/function key sequence
            if i < len(text) and text[i] == '[':
                i += 1
                while i < len(text) and not ('@' <= text[i] <= '~'):
                    i += 1
                i += 1
            elif i < len(text) and text[i] == 'O':
                i += 2
            continue
        if ch == '\x7f' or ch == '\x08':        # backspace
            if PENDING_INPUT and not PENDING_INPUT.endswith('\n'):
                PENDING_INPUT = PENDING_INPUT[:-1]
                out.append('\b \b')
            continue
        if ch == '\x15':                        # Ctrl+U: drop the typed line
            keep, sep, tail = PENDING_INPUT.rpartition('\n')
            if tail:
                PENDING_INPUT = keep + sep
                out.append('\b \b' * len(tail))
            continue
        if ch == '\x17':                        # Ctrl+W: drop the last word
            keep, sep, tail = PENDING_INPUT.rpartition('\n')
            trimmed = tail.rstrip(' ')
            word = trimmed.rsplit(' ', 1)[-1]
            removed = len(tail) - len(trimmed) + len(word)
            if removed:
                PENDING_INPUT = PENDING_INPUT[:-removed]
                out.append('\b \b' * removed)
            continue
        if ch == '\r' or ch == '\n':
            PENDING_INPUT += '\n'
            out.append('\n')
            continue
        if ch < ' ':
            continue                            # other control keys: ignore
        PENDING_INPUT += ch
        out.append(ch)
    if not PENDING_INPUT:
        PENDING_LINK[0] = None
    elif PENDING_LINK[0] is None and link is not None:
        PENDING_LINK[0] = link
    if out:
        try:
            sys.stdout.write(''.join(out))
            sys.stdout.flush()
        except Exception:
            pass


def _enter_cbreak():
    """Single keys (Ctrl+B, type-ahead) must arrive without pressing Enter, so
the terminal goes into cbreak mode while an operation runs. ISIG stays on:
Ctrl+C still interrupts and Ctrl+Z still raises SIGTSTP. Returns the saved
terminal settings (None: not a POSIX TTY)."""
    if os.name == 'nt' or not sys.stdin.isatty():
        return None
    try:
        import termios
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        new = list(termios.tcgetattr(fd))
        new[3] = new[3] & ~(termios.ICANON | termios.ECHO)     # lflag
        new[6] = list(new[6])                                  # cc
        new[6][termios.VMIN] = 1
        new[6][termios.VTIME] = 0
        termios.tcsetattr(fd, termios.TCSADRAIN, new)
        return old
    except Exception:
        return None


def _leave_cbreak(old):
    if old is None or os.name == 'nt':
        return
    try:
        import termios
        termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, old)
    except Exception:
        pass


def _handle_keys(typed, op, cancelable=True, backgroundable=True,
                 ctrl_c_leaves=False):
    """React to what the user typed while an operation runs."""
    # Ctrl+Z stops the operation.  Ctrl+C normally stops it too (a running
    # command is not the prompt), but for a persistent upex it means "leave
    # the controller": the app keeps running on the client and only Ctrl+Z /
    # 'stop' (the id-based cancel) may end it.
    ctrl_c = '\x03' in typed
    stop = STOP_REQUEST.is_set() or '\x1a' in typed or ctrl_c
    background = '\x02' in typed                           # Ctrl+B
    text = typed.replace('\x1a', '').replace('\x02', '').replace('\x03', '')
    if text:
        _type_ahead(text, op.link)
    STOP_REQUEST.clear()
    if stop:
        if op.background:
            return
        if ctrl_c and ctrl_c_leaves and '\x1a' not in typed:
            # Leave the controller without cancelling the upex app.  The
            # top-level handler closes the links; the client keeps it alive.
            raise KeyboardInterrupt
        if cancelable:
            op.cancel('Ctrl+C' if ctrl_c else 'Ctrl+Z')
        else:
            print("\n[i] Ctrl+C: this operation cannot be interrupted; "
                  "it will finish on the client.")
        return
    if background and backgroundable:
        op.detach()


def _wait_op_quiet(op):
    """Wait for one operation without touching the keyboard.

Used whenever an operation is started from a background thread (the browser
dashboard's command dispatcher, a GUI worker): those threads must never put
the shared terminal into cbreak mode or read its stdin - only the prompt
thread owns the keyboard. Ctrl+B/Ctrl+Z/type-ahead are terminal features;
background threads simply wait for the answer."""
    link = op.link
    while not op.done.is_set() and not op.background and not link.dead:
        time.sleep(0.05)
    if link.dead:
        return 'dead'
    if op.background:
        return 'background'
    return 'done'


def wait_foreground(op, cancelable=True, backgroundable=True,
                    ctrl_c_leaves=False):
    """Send one request and wait for its answer.

Returns 'done', 'background' (it is still running - the prompt is free
again) or 'dead'.  Called from a thread other than the prompt thread (the
browser GUI dispatcher), it waits quietly instead of taking over the
keyboard.  ``ctrl_c_leaves`` is used by upex: Ctrl+C there leaves the
controller and does not cancel the app (Ctrl+Z still cancels)."""
    if threading.current_thread() is not threading.main_thread():
        return _wait_op_quiet(op)
    link = op.link
    STOP_REQUEST.clear()
    _drain_wakeup()
    _drain_op_pipe()
    watch_stdin = os.name != 'nt' and sys.stdin.isatty()
    old_attrs = _enter_cbreak()
    try:
        # op.done: the client answered. op.background: the user moved it to
        # the background (Ctrl+B) or stopped it (Ctrl+Z) - either way the
        # prompt comes back *now* and the operation is handled as a job.
        # link.dead: the session died in the moment between ask() adding this
        # op and this loop starting - without it the prompt waited forever.
        while not op.done.is_set() and not op.background and not link.dead:
            try:
                typed = ''
                if not watch_stdin:
                    # No terminal to watch (Windows, or stdin is a pipe): poll the
                    # keyboard and the operation's state.
                    # raw=True: a Backspace often arrives in a later 20 ms poll
                    # than the character it erases, so it must be applied to the
                    # real PENDING_INPUT buffer by _type_ahead, not to this batch.
                    typed = _poll_keyboard(raw=True)
                    _handle_keys(typed, op, cancelable, backgroundable,
                                 ctrl_c_leaves)
                    if op.done.is_set() or op.background or link.dead:
                        break
                    time.sleep(0.02)
                    continue

                watch = [sys.stdin]
                if OP_R is not None:
                    watch.append(OP_R)
                if WAKEUP_R is not None:
                    watch.append(WAKEUP_R)
                readable, _, _ = select.select(watch, [], [], 0.2)

                if OP_R is not None and OP_R in readable:
                    _drain_op_pipe()
                if WAKEUP_R is not None and WAKEUP_R in readable:
                    _drain_wakeup()
                    time.sleep(0.001)               # let the Python handler run
                if sys.stdin in readable:
                    try:
                        data = os.read(sys.stdin.fileno(), 4096)
                    except OSError:
                        data = b''
                    if data:
                        typed = data.decode('utf-8', 'replace')
                    else:
                        watch_stdin = False         # stdin closed: keep waiting
                _handle_keys(typed, op, cancelable, backgroundable,
                             ctrl_c_leaves)
            except KeyboardInterrupt:
                if ctrl_c_leaves:
                    # Ctrl+C on a persistent upex: leave the controller and
                    # let the app keep running; do not cancel it.
                    raise
                if cancelable and not op.background:
                    print("\n[+] Interrupted - stopping the running "
                          "operation on the client...")
                    op.cancel('Ctrl+C')
                else:
                    print("\n[i] Ctrl+C: this operation cannot be interrupted; "
                          "it will finish on the client.")
                    continue

    finally:
        _leave_cbreak(old_attrs)

    if link.dead:
        return 'dead'
    if op.background:
        return 'background'
    return 'done'


def ask(link, op, request, cancelable=True, backgroundable=True,
        ctrl_c_leaves=False):
    """Send one request and wait for its answer.

    Returns 'done', 'background' (it is still running - the prompt is free
    again) or 'dead'."""
    request = dict(request)
    request['id'] = op.id
    link.add(op)
    try:
        link.send(request)
    except OSError:
        link.drop(op)
        link.mark_lost()
        return 'dead'
    return wait_foreground(op, cancelable=cancelable,
                           backgroundable=backgroundable,
                           ctrl_c_leaves=ctrl_c_leaves)


def _compact_bytes(value):
    return _human_bytes(value).replace(' ', '')


def _human_bytes(value):
    try:
        value = float(value)
    except (TypeError, ValueError):
        return '?'
    if value < 0:
        return '?'
    for unit in ('B', 'KB', 'MB', 'GB', 'TB', 'PB'):
        if value < 1024.0 or unit == 'PB':
            if unit == 'B':
                return '{:.0f} B'.format(value)
            return '{:.1f} {}'.format(value, unit)
        value /= 1024.0
    return '?'
    
    
def _transfer_done_bytes(op):
    if op.kind == 'download' and op.transfer is not None:
        try:
            return max(0, int(op.transfer.received))
        except (TypeError, ValueError):
            return 0
    try:
        return max(0, int(op.transfer_sent))
    except (TypeError, ValueError):
        return 0


def _transfer_row_text(op):
    direction = 'download' if op.kind == 'download' else 'upload'
    kind = op.transfer_kind or 'pending'
    name = _safe_console_text(op.transfer_name or op.label)
    if op.done.is_set():
        status = 'finished'
    elif op.canceled:
        status = 'canceling'
    elif op.transfer_status == 'starting':
        status = 'starting'
    else:
        status = op.transfer_status
    done = _transfer_done_bytes(op)
    total = op.transfer_total
    if total is None:
        progress = '{} moved / unknown total'.format(_human_bytes(done))
    elif total <= 0:
        progress = '{} moved / empty (100.0%)'.format(_human_bytes(done))
    else:
        percent = min(100.0, 100.0 * done / total)
        progress = '{} / {} ({:.1f}%)'.format(
            _human_bytes(done), _human_bytes(total), percent)
    files = ''
    if op.transfer_files:
        files = ', {} file{}'.format(
            op.transfer_files, '' if op.transfer_files == 1 else 's')
    return '{} {}  {}  [{}; {}{}]'.format(
        direction.upper(), kind, name, status, progress, files)


def _active_transfers(link):
    rows = [op for op in link.snapshot()
            if op.kind in ('upload', 'download') and not op.done.is_set()]
    for op in rows:
        if op.transfer_serial is None:
            op.transfer_serial = next(TRANSFER_SERIAL)
    rows.sort(key=lambda op: (op.transfer_serial, op.id or 0))
    return rows


def _print_transfer_menu(link):
    rows = _active_transfers(link)
    if not rows:
        print("[+] Nothing is uploading or downloading right now.")
        return []
    print("[+] Active transfers (controller-side list; the client sees nothing):")
    for op in rows:
        print("     {}) {}".format(op.transfer_serial, _transfer_row_text(op)))
    print("[+] Cancel one or more with: cancel <number> [<number> ...]")
    return rows


def _parse_cancel_choices(text, serials):
    """Parse stable transfer numbers ('2', '2 3', '2,3', '1-3' or 'all')."""
    available = set(serials)
    text = (text or '').strip().lower()
    if text in ('all', 'a', '*'):
        return sorted(available)
    picks = []
    for token in text.replace(',', ' ').replace(';', ' ').split():
        token = token.lstrip('#')
        if not token:
            continue
        if '-' in token and token.count('-') == 1:
            left, right = token.split('-', 1)
            if left.isdigit() and right.isdigit():
                lo, hi = int(left), int(right)
                if lo <= hi:
                    picks.extend(n for n in range(lo, hi + 1)
                                 if n in available)
                    continue
        if token.isdigit() and int(token) in available:
            picks.append(int(token))
            continue
        return None
    return sorted(set(picks))


def _cancel_transfers(link, argument):
    """Pause the dashboard while the cancel menu and its y/n question run."""
    global LIVE_MENU_ACTIVE
    with LIVE_LOCK:
        LIVE_MENU_ACTIVE = True
        if PROMPT_ACTIVE:
            _live_clear_and_reprompt_locked()
    try:
        _cancel_transfers_menu(link, argument)
    finally:
        with LIVE_LOCK:
            LIVE_MENU_ACTIVE = False


def _cancel_transfers_menu(link, argument):
    """Controller-only cancellation, with one explicit y/n confirmation."""
    rows = _active_transfers(link)
    if not rows:
        print("[+] Nothing is uploading or downloading right now.")
        return
    print("[+] Active transfers (controller-side list; the client sees nothing):")
    serials = [op.transfer_serial for op in rows]
    for op in rows:
        print("     {}) {}".format(op.transfer_serial, _transfer_row_text(op)))
    argument = (argument or '').strip()
    if not argument:
        print("[+] Use 'cancel <number>' (for example, 'cancel 1' or "
              "'cancel 1 3'), or press Enter to keep them.")
        try:
            answer = read_command_line(
                link, prompt='Transfer number(s) (or Enter): ',
                live=False).strip()
        except EOFError:
            answer = ''
        if not answer:
            print("[+] Nothing was canceled.")
            return
        # Accept the documented 'cancel 1' form at this small follow-up
        # prompt as well as a bare '1'.  No transfer is stopped without the
        # explicit y below.
        if answer.lower().startswith('cancel'):
            answer = answer[6:].strip()
        argument = answer
    choices = _parse_cancel_choices(argument, serials)
    if not choices:
        print("[!] Use the numbers shown above, 'all', or ranges like 2-4.")
        return
    chosen = [op for op in rows if op.transfer_serial in choices]
    print("[?] Cancel {}:".format(
        'this transfer' if len(chosen) == 1 else
        'these {} transfers'.format(len(chosen))))
    for op in chosen:
        print("     - {}".format(_transfer_row_text(op)))
    print("[?] Only this controller can stop them; the client is not asked.")
    try:
        answer = read_command_line(
            link, prompt='Cancel now? [y/N]: ', live=False).strip().lower()
    except EOFError:
        answer = ''
    if answer not in ('y', 'yes'):
        print("[+] Nothing was canceled.")
        return
    canceled_any = False
    link.pause_transfer_senders()
    try:
        for op in chosen:
            if op.done.is_set():
                print("[i] Already finished: {}".format(op.transfer_name or op.label))
                continue
            if op.canceled:
                print("[i] Already canceling: {}".format(
                    op.transfer_name or op.label))
                continue
            op.cancel('cancel')
            canceled_any = True
    finally:
        link.resume_transfer_senders()
    if canceled_any:
        print("[+] Cancellation sent for the selected transfer(s).")


def _print_jobs(link):
    jobs = link.jobs()
    if not jobs:
        print("[+] Nothing is running in the background.")
        return
    print("[+] Background operations:")
    for index, op in enumerate(jobs, 1):
        print("     {}. {}".format(index, op.describe()))
    print("[+] 'stop' ends the newest one, 'stop all' ends every one.")
    print("[+] 'cancel' lists uploads/downloads and cancels a chosen one.")


def _stop_jobs(link, which=None):
    """End background operations ('stop', 'stop all', 'stop <number>')."""
    jobs = link.jobs()
    if not jobs:
        print("[+] Nothing is running in the background.")
        return
    if which in (None, '', 'last', 'newest'):
        targets = [jobs[-1]]
    elif which == 'all':
        targets = jobs
    else:
        try:
            index = int(which)
        except ValueError:
            print("[!] Usage: stop [all | <job number>]")
            return
        if not 1 <= index <= len(jobs):
            print("[!] No background operation {}".format(index))
            return
        targets = [jobs[index - 1]]
    link.pause_transfer_senders()
    try:
        for op in targets:
            print("[+] Ending: {}".format(op.describe()))
            op.cancel('stop')
    finally:
        link.resume_transfer_senders()


def _retire_screenshares(link):
    """Only one live stream fits this controller: end background shares first
    (the client stops the old stream before it starts the new one)."""
    now = time.time()
    for op in link.jobs():
        if op.kind != 'screenshare':
            continue
        if not op.stopping:
            print("[+] Ending the background screen share first...")
            op.cancel('stop')
        elif op.stop_sent_at and (now - op.stop_sent_at) > 5:
            # Its closing note never arrived. Stop waiting for it, or it would
            # swallow the frames of the stream that starts now. Its viewer
            # server must be stopped too, or the thread/socket leak.
            if op.viewer is not None:
                op.viewer.stop()
                op.viewer = None
            link.drop(op)


# ---------------------------------------------------------------------------
# upex (upload & execute)
#
# The controller resolves the local file(s), decides whether the optional
# auto.<type> launcher exists, uploads with the normal streamed transfer, then
# sends one 'upex' request.  The client owns the OS-specific compile/run
# details, so a Windows client uses cl/cmd while a Linux or macOS client uses
# gcc/clang and its own shell.  See client.py and csharp/Upex.cs.
# ---------------------------------------------------------------------------

UPEX_APP_TYPES = {
    'py', 'c', 'cpp', 'cs', 'js', 'ts', 'swift', 'sh', 'bat',
    'ps1', 'vbs', 'exe', 'elf', 'macho', 'bin',
}
UPEX_AUTO_TYPES = {'py', 'cs', 'js', 'sh'}
UPEX_AUTO_APP_TYPES = {'py', 'js', 'cs', 'ts', 'sh'}
UPEX_EXTENSIONS = {
    '.py': 'py', '.pyw': 'py',
    '.c': 'c',
    '.cc': 'cpp', '.cpp': 'cpp', '.cxx': 'cpp', '.c++': 'cpp',
    '.cs': 'cs',
    '.js': 'js', '.mjs': 'js', '.cjs': 'js',
    '.ts': 'ts',
    '.swift': 'swift',
    '.sh': 'sh', '.bash': 'sh',
    '.bat': 'bat', '.cmd': 'bat',
    '.ps1': 'ps1',
    '.vbs': 'vbs',
    '.exe': 'exe',
    '.elf': 'elf',
    '.macho': 'macho',
}


def _upex_type_from_name(name):
    return UPEX_EXTENSIONS.get(os.path.splitext(name)[1].lower(), '')


def _upex_os_name(link):
    env = link.env or {}
    return str(env.get('os') or '').strip().lower()


def _upex_detect_type(path):
    """Detect a type from the extension, then from file magic/shebang.

    A bare executable is classified as 'bin' regardless of the *active*
    session's OS.  For '-all' the type must not depend on one target: a Unix
    executable should still run on the Linux sessions and fail only on Windows.
    The client applies the final OS check (a 'bin' on Windows is rejected with
    a clear message)."""
    by_name = _upex_type_from_name(os.path.basename(path))
    if by_name:
        return by_name
    try:
        with open(path, 'rb') as f:
            head = f.read(160)
    except OSError:
        return 'unknown'
    if head.startswith(b'\x7fELF'):
        return 'elf'
    if head[:4] in (b'\xfe\xed\xfa\xce', b'\xce\xfa\xed\xfe',
                    b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe',
                    b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca'):
        return 'macho'
    if head.startswith(b'MZ'):
        return 'exe'
    if head.startswith(b'#!'):
        first = head.split(b'\n', 1)[0].lower()
        if b'python' in first:
            return 'py'
        if b'node' in first:
            return 'js'
        if b'sh' in first:
            return 'sh'
    # Only a *bare* executable is the documented extensionless case.  An
    # unknown extension (notes.txt, data.json) must not be executed as if it
    # were a Unix binary.
    if os.path.splitext(os.path.basename(path))[1]:
        return 'unknown'
    return 'bin'


def _upex_auto_path(auto_name):
    """Find auto.<type> next to controller.py (prefer the supplied auto/ dir)."""
    base = os.path.basename(auto_name)
    if base != auto_name or not base.lower().startswith('auto.'):
        return None
    root = os.path.dirname(os.path.abspath(__file__))
    for candidate in (os.path.join(root, 'auto', base),
                      os.path.join(root, base)):
        if os.path.isfile(candidate):
            return candidate
    return None


def _upex_validate(app_type, os_name, auto_mode):
    if auto_mode:
        if app_type not in UPEX_AUTO_APP_TYPES:
            return ('auto mode accepts app.py, app.js, app.cs, app.ts or '
                    'app.sh')
        return None
    if app_type == 'ts':
        return ('TypeScript needs an auto launcher; use '
                '"upex auto.py app.ts", auto.cs, auto.js or auto.sh')
    if app_type not in UPEX_APP_TYPES:
        return 'unsupported app type'
    if app_type in ('ps1', 'vbs') and os_name != 'windows':
        return '.{} files run on Windows only'.format(app_type)
    if app_type in ('bat', 'exe') and os_name and os_name != 'windows':
        return '.{} files run on Windows only'.format(app_type)
    if app_type == 'elf' and os_name in ('windows', 'macos', 'ios'):
        return '.elf files run on Linux/Android only'
    if app_type == 'macho' and os_name and os_name not in ('macos', 'ios'):
        return '.macho files run on macOS/iOS only'
    if app_type == 'bin' and os_name == 'windows':
        return ('an extensionless executable needs Linux/macOS; use app.exe '
                'on Windows')
    return None


_UPEX_CANCELED = object()

# Worker threads print per-session upex lines at the same time; serialise the
# lines so two sessions never interleave inside one message.
_UPEX_PRINT_LOCK = threading.Lock()


def _upex_say(text):
    """Print one upex line from either the prompt thread or a session worker.

    Uses the async-safe writer so a message never corrupts the live prompt
    dashboard, exactly like every other background note."""
    if not text:
        return
    with _UPEX_PRINT_LOCK:
        _async_print(text)


def _upex_wait(op, link, group=None):
    """Wait for one op's answer, safe to call from a session worker.

    ``wait_foreground`` is prompt-thread aware; from a worker it waits quietly
    and returns 'background' as soon as the op is detached.  An upex *upload*
    must not stop on Ctrl+B (the app still needs its file), so when a group is
    given we keep waiting until the op really finishes or is cancelled."""
    if group is None:
        # Single-session upex: Ctrl+C leaves the controller (the app is
        # persistent), Ctrl+Z still cancels the upload.
        return wait_foreground(op, cancelable=True, backgroundable=False,
                               ctrl_c_leaves=True)
    while not op.done.is_set() and not op.canceled and not link.dead:
        time.sleep(0.02)
    return 'dead' if link.dead else 'done'


class _UpexGroup(object):
    """Coordinates one parallel multi-session upex run.

    It behaves like an Op for ``wait_foreground``: Ctrl+B detaches the whole
    group (the prompt comes back while every session keeps uploading and
    running) and Ctrl+Z cancels it.  Session workers register the ops they
    create so a key press reaches all of them.  The last worker to finish
    prints the per-session result line once."""

    def __init__(self, link, targets, announce=True):
        self.link = link
        self.total = len(targets)
        self.announce = announce       # print the per-session result line?
        self.label = 'upex ({} sessions)'.format(self.total)
        self.done = threading.Event()
        self.background = False
        self.canceled = False
        self.why = 'Ctrl+Z'
        self.lock = threading.Lock()
        self.ops = []
        self.results = {}
        self._remaining = self.total
        self._printed = False
        for number, target in targets:
            # A dead target still counts, so the group can complete.
            self.results[number] = None

    def register(self, op):
        """Expose a freshly created op to group-wide detach/cancel."""
        with self.lock:
            self.ops.append(op)
            background = self.background
            canceled = self.canceled
            why = self.why
        if canceled:
            # The key already arrived: cancel this op at once.  link is set
            # before register(), so the cancel note has somewhere to go.
            op.cancel(why)
        elif background and op.kind == 'upex':
            # Only the running app is backgrounded here; an upload must still
            # finish so the app it carries can start.
            op.background = True
        return op

    def unregister(self, op):
        with self.lock:
            if op in self.ops:
                self.ops.remove(op)

    def detach(self, announce=True):
        with self.lock:
            if self.background:
                return
            self.background = True
            ops = list(self.ops)
        if announce:
            self.link.say(
                "[+] Moved to the background: upex on {} session{}. Each "
                "session keeps uploading and running on its client - 'jobs' "
                "shows them, 'stop' ends them.".format(
                    self.total, '' if self.total == 1 else 's'))
        for op in ops:
            if op.kind == 'upex':
                op.detach()

    def cancel(self, why='Ctrl+Z', announce=True):
        with self.lock:
            if self.canceled:
                return
            self.canceled = True
            self.background = True      # wait_foreground must stop waiting
            self.why = why
            ops = list(self.ops)
        if announce:
            self.link.say("[+] {}: stopping upex on {} session{}...".format(
                why, self.total, '' if self.total == 1 else 's'))
        for op in ops:
            op.cancel(why)

    def finish(self, number, status):
        """Record one session's result; the last one prints the summary."""
        with self.lock:
            self.results[number] = status
            self._remaining -= 1
            remaining = self._remaining
        if remaining <= 0:
            self.done.set()
            self._print_results()

    def _print_results(self):
        with self.lock:
            if self._printed:
                return
            self._printed = True
            if not self.announce:
                return
            results = sorted(self.results.items())
        words = {'done': 'done', 'failed': 'failed',
                 'disconnected': 'disconnected', 'background': 'running',
                 'canceled': 'canceled', 'error': 'failed'}
        _upex_say("[+] upex results: {}".format(', '.join(
            'session {}: {}'.format(number, words.get(status, status))
            for number, status in results)))


class _UpexChain(object):
    """Waits for several upex groups of one '&' chain at the same time.

    Each '&' segment keeps its own group (and its own result line), but every
    segment starts immediately and runs independently.  Ctrl+B backgrounds the
    whole chain and Ctrl+Z cancels it.  This object mirrors Op for
    ``wait_foreground``: it only needs done/background/link and the two key
    methods."""

    def __init__(self, link):
        self.link = link
        self.done = threading.Event()
        self.background = False
        self.canceled = False
        self.label = 'upex chain'
        self.why = 'Ctrl+Z'
        self.lock = threading.Lock()
        self.groups = []
        self._watching = False

    def add(self, group):
        with self.lock:
            self.groups.append(group)
            background = self.background
            canceled = self.canceled
            why = self.why
        if canceled:
            group.cancel(why, announce=False)
        elif background:
            group.detach(announce=False)
        return group

    def start(self):
        with self.lock:
            if self._watching:
                return
            self._watching = True
        threading.Thread(target=self._watch, name='upex-chain', daemon=True).start()

    def _watch(self):
        while not self.canceled and not self.link.dead:
            with self.lock:
                groups = list(self.groups)
            if groups and all(group.done.is_set() for group in groups):
                self.done.set()
                return
            time.sleep(0.03)

    def detach(self):
        with self.lock:
            if self.background:
                return
            self.background = True
            groups = list(self.groups)
        self.link.say("[+] Moved to the background: every upex in this chain "
                      "keeps running on its client - 'jobs' shows them, "
                      "'stop' ends them.")
        for group in groups:
            group.detach(announce=False)

    def cancel(self, why='Ctrl+Z'):
        with self.lock:
            if self.canceled:
                return
            self.canceled = True
            self.background = True
            self.why = why
            groups = list(self.groups)
        self.link.say("[+] {}: stopping every upex in this chain...".format(why))
        for group in groups:
            group.cancel(why, announce=False)


def _upex_upload_one(link, local_path, context='', group=None):
    """Upload one file and return its sanitized remote name.

    Returns _UPEX_CANCELED when the user stopped the upload, and None when the
    upload failed.  The caller must not run the app after a cancel.  With a
    group, Ctrl+Z reaches this upload but Ctrl+B does not stop it."""
    name = os.path.basename(local_path)
    op = Op('upload', next_request_id(), label='upex upload {}'.format(name))
    op.transfer_serial = next(TRANSFER_SERIAL)
    op.transfer_name = name
    op.transfer_kind = 'file'
    op.transfer_status = 'scanning'
    link.add(op)
    if group is not None:
        group.register(op)
    _upex_say("[+] Uploading {}{}...".format(name, context))
    threading.Thread(target=_upload_transfer,
                     args=(link, op, local_path, None),
                     name='upex-upload', daemon=True).start()
    status = _upex_wait(op, link, group)
    if group is not None:
        group.unregister(op)
    remote_name = op.transfer_name
    if op.succeeded:
        link.drop(op)
    if status == 'dead' or link.dead:
        return None
    if op.canceled:
        return _UPEX_CANCELED
    if not op.succeeded:
        return None
    return remote_name or name


UPEX_OS_GROUPS = {
    # Rule 4 names three families.  Android/Termux is a Linux userland and
    # iOS is Apple's mobile OS, so a --linux/--mac share is useful there too.
    'windows': ('windows',),
    'linux': ('linux', 'android'),
    'mac': ('macos', 'ios'),
}


def _upex_usage():
    print("[!] Usage: upex <app.ext> [options]")
    print("       upex <app.ext> -all")
    print("       upex <app.ext> --windows -all   (or --windows-all)")
    print("       upex <app.ext> --linux -all     (or --linux-all; Linux/Android)")
    print("       upex <app.ext> --mac -all       (or --mac-all; macOS/iOS)")
    print("       upex a.bat --windows-all & b.sh --linux-all & c.sh --mac-all")
    print("    Options may come before or after the file; a gap in --windows-all")
    print("    makes no difference.  -all tries every session: a type that does")
    print("    not fit one OS fails only there, and the other sessions still run.")
    print("    Or:    upex auto.<py|cs|js|sh> <app.py|app.js|app.cs|app.ts|app.sh>")
    print("    Hidden: upex -h auto.<py|cs|js|sh> <app...>")
    print("    Types:  py c cpp cs js ts swift sh bat ps1 vbs exe elf macho bin")
    print("    The optional auto.<type> launcher is read from the controller's")
    print("    auto/ folder (or the controller folder).")


def _upex_split_chain(line):
    """Split 'upex a -all & b --linux -all' on unquoted ampersands."""
    segments = []
    current = []
    quote = None
    for ch in line:
        if quote:
            current.append(ch)
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
            current.append(ch)
        elif ch == '&':
            text = ''.join(current).strip()
            if text:
                segments.append(text)
            current = []
        else:
            current.append(ch)
    text = ''.join(current).strip()
    if text:
        segments.append(text)
    return segments


def _upex_parse_segment(segment):
    """Parse one upex command. Returns a dict, or None for bad syntax."""
    parts = split_args(segment)
    if parts and parts[0].lower() == 'upex':
        parts = parts[1:]
    hidden = False
    all_sessions = False
    filters = []
    rest = []
    for arg in parts:
        low = arg.lower()
        if low in ('-h', '--hidden'):
            hidden = True
        elif low in ('-all', '--all'):
            all_sessions = True
        elif low == '--windows':
            filters.append('windows')
        elif low == '--windows-all':
            filters.append('windows')
            all_sessions = True
        elif low == '--linux':
            filters.append('linux')
        elif low == '--linux-all':
            filters.append('linux')
            all_sessions = True
        elif low == '--mac':
            filters.append('mac')
        elif low == '--mac-all':
            filters.append('mac')
            all_sessions = True
        else:
            rest.append(arg)
    if not rest or len(rest) > 2:
        return None
    auto_arg = None
    if len(rest) == 1:
        if hidden:
            return None             # hidden mode needs an auto launcher
        app_arg = rest[0]
    else:
        auto_arg, app_arg = rest
        if not os.path.basename(auto_arg).lower().startswith('auto.'):
            return None
    return {
        'hidden': hidden,
        'all': all_sessions or bool(filters),
        'filters': filters,
        'auto_arg': auto_arg,
        'app_arg': app_arg,
    }


def _session_targets(filters, all_sessions):
    """(number, link) pairs a broadcast command applies to, in session order.

    Shared by upex and upload: filters win over a plain active session, and a
    filter implies every matching session (Rule 4's '--windows[-all]' form)."""
    with SESSIONS_COND:
        rows = [(number, SESSIONS[number]) for number in sorted(SESSIONS)
                if not SESSIONS[number].dead]
    if filters:
        allowed = set()
        for name in filters:
            allowed.update(UPEX_OS_GROUPS.get(name, ()))
        return [(number, target) for number, target in rows
                if _upex_os_name(target) in allowed]
    if all_sessions:
        return rows
    active = _active_link()
    if active is None or active.dead or active.number is None:
        return []
    return [(active.number, active)]


def _upex_targets(link, parsed):
    """(number, link) pairs this command applies to, in session order."""
    return _session_targets(parsed['filters'], parsed['all'])


def _split_target_flags(tokens):
    """Pull target flags out of an upload argument list.

    Returns (filters, all_sessions, rest).  A gap makes no difference:
    '--windows -all' and '--windows-all' both mean windows + every matching
    session; a filter on its own also implies every matching session."""
    filters = []
    all_sessions = False
    rest = []
    for token in tokens:
        low = token.lower()
        if low in ('-all', '--all'):
            all_sessions = True
        elif low == '--windows':
            filters.append('windows')
        elif low == '--windows-all':
            filters.append('windows')
            all_sessions = True
        elif low == '--linux':
            filters.append('linux')
        elif low == '--linux-all':
            filters.append('linux')
            all_sessions = True
        elif low == '--mac':
            filters.append('mac')
        elif low == '--mac-all':
            filters.append('mac')
            all_sessions = True
        else:
            rest.append(token)
    if filters:
        all_sessions = True
    return filters, all_sessions, rest


def _upload_usage():
    print("[!] Usage: upload <local_path> [<more> ...] [--as <name>] [&]")
    print("       upload <local_path> -all")
    print("       upload <local_path> --windows -all   (or --windows-all)")
    print("       upload <local_path> --linux -all     (or --linux-all; Linux/Android)")
    print("       upload <local_path> --mac -all       (or --mac-all; macOS/iOS)")
    print("       upload a.zip -all & b.mp4 --linux-all   (chain with &)")
    print("    Any file or folder of any size; folders are copied recursively.")
    print("    -all uploads to every session; a filter uploads only to that OS.")
    print("    A gap in --windows-all makes no difference; a filter implies -all.")


def _upload_coalesce_paths(items):
    """Join unquoted tokens that together name an existing path.

    This keeps 'upload /path/with space/file' working while 'upload a b'
    still means two paths.  Quoted paths already arrive as one token from
    split_args()."""
    if not items:
        return []
    if all(os.path.exists(os.path.expanduser(t)) for t in items):
        return items
    result = []
    index = 0
    while index < len(items):
        found = None
        for end in range(len(items), index, -1):
            candidate = ' '.join(items[index:end])
            if os.path.exists(os.path.expanduser(candidate)):
                found = candidate
                index = end
                break
        if found is None:
            result.append(items[index])
            index += 1
        else:
            result.append(found)
    return result


def _upload_expand_paths(tokens):
    """Resolve upload path tokens: join path words, expand ~ and globs.

    Returns (paths, missing).  A glob that matches nothing is reported and
    skipped; everything else is passed through so a precise 'not found'
    message can be given later.  Duplicates are dropped in first-seen order,
    so 'upload a.txt a.txt' cannot start two transfers racing on one file."""
    expanded = []
    missing = []
    seen = set()
    for token in _upload_coalesce_paths(tokens):
        token = os.path.expanduser(token)
        if any(ch in token for ch in '*?['):
            matches = sorted(glob.glob(token))
            if not matches:
                missing.append(token)
                continue
            for match in matches:
                key = os.path.abspath(match)
                if key not in seen:
                    seen.add(key)
                    expanded.append(match)
            continue
        key = os.path.abspath(token)
        if key not in seen:
            seen.add(key)
            expanded.append(token)
    return expanded, missing


def _upload_parse_segment(segment):
    """Parse one upload command. Returns a dict, or None for bad syntax."""
    parts = split_args(segment)
    if parts and parts[0].lower() in ('upload', 'uploaddir', 'upload-dir',
                                      'uploadfolder', 'upload-folder'):
        parts = parts[1:]
    remote_name = None
    if '--as' in parts:
        index = parts.index('--as')
        if index + 2 != len(parts):
            return None
        remote_name = parts[index + 1]
        parts = parts[:index]
    filters, all_sessions, rest = _split_target_flags(parts)
    if not rest:
        return None
    return {
        'filters': filters,
        'all': all_sessions,
        'paths': rest,
        'remote_name': remote_name,
    }


def _upload_start(target, number, local_path, remote_name, total):
    """Start one background upload of one path to one session."""
    initial_name = remote_name or os.path.basename(
        os.path.abspath(local_path).rstrip(os.sep)) or local_path
    label = 'upload {}'.format(local_path)
    if total > 1:
        label = '{} (session {})'.format(label, number)
    op = Op('upload', next_request_id(), label=label)
    op.transfer_serial = next(TRANSFER_SERIAL)
    op.transfer_name = initial_name
    op.transfer_kind = ('folder' if os.path.isdir(local_path) else 'file')
    op.transfer_status = 'scanning'
    op.background = True
    target.add(op)
    prefix = '[session {}] '.format(number) if total > 1 else ''
    print("[+] {}Preparing upload {}...".format(prefix, local_path))
    threading.Thread(target=_upload_transfer,
                     args=(target, op, local_path, remote_name),
                     name='upload-transfer', daemon=True).start()
    return op


def _upload_run_one(link, segment):
    """Handle one (possibly multi-session) upload command. Returns a status."""
    parsed = _upload_parse_segment(segment)
    if parsed is None:
        _upload_usage()
        return 'done'

    expanded, missing = _upload_expand_paths(parsed['paths'])
    if missing:
        print("[!] Not found: {}".format(', '.join(missing)))
    if not expanded:
        return 'done'
    if parsed['remote_name'] is not None and len(expanded) != 1:
        print("[!] --as can only be used with one file or folder.")
        return 'done'
    for local_path in expanded:
        if not os.path.exists(local_path):
            print("[!] Could not read local path: {} (no such file or folder)"
                  .format(local_path))
            return 'done'

    targets = _session_targets(parsed['filters'], parsed['all'])
    if not targets:
        if parsed['filters']:
            print("[!] No {} session is connected. Type 'session' to list "
                  "them.".format('/'.join(parsed['filters'])))
        else:
            print("[!] No session is connected.")
        return 'done'

    started = 0
    reached = []
    for number, target in targets:
        if target.dead:
            continue
        for local_path in expanded:
            _upload_start(target, number, local_path, parsed['remote_name'],
                          len(targets))
            started += 1
        reached.append(number)
    if started:
        _live_start()
        if len(reached) > 1:
            print("[+] {} upload(s) started to session(s) {}; the prompt is "
                  "free. Use 'cancel' to list or stop them.".format(
                      started, ', '.join(str(n) for n in reached)))
        else:
            print("[+] {} upload(s) started; the prompt is free. "
                  "Use 'cancel' to list or stop them.".format(started))
    return 'done'


def _run_upload(link, line):
    """Handle one or more '&'-chained upload commands. Returns 'done'/'dead'."""
    segments = _upex_split_chain(line)
    if not segments:
        _upload_usage()
        return 'done'
    for segment in segments:
        if link.dead:
            return 'dead'
        if _upload_run_one(link, segment) == 'dead':
            return 'dead'
    return 'done'


def _upex_universal_error(app_type, auto_mode):
    """Checks that do not depend on the target OS (for '-all')."""
    if auto_mode:
        if app_type not in UPEX_AUTO_APP_TYPES:
            return ('auto mode accepts app.py, app.js, app.cs, app.ts or '
                    'app.sh')
        return None
    if app_type == 'ts':
        return ('TypeScript needs an auto launcher; use '
                '"upex auto.py app.ts", auto.cs, auto.js or auto.sh')
    if app_type not in UPEX_APP_TYPES:
        return 'unsupported app type'
    return None


def _upex_precheck(parsed, app_type, active_link, auto_mode=False):
    """Validate before uploading; OS compatibility is per target for -all."""
    if parsed['filters']:
        if len(parsed['filters']) == 1:
            representative = {'windows': 'windows', 'linux': 'linux',
                              'mac': 'macos'}[parsed['filters'][0]]
            return _upex_validate(app_type, representative,
                                  auto_mode=auto_mode)
        return _upex_universal_error(app_type, auto_mode=auto_mode)
    if parsed['all']:
        return _upex_universal_error(app_type, auto_mode=auto_mode)
    return _upex_validate(app_type, _upex_os_name(active_link),
                          auto_mode=auto_mode)


def _upex_run_target(link, number, parsed, app_path, app_type,
                     auto_path, auto_type, auto_arg, total, group=None):
    """Upload and run one app on one session. Returns a short status.

    With a group this runs in that group's worker thread: the upload must
    finish before the app starts, while Ctrl+B keeps the app itself running in
    the background."""
    context = ' to session {}'.format(number) if total > 1 else ''
    app_remote = _upex_upload_one(link, app_path, context, group)
    if app_remote is _UPEX_CANCELED:
        _upex_say("[+] upex canceled{}.".format(
            ' for session {}'.format(number) if total > 1 else ''))
        return 'canceled'
    if app_remote is None:
        if link.dead:
            return 'disconnected'
        _upex_say("[!] {}upload failed; nothing was executed.".format(
            'Session {}: '.format(number) if total > 1 else ''))
        return 'failed'

    auto_remote = None
    hidden_here = parsed['hidden']
    if auto_path is not None:
        auto_remote = _upex_upload_one(link, auto_path, context, group)
        if auto_remote is _UPEX_CANCELED:
            _upex_say("[+] upex canceled; the app was not run.")
            return 'canceled'
        if auto_remote is None:
            if link.dead:
                return 'disconnected'
            _upex_say("[!] {}could not upload {}; running the app normally."
                      .format('Session {}: '.format(number) if total > 1 else '',
                              auto_arg))
            auto_remote = None
            auto_type = None
            hidden_here = False
            if parsed['all'] and not parsed['filters']:
                error = _upex_universal_error(app_type, auto_mode=False)
            else:
                error = _upex_validate(app_type, _upex_os_name(link),
                                       auto_mode=False)
            if error:
                _upex_say("[!] {}".format(error))
                return 'failed'
        elif app_remote == auto_remote:
            _upex_say("[!] The uploaded app and auto launcher collided; "
                      "refusing to execute.")
            return 'failed'

    label = 'upex {}'.format(app_remote)
    if auto_remote:
        label = 'upex {} {}'.format(auto_remote, app_remote)
    if total > 1:
        label = '{} (session {})'.format(label, number)
    op = Op('upex', next_request_id(), label=label)
    request = {
        'type': 'upex',
        'app': app_remote,
        'app_type': app_type,
        'auto': auto_remote,
        'auto_type': auto_type,
        'hidden': bool(hidden_here and auto_remote),
    }
    prefix = '[session {}] '.format(number) if total > 1 else ''
    if auto_remote:
        _upex_say("[+] {}Running {} {}{}...".format(
            prefix, auto_remote, app_remote,
            ' (hidden)' if hidden_here else ''))
    else:
        _upex_say("[+] {}Running {}...".format(prefix, app_remote))
    if group is not None:
        # Set the link first so a Ctrl+Z that races the send can reach the op.
        op.link = link
        group.register(op)
    # Ctrl+C leaves the controller and keeps the app alive; Ctrl+Z cancels it.
    status = ask(link, op, request, ctrl_c_leaves=True)
    if group is not None:
        group.unregister(op)
    if status == 'dead':
        return 'disconnected'
    if op.canceled:
        return 'canceled'
    if status == 'background':
        return 'background'
    return 'done' if op.succeeded else 'failed'


def _upex_prepare(link, segment):
    """Validate one upex segment and choose its target sessions.

    Prints any usage/validation message and returns None when the segment
    cannot run; otherwise a plan dict is returned.  Preparation is separate
    from running so a '&' chain can start every segment together."""
    parsed = _upex_parse_segment(segment)
    if parsed is None:
        _upex_usage()
        return None

    app_arg = parsed['app_arg']
    app_path = os.path.expanduser(app_arg)
    if not os.path.isabs(app_path):
        app_path = os.path.join(os.getcwd(), app_path)
    app_path = os.path.abspath(app_path)
    if not os.path.isfile(app_path):
        print("[!] Not a local file: {}".format(app_arg))
        return None

    app_type = _upex_detect_type(app_path)

    auto_arg = parsed['auto_arg']
    auto_path = None
    auto_type = None
    if auto_arg:
        auto_type = _upex_type_from_name(auto_arg)
        if auto_type not in UPEX_AUTO_TYPES:
            print("[!] Auto mode supports only auto.py, auto.cs, auto.js "
                  "and auto.sh.")
            return None
        auto_path = _upex_auto_path(auto_arg)
        if auto_path is None:
            print("[i] {} was not found in the controller's auto/ folder; "
                  "falling back to normal upex.".format(auto_arg))
            auto_arg = None
            auto_type = None
            if parsed['hidden']:
                print("[i] Hidden mode needs an auto launcher; running the "
                      "app normally.")
                parsed['hidden'] = False

    error = _upex_precheck(parsed, app_type, link,
                           auto_mode=auto_path is not None)
    if error:
        print("[!] {}".format(error))
        return None

    if auto_path is not None:
        if os.path.basename(app_path) == os.path.basename(auto_path):
            print("[!] The app and auto launcher cannot have the same name.")
            return None

    targets = _upex_targets(link, parsed)
    if not targets:
        if parsed['filters']:
            print("[!] No {} session is connected. Type 'session' to list "
                  "them.".format('/'.join(parsed['filters'])))
        else:
            print("[!] No session is connected.")
        return None

    return {'parsed': parsed, 'app_path': app_path, 'app_type': app_type,
            'auto_arg': auto_arg, 'auto_path': auto_path,
            'auto_type': auto_type, 'targets': targets}


def _upex_execute(link, plans):
    """Run one or more prepared segments; every target starts at the same time.

    All sessions of all segments upload together and each app starts as soon
    as its own upload lands, independently of the others; a failure on one
    session never delays or aborts another.  Returns 'done'/'canceled'/'dead'.
    """
    if not plans:
        return 'done'

    jobs = [(number, target, plan)
            for plan in plans for number, target in plan['targets']]

    # One session in one segment keeps the simple foreground behaviour (the
    # app itself is still backgroundable with Ctrl+B through ask()).
    if len(plans) == 1 and len(jobs) == 1:
        number, target, plan = jobs[0]
        if target.dead:
            return 'done'
        status = _upex_run_target(
            target, number, plan['parsed'], plan['app_path'],
            plan['app_type'], plan['auto_path'], plan['auto_type'],
            plan['auto_arg'], 1, None)
        if status == 'canceled':
            return 'canceled'
        if status == 'disconnected' and target is link:
            return 'dead'
        return 'done'

    groups = []
    for plan in plans:
        group = _UpexGroup(link, plan['targets'],
                           announce=len(plan['targets']) > 1)
        groups.append(group)
    if len(groups) == 1:
        waiter = groups[0]
    else:
        waiter = _UpexChain(link)
        for group in groups:
            waiter.add(group)
        waiter.start()

    for group, plan in zip(groups, plans):
        for number, target in plan['targets']:
            if target.dead:
                # No worker for a dead session; count it so the group ends.
                group.finish(number, 'disconnected')
                continue
            threading.Thread(
                target=_upex_target_worker,
                args=(group, target, number, plan['parsed'], plan['app_path'],
                      plan['app_type'], plan['auto_path'], plan['auto_type'],
                      plan['auto_arg']),
                name='upex-target', daemon=True).start()

    wait_foreground(waiter, cancelable=True, backgroundable=True,
                    ctrl_c_leaves=True)
    if getattr(waiter, 'canceled', False):
        return 'canceled'
    if link.dead:
        return 'dead'
    return 'done'


def _upex_target_worker(group, link, number, parsed, app_path, app_type,
                        auto_path, auto_type, auto_arg):
    """Upload and run one session's app inside a parallel upex group."""
    status = 'failed'
    try:
        status = _upex_run_target(
            link, number, parsed, app_path, app_type, auto_path, auto_type,
            auto_arg, group.total, group)
    except Exception as e:
        _upex_say("[!] Session {}: upex error: {}".format(number, e))
        status = 'failed'
    finally:
        group.finish(number, status)


def _upex_run_one(link, segment):
    """Run one (possibly multi-session) upex command."""
    plan = _upex_prepare(link, segment)
    if plan is None:
        return 'done'
    return _upex_execute(link, [plan])


def _run_upex(link, line):
    """Handle one or more '&'-chained upex commands. Returns 'done'/'dead'.

    Every segment is prepared first, then all of their sessions run at the
    same moment (Rule 4 parts 1-3 in parallel).  Ctrl+B backgrounds the whole
    chain; Ctrl+Z cancels it."""
    segments = _upex_split_chain(line)
    if not segments:
        _upex_usage()
        return 'done'
    plans = []
    for segment in segments:
        if link.dead:
            return 'dead'
        plan = _upex_prepare(link, segment)
        if plan is not None:
            plans.append(plan)
    return _upex_execute(link, plans)


OPTION_ROWS = [
    ('session', 'List every connected client: number, OS and address.'),
    ('session <N>', 'Switch to client N (the number shown by "session").'),
    ('connect session <N>', 'Older name for "session <N>" - same switch.'),
    ('cd <dir>', "Change the client's working directory; it persists."),
    ('<shell command>', "Run it on the client, in that OS's own shell."),
    ('search "<query>" [opts]', 'Search file contents, file names and folder names on the client.'),
    ('search "<query>" -t system', 'Search the whole client system (all drives/mounts).'),
    ('search -h', 'Every search.py option (-i, -W, -a, --no-hidden, -j, -m, ...).'),
    ('download <client_path> [save_as]', 'Copy a file from the client to this machine.'),
    ('download --multi <path> <path>...', 'Download several files/folders at once.'),
    ('upload <local_path> [<path>...]', 'Upload one or many files/folders (globs work).'),
    ('upload <path> -all', 'Upload to every session; a filter targets one OS (like upex).'),
    ('upload <path> --windows-all', 'Only Windows. --linux-all = Linux/Android; --mac-all = macOS/iOS.'),
    ('upex <app.ext>', 'Upload and run an app (py/c/c++/cs/js/swift/sh/bat/ps1/vbs/exe/elf/macho).'),
    ('upex <app.ext> -all', 'Upload and run on every session; a type mismatch fails only on that session.'),
    ('upex <app.ext> --windows-all', 'Only Windows sessions. --linux-all = Linux/Android; --mac-all = macOS/iOS.'),
    ('upex a.ext --windows -all & b.ext --linux -all', 'Chain upex commands with & (gap or no gap is the same).'),
    ('upex auto.<type> <app>', 'Upload auto.py/cs/js/sh and the app, then run the auto launcher.'),
    ('upex -h auto.<type> <app>', 'Same as above in hidden mode (auto launchers only).'),
    ('cancel [<N> ... | all]', 'List live transfers; stop selected ones after one y/N.'),
    ('screenshot [save_as]', "Take one picture of the client's screen."),
    ('screenshare [fps] [secs]', 'Live view in your browser; Ctrl+B leaves it running.'),
    ('screen-render [secs]', 'One silent whole-screen picture every N seconds '
                             '(0.5-3600) in your browser, like a slow video. '
                             'Alias: screenshot-render.'),
    ('shell', 'Interactive shell on the client: type "exit" to come back '
              '(Ctrl+D on Unix; Ctrl+Z then Enter in cmd.exe), or Ctrl+] to '
              'force it closed.'),
    ('jobs | stop [all|<N>]', 'List or stop operations running in the background.'),
    ('upload ... &', 'Accepted for old scripts; all transfers already run in the background.'),
    ('persist | unpersist', 'Client starts again after reboot/logon; undo with unpersist.'),
    ('server add --https <ip>', 'Connect this client to one more controller '
                                '(max 5, all in parallel).'),
    ('server add --http <ip>', 'Same over HTTP; use --tcp <ip> <port> for raw TCP.'),
    ('server remove <ip>', 'Stop using that server (not the one this session '
                           'came from).'),
    ('server list', 'Every server this client connects to, and its status.'),
    ('exit | quit', 'Leave the CONTROLLER only - clients keep running and '
                    'reconnect when it is back.'),
    ('exit session <N>', "Stop this controller's session with client N for "
                         'good; it will NOT reconnect here.'),
    ('exit session all', 'Stop every session on this controller; clients may '
                         'still serve other servers.'),
    ('Ctrl+B', 'Background a running command / upex / screenshot / share '
               'and keep sending more.'),
    ('Ctrl+Z', 'Stop the running command / screenshot / share; prompt comes back.'),
    ('Ctrl+C', 'Leave the controller (clients keep running, same as exit).'),
    ('show options', 'This cheat sheet of every feature and its syntax.'),
]

SHELL_ROWS = [
    ('Windows client', 'Know Windows terminal commands: dir, type, copy, del, cd, where.'),
    ('Linux client', 'Know Linux shell commands: ls, cat, cp, rm, pwd, chmod, grep.'),
    ('Ubuntu/RHEL Server', 'Same Linux commands; no screen to capture (headless).'),
    ('macOS client', 'Know macOS commands: ls, cat, cp, rm, open, pbcopy '
                     '(BSD userland; plain commands run via /bin/sh, not zsh).'),
    ('Android client', 'Know Termux commands: ls, cat, cp, rm, termux-open. '
                       'Android 17+ Play build: allow Nearby devices.'),
    ('iOS client', 'a-Shell/iSH/Pyto: ls, cat, cp, rm (app sandbox); '
                   'Pythonista cannot run subprocesses.'),
]


def _print_table(rows, left_width=None):
    """Commands on the left, a short explanation on the right. The right
    column wraps to the terminal width (100 columns when it is not a TTY)."""
    try:
        columns = shutil.get_terminal_size(fallback=(100, 24)).columns
    except (OSError, ValueError):
        columns = 100
    needed = max(len(left) for left, _right in rows) if rows else 0
    left_width = max(left_width or 0, needed)
    right_width = max(28, max(60, columns) - 2 - left_width - 2)
    for left, right in rows:
        parts = textwrap.wrap(right, right_width) or ['']
        print('  {:<{}}  {}'.format(left, left_width, parts[0]))
        for part in parts[1:]:
            print('  {}  {}'.format(' ' * left_width, part))


def _print_options():
    """The 'show options' cheat sheet: every feature on the left, how to use
    it on the right, plus which client shell plain commands run in."""
    print()
    print('[+] Show options - every controller command, and how to use it')
    print()
    _print_table(OPTION_ROWS)
    print()
    print("[+] Plain commands are run by the CLIENT's own terminal/shell,")
    print('    so use the commands of that operating system:')
    print()
    _print_table(SHELL_ROWS, left_width=14)
    print()
    print('[+] After "exit session all" the controller keeps waiting; "exit" leaves it.')
    print('[+] The banner after "Client connected" shows the client OS and desktop.')
    print('[+] Ubuntu/RHEL Server: files, commands and the shell work; no screen capture.')
    print(r'[+] Quote paths with spaces: "C:\Program Files\app".')
    print('[+] iPhone/iPad: start the controller with --viewer-lan, then open its URL.')
    print()


def _handle_local_command(text):
    """The one controller-only phrase. Everything else (including 'options'
    and 'help') is a normal shell command for the client. True when handled."""
    if text.strip().lower() == 'show options':
        _print_options()
        return True
    return False


def _print_help():
    print("[+] Type 'show options' for a two-column cheat sheet of every")
    print("    command, plus the terminal commands of each client OS.")
    print("[+] Shell commands run on the client (cd persists now).")
    print("[+]                   search \"<query>\" [opts]        (contents/file/folder names on the client)")
    print("[+]                   search \"<query>\" -t system     (search the whole client system)")
    print("[+]                   search -h                         (all search.py options)")
    print("[+] Extra commands:  shell                          (interactive shell on the client)")
    print("[+]                   screenshare [fps] [seconds]   (live view opens in your browser)")
    print("[+]                   screen-render [seconds]        (one silent whole-screen picture every N s, browser view)")
    print("[+]                   screenshot-render [seconds]    (alias of screen-render)")
    print("[+]                   screenshot [save_as]           (one picture from the client)")
    print("[+]                   persist | unpersist           (client auto-starts after reboot/logon)")
    print("[+]                   server add --https <ip>      (one more controller; max 5, all at once)")
    print("[+]                   server add --http <ip>       (or --tcp <ip> <port> for raw TCP)")
    print("[+]                   server remove <ip> | server list  (manage this client's servers)")
    print("[+]                   download <client_path> [save_as]  |  upload <path> [<path>...]")
    print("[+]                   upload <path> -all                (every session)")
    print("[+]                   upload <path> --windows-all       (or --linux-all / --mac-all)")
    print("[+]                   upload a.zip -all & b.mp4 --linux-all   (chain)")
    print("[+]                   upex <app.ext>                    (upload + execute)")
    print("[+]                   upex <app.ext> -all               (every session)")
    print("[+]                   upex <app.ext> --windows-all       (or --linux-all / --mac-all)")
    print("[+]                   upex a.ext --windows -all & b.ext --linux -all   (chain)")
    print("[+]                   upex auto.<type> <app>             (auto launcher + app)")
    print("[+]                   upex -h auto.<type> <app>          (hidden auto mode)")
    print("[+]                   download --multi <path> <path>...   (many at once)")
    print("[+]                   cancel [<N> ... | all]              (live transfers; y/N)")
    print("[+] Transfers return to this prompt immediately; the live dashboard shows progress.")
    print("[+]                   session                          (all connected clients)")
    print("[+]                   session <number>                 (switch to that client)")
    print("[+]                   connect session <number>         (same thing, older name)")
    print("[+]                   jobs | stop [all | <number>]   (operations in the background)")
    print("[+]                   exit session <number> | all    (stop that client - it will not reconnect)")
    print("[+]                   exit | quit                      (leave this controller; clients keep reconnecting)")
    print("[+] Ctrl+B backgrounds a running command / upex / share; you can keep")
    print("[+]        starting more (each runs on the client at the same time).")
    print("[+] Ctrl+Z stops a running command/share/upex; use 'cancel' for transfers.")
    print("[+] Ctrl+C also leaves this controller; clients keep reconnecting.")
    print("[+] Clients keep retrying every second until stopped with 'exit session ...'.")
    print("[+] iPhone/iPad: start with  --viewer-lan  and open the LAN URL in Safari.")


SERVER_ADD_SCHEMES = ('https', 'http', 'tcp', 'tls')


def _print_server_usage():
    print("[!] Usage:")
    print("    server add --https <ip[:port]>    one more controller over HTTPS (default 443)")
    print("    server add --http <ip[:port]>     one more controller over HTTP (default 80)")
    print("    server add --tcp <ip> <port>      one more controller over raw TCP/TLS")
    print("    server remove [--scheme] <ip>     stop using that server (port optional)")
    print("    server list                       every server this client uses")
    print("    Up to 5 servers; every one is connected at the same time.")
    print("    The port is optional for --https/--http and required for --tcp.")


def _run_server_command(link, line):
    """'server ...' management on this client's saved server list.

    The CLIENT is authoritative: it owns the list and enforces the five-server
    cap, duplicate addresses and 'you cannot remove your own server'.  This
    function only validates the syntax and forwards the request over the same
    request/reply path as every other command; the client's answer is printed
    by the normal op reader.
    """
    parts = split_args(line)
    if len(parts) < 2 or parts[1].lower() in ('-h', '--help', 'help', '?'):
        _print_server_usage()
        return 'keep'

    action = parts[1].lower()
    scheme = None
    index = 2
    if index < len(parts) and parts[index].startswith('--'):
        scheme = parts[index][2:].lower()
        index += 1

    if action == 'list':
        if len(parts) != 2:
            print("[!] Usage: server list")
            return 'keep'
        request = {'type': 'server_list'}
        label = 'server list'
    elif action == 'add':
        if scheme not in SERVER_ADD_SCHEMES:
            print("[!] server add needs --https, --http or --tcp.")
            _print_server_usage()
            return 'keep'
        if scheme in ('tcp', 'tls'):
            if len(parts) != index + 2:
                print("[!] Usage: server add --{} <ip> <port>".format(scheme))
                return 'keep'
            host = parts[index]
            try:
                port = int(parts[index + 1])
            except ValueError:
                print("[!] '{}' is not a port number (1-65535).".format(
                    parts[index + 1]))
                return 'keep'
            if not 1 <= port <= 65535:
                print("[!] The port must be between 1 and 65535.")
                return 'keep'
        else:
            if len(parts) != index + 1:
                print("[!] Usage: server add --{} <ip[:port]>".format(scheme))
                return 'keep'
            host = parts[index]
            port = None
        request = {'type': 'server_add', 'scheme': scheme,
                   'host': host, 'port': port}
        label = 'server add {} {}'.format(scheme, host)
    elif action == 'remove':
        if scheme is not None and scheme not in SERVER_ADD_SCHEMES:
            print("[!] Unknown scheme --{}. Use --https, --http or --tcp."
                  .format(scheme))
            return 'keep'
        if len(parts) < index + 1:
            print("[!] server remove needs the server's address.")
            _print_server_usage()
            return 'keep'
        host = parts[index]
        port = None
        # The port is never needed to remove: matching is by host.  Accept one
        # anyway so a copied 'add' line can be turned into a remove line.
        if len(parts) == index + 2:
            try:
                port = int(parts[index + 1])
            except ValueError:
                print("[!] Unexpected argument '{}'; use only the server's "
                      "address.".format(parts[index + 1]))
                return 'keep'
        elif len(parts) > index + 2:
            print("[!] Usage: server remove --https|--http|--tcp <ip>")
            return 'keep'
        request = {'type': 'server_remove', 'scheme': scheme or 'auto',
                   'host': host, 'port': port}
        label = 'server remove {}'.format(host)
    else:
        _print_server_usage()
        return 'keep'

    op = Op('simple', next_request_id(), label=label)
    if ask(link, op, request, cancelable=False, backgroundable=False) == 'dead':
        return 'rescan'
    return 'keep'


def serve(link):
    """Serve the active session until it goes away, the user switches to
    another session, or the user leaves with 'exit'. Returns True to stop the
    controller, False to let the caller pick the (possibly changed) session."""
    while True:
        if link.dead or _active_link() is not link:
            flush_async()               # show the disconnect note first
            return False
        try:
            line = read_command_line(link)
        except EOFError:
            return True  # stdin closed -> shut down

        if not line:
            if STOP_REQUEST.is_set():
                # Ctrl+Z pressed at the prompt, then Enter: stop what runs there.
                STOP_REQUEST.clear()
                _stop_jobs(link, None)
            continue
        STOP_REQUEST.clear()

        global REPL_DISPATCHING
        with DISPATCH_LOCK:
            REPL_DISPATCHING = True
            try:
                outcome = _serve_one_command(link, line)
            finally:
                REPL_DISPATCHING = False
        if outcome == 'leave':
            return True
        if outcome == 'rescan':
            return False


def _successor_link(link):
    """The live link that transparently replaced `link` after a reconnect.

    Only an instance-id resume counts: without one we cannot prove the new
    link belongs to the same machine, and a command typed for the old session
    must never run somewhere else.
    """
    if link.number is None or not link.instance:
        return None
    with SESSIONS_COND:
        candidate = SESSIONS.get(link.number)
    if candidate is None or candidate is link or candidate.dead:
        return None
    if candidate.instance != link.instance:
        return None
    return candidate


def _serve_one_command(link, line):
    """Run one submitted command line against `link`.

    This is the single dispatch table behind BOTH front ends: the terminal
    prompt (serve() below) and the browser console (the GUI dispatcher).
    Returns:
        'keep'   - done; keep serving this session,
        'rescan' - the active session changed or died; the caller re-checks,
        'leave'  - the user asked to leave the controller (exit/quit).
    """
    # The session may have ended (or another one may have become active)
    # while the prompt was waiting for Enter. Never send that command to
    # a different machine by accident.  A transparent reconnect of the same
    # instance is the one safe exception: the machine is unchanged, so the
    # command typed during the drop runs on the resumed link.
    if link.dead or _active_link() is not link:
        successor = _successor_link(link)
        if successor is not None and _active_link() is successor:
            print("[i] Session {} reconnected while you were typing; running "
                  "that command on the resumed link.".format(link.number))
            link = successor
        elif _active_link() is None:
            print("[!] The active session disconnected while you were typing - "
                  "that command was not run. Waiting for a client...")
            return 'rescan'
        else:
            print("[!] The active session changed while you were typing - that "
                  "command was not run. Please type it again.")
            return 'rescan'
    if _handle_local_command(line):
        return 'keep'              # options/help are answered here, never sent

    if line == 'upex' or line.startswith('upex '):
        if _run_upex(link, line) == 'dead':
            return 'rescan'
        return 'keep'
    if line in ('exit', 'quit'):
        # Controller-only, exactly like Ctrl+C: every client stays alive
        # and keeps reconnecting. 'exit session ...' is what stops clients.
        print("[+] Leaving the controller - every client keeps running and "
              "reconnects when this controller is back.")
        return 'leave'
    if line.startswith(('exit session', 'quit session')):
        parts = split_args(line)
        target = parts[2] if len(parts) == 3 else None
        if target is None:
            print("[!] Usage: exit session <number> | exit session all   "
                  "('session' lists them)")
            return 'keep'
        if target.lower() == 'all':
            _stop_all_sessions()
            _settle_dying_prompt(link)
            return 'keep'
        if not target.isdigit():
            print("[!] '{}' is not a session number - use one from 'session', "
                  "or 'exit session all'.".format(target))
            return 'keep'
        number = int(target)
        with SESSIONS_COND:
            stopped_link = SESSIONS.get(number)
        if stopped_link is None or stopped_link.dead:
            print("[!] No session {}. Type 'session' to list them.".format(number))
            return 'keep'
        op = _send_exit_request(stopped_link, number)
        if op is None:
            print("[!] Session {} disconnected while it was being stopped.".format(number))
            return 'keep'
        if _wait_stopped([(stopped_link, op)], 3.0):
            print("[+] Session {} stopped - its link to this controller "
                  "exited and will not reconnect here.".format(number))
        else:
            print("[+] Stop requested for session {} - its link will exit "
                  "as soon as it can.".format(number))
        if stopped_link is link:
            _settle_dying_prompt(link)
        return 'keep'
    # -- sessions (controller-side, never sent to the client) -----------
    if line == 'session':
        _print_sessions()
        return 'keep'
    if line.startswith('session '):
        # 'session <number>' switches directly after 'session' listed them.
        parts = split_args(line)
        target = parts[1] if len(parts) > 1 else ''
        if len(parts) == 2 and target.isdigit():
            new_link, error = _switch_session(int(target))
            if error:
                print(error)
                return 'keep'
            if new_link is link:
                print("[+] Already on session {}.".format(target))
                return 'keep'
            print("[+] Active session is now {} - {} ({}).".format(
                int(target), _session_env_label(new_link), _fmt_addr(new_link.addr)))
            return 'rescan'            # the caller serves the new session
        print("[!] Usage: session <number>   ('session' lists them)")
        return 'keep'
    if line == 'connect' or line.startswith('connect '):
        parts = line.split()
        target = None
        if len(parts) >= 2 and parts[1].lower() == 'session':
            if len(parts) != 3:
                print("[!] Usage: connect session <number>   ('session' lists them)")
                return 'keep'
            target = parts[2]
        elif len(parts) == 2 and parts[1].isdigit():
            target = parts[1]           # 'connect 2' works too
        elif len(parts) == 1:
            print("[!] Usage: connect session <number>   ('session' lists them)")
            return 'keep'
        if target is not None:
            try:
                number = int(target)
            except ValueError:
                print("[!] '{}' is not a session number. Type 'session' to "
                      "list them.".format(target))
                return 'keep'
            new_link, error = _switch_session(number)
            if error:
                print(error)
                return 'keep'
            if new_link is link:
                print("[+] Already on session {}.".format(number))
                return 'keep'
            print("[+] Active session is now {} - {} ({}).".format(
                number, _session_env_label(new_link), _fmt_addr(new_link.addr)))
            return 'rescan'            # the caller serves the new session
        # any other 'connect ...' is just a shell command for the client

    if line in ('jobs', 'ps'):
        _print_jobs(link)
        return 'keep'
    if line == 'cancel' or line.startswith('cancel '):
        _cancel_transfers(link, line.split(None, 1)[1] if ' ' in line else '')
        return 'keep'
    if line == 'stop' or line.startswith('stop '):
        parts = split_args(line)
        _stop_jobs(link, parts[1] if len(parts) > 1 else None)
        return 'keep'
    if line.startswith(('downloaddir ', 'download-dir ',
                        'downloadfolder ', 'download-folder ')):
        line = 'download ' + line.split(None, 1)[1]
    if line == 'download' or line.startswith('download '):
        background = False
        stripped = line.rstrip()
        if stripped.endswith('&'):
            background = True
            line = stripped[:-1].rstrip()
        parts = split_args(line)
        if len(parts) < 2:
            print("[!] Usage: download <client_path> [save_as] [&]")
            print("    Or:    download --multi <path1> <path2> ... [&]")
            print("    A file or a whole folder is detected automatically.")
            return 'keep'
        requests = []
        if parts[1] in ('--multi', '--many'):
            remote_paths = parts[2:]
            if not remote_paths:
                print("[!] Usage: download --multi <path1> <path2> ...")
                return 'keep'
            requests = [(path, None) for path in remote_paths]
        elif len(parts) > 3:
            # Three or more args are several remote paths (use quotes for
            # paths containing spaces).  Exactly two keeps save_as.
            requests = [(path, None) for path in parts[1:]]
        else:
            requests = [(parts[1], parts[2] if len(parts) > 2 else None)]
        started = []
        for remote_path, save_as in requests:
            op = Op('download', next_request_id(),
                    label='download {}'.format(remote_path),
                    save_as=save_as)
            op.transfer_serial = next(TRANSFER_SERIAL)
            op.transfer_name = os.path.basename(
                remote_path.rstrip('/\\')) or remote_path
            op.transfer_status = 'scanning'
            # Transfers always run in the background: the prompt comes
            # back immediately and the live dashboard shows progress.
            op.background = True
            request = {'type': 'download', 'path': remote_path,
                       'recursive': True, 'stream': True, 'id': op.id}
            link.add(op)
            try:
                link.send(request)
            except OSError:
                link.drop(op)
                link.mark_lost()
                return 'rescan'
            print("[+] Preparing download {}...".format(remote_path))
            started.append(op)
        if started:
            _live_start()
            print("[+] {} download(s) started; the prompt is free. "
                  "Use 'cancel' to list or stop them.".format(
                      len(started)))
        return 'keep'
    if line.startswith(('uploaddir ', 'upload-dir ',
                        'uploadfolder ', 'upload-folder ')):
        line = 'upload ' + line.split(None, 1)[1]
    if line == 'upload' or line.startswith('upload '):
        if _run_upload(link, line) == 'dead':
            return 'rescan'
        return 'keep'
    if line == 'screenshot' or line.startswith('screenshot '):
        parts = split_args(line)
        save_as = parts[1] if len(parts) > 1 else None
        if save_as and '.' not in os.path.basename(save_as):
            save_as += '.jpg'
        op = Op('screenshot', next_request_id(), label='screenshot', save_as=save_as)
        if ask(link, op, {'type': 'screenshot'}) == 'dead':
            return 'rescan'
        return 'keep'
    if line in ('persist', 'unpersist'):
        op = Op('simple', next_request_id(), label=line)
        if ask(link, op, {'type': line}, cancelable=False, backgroundable=False) == 'dead':
            return 'rescan'
        return 'keep'
    if line == 'server' or line.startswith('server '):
        return _run_server_command(link, line)
    if line == 'search' or line.startswith('search '):
        # The whole search.py feature set runs on the client; this command is
        # only the thin bridge (search "help" -t system searches the machine).
        search_line = line[len('search'):].strip()
        if not search_line:
            print('[!] Usage: search "<query>" [options] ["> <target>" ...]')
            print('    Example: search "help" -t system')
            print('    Type "search -h" for every search.py option.')
            return 'keep'
        label = 'search ' + (search_line if len(search_line) <= 50
                             else search_line[:47] + '...')
        op = Op('search', next_request_id(), label=label)
        if ask(link, op, {'type': 'search', 'line': search_line}) == 'dead':
            return 'rescan'
        return 'keep'
    if line == 'shell':
        try:
            if not start_interactive_shell(link):
                return 'rescan'
        except OSError as e:
            print("[!] Connection lost: {}".format(e))
            return 'rescan'
        return 'keep'
    # 'screen-render' is the CLI name; 'screenshot-render' is kept as an
    # alias so both spellings (and the underscore forms) work.  Check the
    # first token only, so 'screen-render 0.5', 'screen_render .5' and a bare
    # 'screen-render' all match and nothing else does.
    head = line.split(None, 1)[0] if line.strip() else ''
    if head in ('screen-render', 'screen_render',
                'screenshot-render', 'screenshot_render'):
        # Silent screenshot every N seconds, shown live in the same browser
        # viewer a screen share uses.  0.5 s .. 1 h; default 1 s.
        parts = split_args(line)
        interval = SCREENSHOT_RENDER_DEFAULT_INTERVAL
        if len(parts) > 1:
            parsed = _render_interval(parts[1])
            if parsed is None:
                print('[!] Usage: screen-render [seconds]  '
                      '(0.5 - 3600; default 1)  alias: screenshot-render')
                return 'keep'
            interval = parsed
        _retire_screenshares(link)
        viewer = BrowserViewer()
        try:
            viewer.start()
        except Exception as e:
            print("[!] Could not start the local viewer: {}".format(e))
            return 'keep'
        op = Op('screenshare', next_request_id(), label='screen-render')
        op.viewer = viewer
        viewer.on_stop = op.ask_stop       # the page's Stop button is instant
        op.render = True
        print("[+] Screen render: one silent picture every {:g}s.".format(
            interval))
        print("[+] Waiting for the first picture from the client...")
        status = ask(link, op, {'type': 'screenshot_render',
                                'interval': interval})
        if status == 'dead':
            viewer.stop()
            return 'rescan'
        return 'keep'
    if line == 'screenshare' or line.startswith('screenshare '):
        parts = split_args(line)
        fps = None
        seconds = None
        if len(parts) > 1:
            try:
                fps = int(parts[1])
            except ValueError:
                fps = None
        if len(parts) > 2:
            try:
                seconds = float(parts[2])
                if seconds <= 0:
                    seconds = None
            except ValueError:
                seconds = None
        _retire_screenshares(link)
        viewer = BrowserViewer()
        try:
            viewer.start()
        except Exception as e:
            print("[!] Could not start the local viewer: {}".format(e))
            return 'keep'
        op = Op('screenshare', next_request_id(), label='screenshare')
        op.seconds = seconds
        op.viewer = viewer
        request = {'type': 'screenshare'}
        if fps:
            request['fps'] = fps
        print("[+] Waiting for the first frame from the client...")
        status = ask(link, op, request)
        if status == 'dead':
            viewer.stop()
            return 'rescan'
        return 'keep'
    # anything else is a shell command for the client
    label = line if len(line) <= 60 else line[:57] + '...'
    op = Op('cmd', next_request_id(), label=label)
    if ask(link, op, {'type': 'cmd', 'data': line}) == 'dead':
        return 'rescan'


class PrefixSocket(object):
    """A socket with a few bytes already consumed by protocol detection.

    recv() returns the prefix first, then delegates to the real socket.  Every
    other operation (send, fileno, settimeout, shutdown, socket options, ...)
    goes straight to the raw socket, so HttpTunnel/ClientLink and select() see
    the same object they always did.
    """

    def __init__(self, raw, prefix=b''):
        self.raw = raw
        self._prefix = bytearray(prefix)

    def recv(self, size, flags=0):
        if self._prefix:
            if flags & getattr(socket, 'MSG_PEEK', 0):
                return bytes(self._prefix[:size])
            data = bytes(self._prefix[:size])
            del self._prefix[:size]
            return data
        return self.raw.recv(size, flags)

    def __getattr__(self, name):
        return getattr(self.raw, name)

    def close(self):
        try:
            self.raw.close()
        except OSError:
            pass

    def shutdown(self, how):
        try:
            self.raw.shutdown(how)
        except OSError:
            pass


def _read_initial(conn, want=8, timeout=HTTP_HANDSHAKE_TIMEOUT):
    """Read enough bytes to identify the first protocol without blocking a
    normal client forever.  The bytes are not discarded; PrefixSocket replays
    them to the selected handler."""
    data = bytearray()
    try:
        conn.settimeout(timeout)
    except (AttributeError, OSError):
        pass
    try:
        while len(data) < want:
            chunk = conn.recv(want - len(data))
            if not chunk:
                break
            data += chunk
            # "CMON2\n" is only six bytes; waiting for eight would deadlock
            # until the handshake timeout because the client waits for our ack.
            if data.startswith(b'CMON2') and b'\n' in data:
                break
    except (socket.timeout, TimeoutError):
        pass
    finally:
        try:
            conn.settimeout(None)
        except (AttributeError, OSError):
            pass
    return bytes(data)


def _read_magic_line(prefixed):
    buf = bytearray(prefixed._prefix)
    while b'\n' not in buf:
        if len(buf) > 2048:
            raise OSError('CMON2 handshake line is too long')
        chunk = prefixed.raw.recv(256)
        if not chunk:
            raise OSError('client closed during the CMON2 handshake')
        buf += chunk
    end = buf.index(b'\n') + 1
    line = bytes(buf[:end])
    prefixed._prefix = bytearray(buf[end:])
    return line


def _looks_like_http(data):
    return any(data.startswith(method) for method in
               (b'GET ', b'POST ', b'HEAD ', b'PUT ', b'OPTIONS ',
                b'CONNECT ', b'PATCH ', b'DELETE ', b'PRI '))


def _finish_client_link(client_socket, addr, env, transport_label,
                        new_protocol, features=None):
    """Create/register one control link after its hello has been read."""
    link = ClientLink(client_socket, addr)
    link.env = env
    link.instance = (features or {}).get('instance') or ''
    link.on_dead = _link_died
    # Per-frame acknowledgements let a client avoid filling a slow tunnel's
    # buffers with stale screen frames.  Every transport has a reverse path
    # (WebSocket/TCP directly, HTTP-stream/half over /down, poll over the next
    # down request), so acks are enabled everywhere.  Old clients never
    # advertise the capability and keep the old send-only behavior.
    link.frame_ack = bool((features or {}).get('frame_ack'))
    if new_protocol:
        # This acknowledgement is the final end-to-end proof: it only reaches
        # the client after its hello arrived here.  A proxy that buffers
        # request bodies fails here and the client falls back to half-duplex.
        ack = {'type': 'hello_ack', 'transport': transport_label,
               'version': CMON_VERSION}
        if link.frame_ack:
            ack['frame_ack'] = True
        link.send(ack)
    _async_print("[+] Client connected: {} [{}]".format(addr, transport_label))
    try:
        env_text = _capture_text(print_client_env, env)
    except Exception as e:
        env_text = "[!] Bad environment report from the client: {}".format(e)
    if env_text:
        link.say(env_text)
    if link.dead:
        link.close()
        return link
    became_active = _register_link(link)
    if link.dead:
        link.close()
        return link
    if link.resumed:
        _async_print("[i] Client reconnected - session {} resumed{}.".format(
            link.number, " and is active" if became_active else ""))
    if became_active:
        return link                # the prompt shows the help right away
    current = _active_link()
    _async_print("[+] Session {} is ready (active: session {}). "
                 "'session {}' switches to it.".format(
                     link.number, current.number if current else '?', link.number))
    return link


def _finish_control_link(client_socket, addr, transport_label, new_protocol,
                         timeout):
    """Read one control hello in a worker, never in the accept loop.

    A buffering HTTP proxy may hold a POST body for its full timeout.  If the
    accept loop waited for that hello, it could not accept the /down and /up
    requests needed by the client's half-duplex fallback (or a second client).
    """
    try:
        env, features = read_hello(client_socket, timeout=timeout,
                                    require=new_protocol)
        if env is None:
            raise OSError('client did not complete the application hello')
        _finish_client_link(client_socket, addr, env, transport_label,
                            new_protocol, features)
    except Exception as e:
        try:
            client_socket.close()
        except OSError:
            pass
        _async_print("[!] Dropped a bad connection from {}: {}".format(addr, e))
    finally:
        _CONTROL_WORKERS.release()


MAX_CONNECTION_WORKERS = 256
_CONTROL_WORKERS = threading.BoundedSemaphore(MAX_CONNECTION_WORKERS)
_CONNECTION_WORKERS = threading.BoundedSemaphore(MAX_CONNECTION_WORKERS)


def _serve_connection(raw_socket, addr, tls_context=None):
    """Identify and serve one accepted connection.

    This runs in its own thread so a TLS handshake, a slow HTTP header, or a
    tunnel that buffers a request body can never stop the listener from
    accepting /down, /up, health checks, or another client.  The function
    returns after handing a live control/shell connection to its owner."""
    client_socket = raw_socket
    link = None
    keep_open = False
    new_protocol = False
    transport_label = 'TCP'
    try:
        _tune_link_socket(raw_socket)
        # Peek before wrapping: the TLS ClientHello starts with 0x16.
        # MSG_PEEK is only used on the plain socket (SSLSocket does not
        # consistently support it), and the client is still waiting for
        # our answer, so this cannot race with application data.
        first = b''
        try:
            raw_socket.settimeout(HTTP_HANDSHAKE_TIMEOUT)
            first = raw_socket.recv(1, socket.MSG_PEEK)
        except (socket.timeout, TimeoutError):
            first = b''
        if first == b'\x16':
            if tls_context is None:
                raise OSError('TLS connection but no server certificate is ready')
            try:
                client_socket = tls_context.wrap_socket(raw_socket,
                                                        server_side=True)
                client_socket.settimeout(None)
            except (OSError, ssl.SSLError) as e:
                raise OSError('TLS handshake failed: {}'.format(e))
            _tune_link_socket(client_socket)
            transport_label = 'HTTPS'
        initial = _read_initial(client_socket, 8, HTTP_HANDSHAKE_TIMEOUT)
        if not initial:
            raise OSError('client closed before sending anything')

        if initial.startswith(b'CMON2'):
            # Raw TCP/TLS.  A line (not a guessed JSON length) is used so
            # a shell channel can carry an unguessable token and so a
            # public TCP tunnel has an unambiguous handshake.
            new_protocol = True
            prefixed = PrefixSocket(client_socket, initial)
            client_socket = prefixed
            line = _read_magic_line(prefixed)
            text = line.decode('ascii', 'replace').strip()
            if text.startswith('CMON2 SHELL '):
                token = text[len('CMON2 SHELL '):].strip()
                if not token:
                    prefixed.sendall(b'CMON2 ERR missing-token\n')
                    raise OSError('shell handshake has no token')
                prefixed.sendall(CMON_ACK)
                try:
                    SHELL_CHANNELS.put_nowait((prefixed, addr, token))
                except queue.Full:
                    try:
                        prefixed.close()
                    except OSError:
                        pass
                else:
                    keep_open = True
                return
            if text == 'CMON2' or text.startswith('CMON2 CTRL'):
                prefixed.sendall(CMON_ACK)
                transport_label = 'TLS' if transport_label == 'HTTPS' else 'TCP'
            else:
                prefixed.sendall(b'CMON2 ERR unknown-command\n')
                raise OSError('unknown CMON2 handshake')

        elif _looks_like_http(initial):
            # HTTP/1.0, HTTP/1.1, HTTPS through a TLS-terminating tunnel,
            # health checks, WebSocket and the full-duplex tunnel body.
            prefixed = PrefixSocket(client_socket, initial)
            client_socket = prefixed
            kind, path, tunnel, headers = _http_accept(prefixed, addr=addr)
            if kind == 'half-up':
                # A /up connection may carry several Content-Length requests
                # (one persistent TLS handshake through a tunnel instead of a
                # fresh handshake for every keystroke).  Only loop when the
                # client explicitly asked for keep-alive.
                if not _http_wants_keep_alive(headers):
                    return
                while True:
                    kind, path, tunnel, headers = _http_accept(prefixed)
                    if (kind == 'half-up'
                            and _http_wants_keep_alive(headers)):
                        continue
                    return
            if kind in ('health', 'probe') or tunnel is None:
                return
            if kind == 'poll':
                # A shell poll session was queued in _http_accept.  A control
                # poll session becomes the byte pipe for _finish_control_link.
                if (path == '/poll/down'
                        and getattr(tunnel, 'role', '') == 'control'
                        and getattr(tunnel, 'control_started', False)):
                    client_socket = tunnel
                    transport_label = 'HTTP-poll'
                    new_protocol = True
                else:
                    return
            new_protocol = True
            if kind == 'half' and getattr(tunnel, 'role', '') == 'shell':
                token = getattr(tunnel, 'token', '')
                if not token:
                    tunnel.close()
                    raise OSError('half-duplex shell request has no token')
                try:
                    SHELL_CHANNELS.put_nowait((tunnel, addr, token))
                except queue.Full:
                    tunnel.close()
                else:
                    keep_open = True
                return
            if path == '/shell':
                token = (headers or {}).get('x-cmon-token', '')
                if not token:
                    tunnel.close()
                    raise OSError('HTTP shell request has no token')
                try:
                    SHELL_CHANNELS.put_nowait((tunnel, addr, token))
                except queue.Full:
                    tunnel.close()
                else:
                    keep_open = True
                return
            client_socket = tunnel
            if kind == 'poll':
                transport_label = 'HTTP-poll'
            elif kind == 'half':
                transport_label = 'HTTP-half'
            else:
                transport_label = ('HTTPS' if transport_label == 'HTTPS'
                                   else 'HTTP')
        else:
            # Legacy client: it starts directly with the 4-byte length +
            # JSON hello.  Keep it working without a magic prefix.
            client_socket = PrefixSocket(client_socket, initial)
            transport_label = 'TCP-legacy'

        # Every control handshake runs in its own small worker.  That keeps
        # the single accept thread free for tunneled /up requests, health
        # probes and additional clients even when a middlebox buffers a
        # request body for several seconds.
        if not _CONTROL_WORKERS.acquire(blocking=False):
            raise OSError('too many pending control handshakes')
        keep_open = True
        try:
            threading.Thread(
                target=_finish_control_link,
                args=(client_socket, addr, transport_label, new_protocol,
                      TUNNEL_PROBE_TIMEOUT if new_protocol else 1.5),
                name='control-{}'.format(addr[1]), daemon=True).start()
        except Exception:
            keep_open = False
            _CONTROL_WORKERS.release()
            raise
        return
    except Exception as e:
        if link is not None:
            link.close()
        _async_print("[!] Dropped a bad connection from {}: {}".format(addr, e))
    finally:
        if not keep_open:
            try:
                client_socket.close()
            except OSError:
                pass
            if client_socket is not raw_socket:
                try:
                    raw_socket.close()
                except OSError:
                    pass



def _connection_worker(raw_socket, addr, tls_context):
    """Run one connection handler and release its concurrency slot."""
    try:
        _serve_connection(raw_socket, addr, tls_context)
    finally:
        _CONNECTION_WORKERS.release()


def _accept_loop(server_socket, tls_context=None):
    """Accept every connection and serve each one in its own worker thread.

    One listener carries raw TCP, direct TLS, HTTP/1.0/1.1, HTTPS, WebSocket,
    health probes, interactive shells, and traffic arriving through a Pinggy
    or ngrok tunnel.  Nothing a client sends may kill this thread: a malformed
    handshake closes only that one connection.
    """
    while True:
        try:
            raw_socket, addr = server_socket.accept()
        except OSError:
            return                      # the controller is shutting down
        if not _CONNECTION_WORKERS.acquire(blocking=False):
            try:
                raw_socket.close()
            except OSError:
                pass
            continue
        try:
            threading.Thread(
                target=_connection_worker,
                args=(raw_socket, addr, tls_context),
                name='conn-{}'.format(addr[1] if isinstance(addr, tuple)
                                      else addr),
                daemon=True).start()
        except Exception:
            _CONNECTION_WORKERS.release()
            try:
                raw_socket.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Web GUI — the interactive control center
#
# A full browser front end for this controller.  Every feature the terminal
# has is clickable there: sessions switch with a click (the controller runs
# the very same 'session <id>' switch under the hood), the file browser
# silently runs listing commands on the client and shows files/folders
# (hidden ones included), a little icon on every row downloads it with the
# normal streamed transfer and hands the file to the browser, drag & drop
# uploads run the normal 'upload' pipeline, Upload & Execute runs 'upex',
# the screenshot button captures the client's screen right into the page,
# the screen share opens as a live MJPEG view in its own tab, and the shell
# tab is a real interactive PTY on the same authenticated second channel the
# terminal 'shell' command uses.
#
# Nothing here invents a new client protocol: the GUI presses the same
# buttons the prompt does, only invisibly.  The terminal keeps working
# exactly as before, side by side.
#
# Enabled by default on http://127.0.0.1:8080 (npm start / python3
# controller.py).  --no-gui turns it off; --gui-port / --gui-host /
# --gui-token adjust it.
# ---------------------------------------------------------------------------

GUI_SETTINGS = {'enabled': True, 'host': '127.0.0.1', 'port': 8080,
                'token': ''}
GUI_STATE = None                  # GuiDashboard, created by start_gui_dashboard()
GUI_PENDING_COMMANDS = deque()    # browser-submitted commands, waiting
GUI_CMD_LOCK = threading.Lock()
GUI_CMD_COND = threading.Condition()   # wakes the browser-command dispatcher


def _gui_term_text(text):
    """Sanitize raw shell output for the browser terminal model.

    Colour and OSC escapes are dropped, but the two redraw escapes shells
    actually use are re-injected as single control sentinels the page
    understands: \\x01 = EL (cut the line at the cursor), \\x02 = ED (clear
    the screen).  \\r, \\b and \\t survive verbatim - they are what makes
    echo, backspace and column-aligned output behave like a real terminal
    instead of one div per network chunk.

    This one-shot form is only safe for text that never splits an escape
    sequence.  Shell output arrives as network chunks and Windows ConPTY
    emits a dense stream of short escapes that straddle chunk boundaries
    constantly, so GuiShell feeds its chunks through _gui_term_feed()."""
    if '\x1b' in text:
        for el in ('\x1b[0K', '\x1b[K'):
            text = text.replace(el, '\x01')
        for ed in ('\x1b[0J', '\x1b[J', '\x1b[1J', '\x1b[2J'):
            text = text.replace(ed, '\x02')
    return _gui_ansi_strip(text).replace('\x00', '')


# Complete CSI sequences the browser terminal model understands as sentinels.
_GUI_EL_SEQS = ('\x1b[K', '\x1b[0K')
_GUI_ED_SEQS = ('\x1b[J', '\x1b[0J', '\x1b[1J', '\x1b[2J')
_GUI_MAX_PEND = 512          # a malformed sequence may never wedge the stream


def _gui_term_feed(state, text):
    """Chunk-boundary-safe _gui_term_text().

    state is a dict owned by one shell session and carries a partial escape
    sequence from the previous chunk.  ConPTY (Windows) writes its frame as
    many tiny writes, so a CSI or OSC is regularly split across two recv()
    chunks; a per-chunk stripper turned the fragments into visible garbage
    ('[3J', '[H', the window title text...) and an unterminated OSC swallowed
    the rest of its chunk - the Windows browser shell showed nothing useful.
    Complete sequences are sanitized exactly like _gui_term_text() does."""
    text = state.pop('pend', '') + text
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch != '\x1b':
            out.append(ch)
            i += 1
            continue
        j = i + 1
        if j >= n:                      # bare ESC: its tail is in the next chunk
            state['pend'] = '\x1b'
            break
        nxt = text[j]
        if nxt == '[':                  # CSI ... final byte in @..~
            k = j + 1
            while k < n and not ('@' <= text[k] <= '~'):
                k += 1
            if k >= n:
                state['pend'] = text[i:]
                break
            seq = text[i:k + 1]
            if seq in _GUI_EL_SEQS:
                out.append('\x01')
            elif seq in _GUI_ED_SEQS:
                out.append('\x02')
            i = k + 1
            continue
        if nxt == ']':                  # OSC ... BEL or ESC \
            k = j + 1
            while k < n:
                c = text[k]
                if c == '\x07':
                    k += 1
                    break
                if c == '\x1b':
                    if k + 1 < n and text[k + 1] == '\\':
                        k += 2
                    break               # ST, or an abandoned OSC: reprocess ESC
                k += 1
            else:
                state['pend'] = text[i:]    # still open at the end of the chunk
                break
            i = k
            continue
        i = j + 1                       # two-byte escape (ESC 7, ESC c, ...)
    pend = state.get('pend')
    if pend and len(pend) > _GUI_MAX_PEND:
        # A sequence that never finished is malformed: drop it instead of
        # holding the terminal's output back forever.
        state['pend'] = ''
        out.insert(0, _gui_ansi_strip(pend))
    return ''.join(out).replace('\x00', '')


def _gui_ansi_strip(text):
    """Remove ANSI/OSC escape sequences so browser text stays readable."""
    if '\x1b' not in text:
        return text.replace('\x00', '')
    out = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '\x1b' and i + 1 < n:
            nxt = text[i + 1]
            if nxt == '[':                      # CSI ... final byte
                i += 2
                while i < n and not ('@' <= text[i] <= '~'):
                    i += 1
                i += 1
                continue
            if nxt == ']':                      # OSC ... BEL or ST
                i += 2
                while i < n:
                    if text[i] == '\x07':
                        i += 1
                        break
                    if text[i] == '\x1b' and i + 1 < n and text[i + 1] == '\\':
                        i += 2
                        break
                    i += 1
                continue
            i += 2                              # two-byte escape (ESC 7, ESC c...)
            continue
        out.append(ch)
        i += 1
    return ''.join(out).replace('\x00', '')


class GuiShell(object):
    """One interactive remote shell driven from the browser.

    It uses the same authenticated second connection as the terminal shell
    (the client dials back with the CMON2 SHELL token), so the client needs no
    new protocol at all - and the controller's own terminal shell keeps
    working independently while a browser shell runs."""

    def __init__(self, dashboard):
        self.dashboard = dashboard
        self.lock = threading.Lock()
        self.conn = None
        self.client_os = ''
        self.out = []
        self._pend = b''                # a UTF-8 character split mid-chunk
        self._esc = {}                  # an escape sequence split mid-chunk
        self.version = 1

    def snapshot(self):
        with self.lock:
            return {'active': self.conn is not None,
                    'client_os': self.client_os,
                    'tail': self.out[-300:],
                    'version': self.version}

    def write_out(self, data):
        """Shell output -> the browser terminal.

        The text keeps its \r / \b / \t control characters: the page's
        terminal model needs them to echo keystrokes on one line, fix typos
        and align columns instead of stacking every chunk on its own line.
        A multi-byte character split across two recv() chunks is held back
        until its tail arrives, so UTF-8 never turns into '?' pairs."""
        data = bytes(data)
        if self._pend:
            data = self._pend + data
            self._pend = b''
        while data:
            try:
                text = data.decode('utf-8')
                data = b''
            except UnicodeDecodeError as exc:
                start = exc.start
                if not start and len(data) <= 3:
                    self._pend = data          # a character's first bytes only
                    return
                if start and start >= len(data) - 3:
                    text = data[:start].decode('utf-8', 'replace')
                    self._pend = data[start:]  # truncated tail: wait for more
                    data = b''
                    if len(self._pend) > 4:    # garbage must never wedge us
                        text += self._pend.decode('utf-8', 'replace')
                        self._pend = b''
                else:
                    text = data[:start + 1].decode('utf-8', 'replace')
                    data = data[start + 1:]
            if not text:
                continue
            text = _gui_term_feed(self._esc, text)
            if not text:
                continue
            with self.lock:
                self.out.append(text)
                if len(self.out) > 800:
                    del self.out[:len(self.out) - 800]
                self.version += 1
            self.dashboard.publish({'kind': 'shell_out', 'data': text})

    def write_in(self, data):
        """Keystrokes from the browser towards the client's PTY."""
        with self.lock:
            conn = self.conn
        if conn is None:
            return False
        try:
            conn.sendall(bytes(data))
            return True
        except OSError:
            return False

    def attach(self, conn, client_os):
        with self.lock:
            self.conn = conn
            self.client_os = client_os or ''
            self.out = []
            self._pend = b''
            self._esc = {}
            self.version += 1

    def detach(self):
        with self.lock:
            self.conn = None
            self._pend = b''
            self._esc = {}
            self.version += 1

    def stop(self):
        with self.lock:
            conn = self.conn
        if conn is None:
            return False
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            conn.close()
        except OSError:
            pass
        return True


class GuiDashboard(object):
    """Shared browser state: the event log, session snapshots, GUI-started
downloads (served back to the browser when ready), screenshots, and the
live event stream (SSE) the page listens on."""

    def __init__(self):
        self.lock = threading.Lock()
        self.logs = []                    # capped list of complete lines
        self.version = 1
        self.pending = ''                 # partial line not yet newline-ended
        self.subscribers = []
        self.shell = GuiShell(self)
        self.started_at = time.time()
        # -- interactive GUI extras ----------------------------------------
        self.dl = {}                      # download id -> record dict
        self.dl_seq = itertools.count(1)
        self.shots = []                   # newest screenshot first
        self.shot_lock = threading.Lock()
        self.shot_busy = threading.Lock()
        self.shot_seq = itertools.count(1)   # unique ids even in the same ms
        self.screen_lock = threading.Lock()
        self.screen_op = None             # the GUI-started screenshare Op
        self._tmp = None
        self._tmp_lock = threading.Lock()
        try:
            atexit.register(self._cleanup_tmp)
        except Exception:
            pass

    def tmp_dir(self):
        """One scratch folder for everything the GUI moves around."""
        with self._tmp_lock:
            if self._tmp is None:
                try:
                    self._tmp = tempfile.mkdtemp(prefix='cmon_gui_')
                except OSError:
                    self._tmp = os.path.join(tempfile.gettempdir(), 'cmon_gui')
                    try:
                        os.makedirs(self._tmp, exist_ok=True)
                    except OSError:
                        pass
            return self._tmp

    def _cleanup_tmp(self):
        path = self._tmp
        if not path:
            return
        try:
            shutil.rmtree(path, ignore_errors=True)
        except Exception:
            pass

    # -- terminal log feed ---------------------------------------------------
    def feed_text(self, text):
        if not text:
            return
        lines = []
        with self.lock:
            self.pending += str(text)
            while '\n' in self.pending:
                line, _sep, self.pending = self.pending.partition('\n')
                line = _gui_ansi_strip(line).rstrip('\r')
                if line.strip():
                    self.logs.append('{} │ {}'.format(
                        time.strftime('%H:%M:%S'), line))
                    lines.append(line)
            if len(self.logs) > 1200:
                del self.logs[:len(self.logs) - 1200]
            self.version += 1
        if lines:
            self.publish({'kind': 'log', 'lines': lines})

    def event(self, text):
        """A controller-generated note: always one complete line, shown at
        once (feed_text() above waits for the terminal's newline)."""
        line = _gui_ansi_strip(str(text or '')).rstrip('\r')
        if not line.strip():
            return
        with self.lock:
            self.logs.append('{} \u2502 {}'.format(
                time.strftime('%H:%M:%S'), line))
            if len(self.logs) > 1200:
                del self.logs[:len(self.logs) - 1200]
            self.version += 1
        self.publish({'kind': 'log', 'lines': [line]})

    def feed_bytes(self, data):
        # Raw byte writers (sys.stdout.buffer, the shell bridge) land here.
        try:
            self.feed_text(bytes(data).decode('utf-8', 'replace'))
        except Exception:
            pass

    def tail(self, count=400):
        with self.lock:
            return self.logs[-count:]

    # -- browser subscribers (SSE) --------------------------------------------
    def subscribe(self):
        box = queue.Queue(maxsize=500)
        with self.lock:
            self.subscribers.append(box)
        return box

    def unsubscribe(self, box):
        with self.lock:
            try:
                self.subscribers.remove(box)
            except ValueError:
                pass

    def publish(self, event):
        with self.lock:
            subscribers = list(self.subscribers)
        for box in subscribers:
            try:
                box.put_nowait(event)
            except queue.Full:
                pass                    # a slow browser still gets /api/state

    # -- GUI downloads --------------------------------------------------------
    def add_download(self, remote_path, name, op, link):
        record = {'id': 'g{}'.format(next(self.dl_seq)), 'name': name,
                  'remote': remote_path, 'op': op, 'link': link,
                  'status': 'downloading', 'error': '', 'ready_path': '',
                  'zip_path': '', 'kind': '', 'started': time.time()}
        with self.lock:
            self.dl[record['id']] = record
        return record

    def download_record(self, did):
        with self.lock:
            return self.dl.get(did)

    # -- screenshots ------------------------------------------------------------
    def add_shot(self, path, size):
        # A monotonic id (not a millisecond timestamp): two shots taken in
        # the same millisecond are still different pictures for the browser.
        with self.shot_lock:
            shot = {'id': 's{}'.format(next(self.shot_seq)), 'path': path,
                    'size': size, 'ts': time.time()}
            self.shots.insert(0, shot)
            del self.shots[12:]
        return shot

    def last_shot(self):
        with self.shot_lock:
            return self.shots[0] if self.shots else None

    def shot_by_id(self, shot_id):
        with self.shot_lock:
            for shot in self.shots:
                if shot['id'] == shot_id:
                    return shot
        return None

    # -- snapshot --------------------------------------------------------------
    def state(self):
        sessions = []
        transfers = []
        screen = {'active': False, 'frames': 0}
        with SESSIONS_COND:
            current = CURRENT_LINK[0]
            links = [(number, SESSIONS[number]) for number in sorted(SESSIONS)
                     if not SESSIONS[number].dead]
        for number, link in links:
            sessions.append({
                'number': number,
                'address': _fmt_addr(link.addr),
                'label': _session_env_label(link),
                'os': (link.env or {}).get('os') or 'unknown',
                'jobs': len(link.jobs()),
                'active': link is current,
            })
            for op in link.snapshot():
                if op.kind not in ('upload', 'download', 'screenshare'):
                    continue
                if op.done.is_set() and op.kind != 'download':
                    continue
                if op.done.is_set() and op.kind == 'download':
                    # GUI downloads keep their own records below; a finished
                    # terminal download has nowhere to go, so drop the row.
                    if op.transfer_serial is None or not op.background:
                        continue
                done = _transfer_done_bytes(op)
                total = op.transfer_total
                row = {'serial': op.transfer_serial,
                       'kind': op.kind,
                       'name': op.transfer_name or op.label,
                       'status': ('finished' if op.done.is_set() else
                                  ('canceling' if op.canceled else
                                   op.transfer_status or 'running')),
                       'done': done,
                       'total': total,
                       'files': op.transfer_files,
                       'error': '',
                       'session': number,
                       'gui_id': ''}
                if op.kind == 'download' and op.transfer is not None \
                        and op.transfer.error:
                    row['error'] = op.transfer.error
                if op.kind == 'screenshare':
                    row['status'] = ('stopping' if op.stopping else 'streaming')
                    row['done'] = op.frames
                    row['total'] = None
                transfers.append(row)
        with self.lock:
            gui_downloads = list(self.dl.values())
        for record in gui_downloads:
            op = record.get('op')
            if op is not None:
                record['done'] = _transfer_done_bytes(op)
                record['total'] = op.transfer_total
                record['files'] = op.transfer_files
                if op.transfer is not None and op.transfer.error \
                        and record['status'] != 'error':
                    record['status'] = 'error'
                    record['error'] = op.transfer.error
            transfers.append({
                'serial': None,
                'kind': 'download',
                'name': record['name'],
                'status': record['status'],
                'done': record.get('done', 0),
                'total': record.get('total'),
                'files': record.get('files'),
                'error': record.get('error', ''),
                'session': (record['link'].number
                            if record.get('link') is not None else None),
                'gui_id': record['id'],
            })
        share_op = self.screen_op
        if share_op is not None and not share_op.done.is_set():
            screen = {'active': True, 'frames': share_op.frames}
        else:
            for _number, link in links:
                found = False
                for op in link.snapshot():
                    if (op.kind == 'screenshare' and not op.done.is_set()
                            and not op.stopping and op.viewer is not None):
                        screen = {'active': True, 'frames': op.frames}
                        found = True
                        break
                if found:
                    break
        last = self.last_shot()
        queued = len(QUEUED_COMMANDS) + len(GUI_PENDING_COMMANDS)
        return {'port': PORT,
                'uptime_s': int(time.time() - self.started_at),
                'terminal_shell_active': bool(SHELL_ACTIVE),
                'queued_commands': queued,
                'sessions': sessions,
                'transfers': transfers,
                'screen': screen,
                'last_shot': last,
                'shell': self.shell.snapshot()}


class _GuiTeeBuffer(object):
    """sys.stdout.buffer proxy: bytes still reach the terminal, and a decoded
copy feeds the dashboard (this is what _shell_stdout() writes through)."""

    def __init__(self, stream, dashboard):
        self._stream = stream
        self._dashboard = dashboard

    def write(self, data):
        try:
            self._dashboard.feed_bytes(data)
        except Exception:
            pass
        return self._stream.buffer.write(data)

    def flush(self):
        try:
            return self._stream.buffer.flush()
        except Exception:
            pass

    def __getattr__(self, name):
        return getattr(self._stream.buffer, name)


class _GuiTee(object):
    """sys.stdout wrapper: terminal output is copied into the dashboard log."""

    def __init__(self, stream, dashboard):
        self._stream = stream
        self._dashboard = dashboard
        self.buffer = _GuiTeeBuffer(stream, dashboard)

    def write(self, text):
        try:
            self._dashboard.feed_text(text)
        except Exception:
            pass
        return self._stream.write(text)

    def flush(self):
        try:
            return self._stream.flush()
        except Exception:
            pass

    def isatty(self):
        try:
            return self._stream.isatty()
        except Exception:
            return False

    def fileno(self):
        return self._stream.fileno()

    def __getattr__(self, name):
        return getattr(self._stream, name)


def gui_submit_command(line):
    """Queue a dashboard command for the GUI dispatcher.

The browser console echoes the line itself (it IS the prompt there), so no
extra '[gui] controller> ...' copy is pushed into the log any more.  The
dispatcher thread below runs the command even while the terminal prompt
sits blocked in input() - that was the bug where pressing Enter in the
browser did nothing until the terminal user typed something."""
    line = str(line or '').strip()
    if not line:
        return
    with GUI_CMD_COND:
        GUI_PENDING_COMMANDS.append(line)
        GUI_CMD_COND.notify()


def _gui_request_leave():
    """'exit' typed in the browser console: leave the controller.

The clean path is the very SIGINT Ctrl+C would send: it must reach the
prompt thread (the one that may be blocked in input()), so pthread_kill
aims at that thread specifically - raise_signal() would only signal the
calling thread and the flag would sit unseen.  Clients keep running and
reconnect, exactly like Ctrl+C in the terminal."""
    _gui_note('[+] GUI exit requested - leaving the controller (every client '
              'keeps running and reconnects).')
    if os.name == 'posix':
        try:
            signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)
            return
        except (AttributeError, OSError, ValueError):
            pass
        try:
            os.kill(os.getpid(), signal.SIGINT)
            return
        except (AttributeError, OSError, ValueError):
            pass
    _gui_note('[!] This platform needs the terminal: press Ctrl+C there (or '
              'close it) to leave.')


def _gui_run_client_command(link, line):
    """A plain shell command from the browser: run it as a background op.

Output is printed by the reader thread when it arrives (exactly like a
command the terminal moved to the background with Ctrl+B), so the browser
console never blocks - the next command can be typed right away.  The op
shows up in 'jobs' and can be stopped from the GUI like any job."""
    label = line if len(line) <= 60 else line[:57] + '...'
    op = Op('cmd', next_request_id(), label=label)
    op.background = True
    op.gui = True                     # answers print without the [background] tag
    try:
        link.add(op)
        link.send({'type': 'cmd', 'data': line, 'id': op.id})
    except OSError:
        link.drop(op)
        link.mark_lost()
        _gui_note('[!] The session connection is gone.')
        return

    def watcher():
        deadline = time.time() + 24 * 3600.0
        while not op.done.is_set() and not link.dead:
            if time.time() > deadline:
                try:
                    op.cancel('GUI timeout')
                except Exception:
                    pass
                break
            time.sleep(0.2)
        try:
            link.drop(op)
        except Exception:
            pass

    threading.Thread(target=watcher, name='gui-cmd', daemon=True).start()


def _gui_cancel_command(link, argument):
    """The browser version of 'cancel': no y/N prompt (the browser has the
stop buttons for that), everything else identical."""
    rows = _active_transfers(link)
    if not rows:
        print("[+] Nothing is uploading or downloading right now.")
        return
    _print_transfer_menu(link)
    argument = (argument or '').strip()
    if not argument:
        print("[+] GUI: cancel <number> [<number> ...] or 'cancel all' stops "
              "them right away (no prompt here);")
        print("    the [x] button on a transfer row does the same.")
        return
    choices = _parse_cancel_choices(argument,
                                    [row.transfer_serial for row in rows])
    if not choices:
        print("[!] Use the numbers shown above, 'all', or ranges like 2-4.")
        return
    chosen = [row for row in rows if row.transfer_serial in choices]
    link.pause_transfer_senders()
    try:
        for op in chosen:
            print("[+] Canceling: {}".format(_transfer_row_text(op)))
            op.cancel('GUI cancel')
    finally:
        link.resume_transfer_senders()


def _gui_dispatch_line(link, line):
    """Run one browser-console command on the active session.

A few commands get a browser-native version first ('shell' opens the
browser PTY instead of stealing the controller's terminal, 'screenshare'
opens the live tab, ...); everything else goes through the very same
dispatch table the terminal prompt uses."""
    parts = line.split()
    head = parts[0] if parts else ''
    if line in ('exit', 'quit'):
        _gui_request_leave()
        return 'leave'
    if head == 'shell' and len(parts) == 1:
        started, message = gui_shell_start(34, 120)
        if started:
            _gui_note('[+] GUI shell: {} - switch to the Shell tab and type.'
                      .format(message))
        else:
            _gui_note('[!] GUI shell: {}'.format(message))
        return 'keep'
    if head == 'screenshare':
        fps = None
        if len(parts) > 1:
            try:
                fps = int(parts[1])
            except ValueError:
                fps = None
        result = gui_screen_start(fps)
        if result.get('ok'):
            if GUI_STATE is not None:
                GUI_STATE.publish({'kind': 'open_screen'})
        else:
            _gui_note('[!] GUI screenshare: {}'.format(result.get('error')))
        return 'keep'
    if head in ('screen-render', 'screen_render',
                'screenshot-render', 'screenshot_render'):
        # Same name(s) as the terminal prompt, but started in the GUI worker so
        # this dispatcher stays free: a screen-render runs until stopped (up to
        # hours), and blocking here would freeze every later console command.
        interval = (parts[1] if len(parts) > 1
                    else SCREENSHOT_RENDER_DEFAULT_INTERVAL)
        result = gui_screen_start(interval=interval)
        if not result.get('ok'):
            _gui_note('[!] GUI screen-render: {}'.format(result.get('error')))
        return 'keep'
    if head == 'screenshot' and len(parts) == 1:
        result = gui_screenshot_start()
        if not result.get('ok'):
            _gui_note('[!] GUI screenshot: {}'.format(result.get('error')))
        return 'keep'
    if head == 'cancel':
        _gui_cancel_command(link, ' '.join(parts[1:]))
        return 'keep'
    if head in ('upex',):
        # 'upex' with no argument prints the usage; a real upex needs a local
        # file, so it goes through the shared dispatcher (quiet waits).
        return _serve_one_command(link, line)
    # Plain commands (whoami, ls, cd, ping, ...) run as background ops so the
    # console stays free; special commands (session, jobs, stop, download,
    # upload, upex <file>, exit session, persist, show options) go through
    # the shared dispatcher exactly as if typed at the terminal prompt.
    specials = ('session', 'connect', 'jobs', 'ps', 'stop', 'download',
                'downloaddir', 'download-dir', 'downloadfolder',
                'download-folder', 'upload', 'uploaddir', 'upload-dir',
                'uploadfolder', 'upload-folder', 'upex', 'persist',
                'unpersist', 'screenshot', 'screenshare', 'shell', 'cancel',
                'search', 'server', 'exit', 'quit', 'show')
    if head in specials or line.rstrip().endswith('&'):
        return _serve_one_command(link, line)
    _gui_run_client_command(link, line)
    return 'keep'


def _gui_command_dispatcher():
    """The browser console's prompt thread.

Browser commands used to sit in a queue until the terminal user pressed
Enter - now this thread runs them the moment they arrive.  It shares
DISPATCH_LOCK with the terminal prompt, so a terminal command and a browser
command never interleave; while the terminal runs one, the browser simply
waits its turn (and vice versa)."""
    while True:
        with GUI_CMD_COND:
            while not GUI_PENDING_COMMANDS:
                GUI_CMD_COND.wait(0.5)
            line = GUI_PENDING_COMMANDS.popleft()
        try:
            link = _active_link()
            if link is None or link.dead:
                # No session yet: same handling the waiting prompt does.
                text = line.strip()
                if text in ('exit', 'quit'):
                    _gui_request_leave()
                    continue
                if _handle_local_command(text):
                    continue
                if text:
                    _gui_requeue_for_client(text)
                continue
            with DISPATCH_LOCK:
                outcome = _gui_dispatch_line(link, line)
            if outcome == 'leave':
                continue            # _gui_request_leave() already acted
        except Exception as exc:    # a GUI command must never kill the thread
            try:
                _gui_note('[!] GUI command failed: {}'.format(exc))
            except Exception:
                pass


def _gui_requeue_for_client(text):
    """A browser command typed before any client connected: keep it for the
prompt, exactly like a command typed into the waiting terminal."""
    with GUI_CMD_LOCK:
        QUEUED_COMMANDS.append(text)
    try:
        with SESSIONS_COND:
            SESSIONS_COND.notify_all()
    except Exception:
        pass


def _drain_gui_commands():
    """Browser-submitted commands waiting for the prompt (when the GUI is
    off this is always empty, so the hot paths stay untouched)."""
    if not GUI_PENDING_COMMANDS:
        return []
    with GUI_CMD_LOCK:
        pending = list(GUI_PENDING_COMMANDS)
        GUI_PENDING_COMMANDS.clear()
    return pending


def _gui_note(text):
    """A background note for both views: on the terminal it behaves like
    every other async note (queued while an interactive shell owns the
    screen), and in the browser it always shows immediately."""
    if SHELL_ACTIVE and GUI_STATE is not None:
        GUI_STATE.event(text)   # the terminal is a raw remote shell now
    _async_print(text)


def _gui_shell_worker(link, gui_shell, rows, cols):
    """Run one browser-driven remote shell in the background.

    Same handshake as start_interactive_shell(): an authenticated second
    connection the client opens back to us.  Output goes to the dashboard
    instead of this terminal.  Channels that carry somebody else's token are
    put back, so a terminal 'shell' started at the same moment still works."""
    token = secrets.token_urlsafe(24)
    op = None
    try:
        op = link.add(Op('simple', next_request_id(), label='browser shell'))
        try:
            link.send({'type': 'shell', 'id': op.id, 'token': token,
                       'version': 2})
        except OSError:
            link.mark_lost()
            _gui_note('[!] Browser shell: the session connection is gone.')
            return
        conn = None
        addr = None
        deadline = time.time() + SHELL_ACCEPT_TIMEOUT
        while conn is None:
            if link.dead or op.done.is_set():
                break
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            try:
                candidate, candidate_addr, candidate_token = SHELL_CHANNELS.get(
                    timeout=min(0.2, remaining))
            except (queue.Empty, ValueError):
                continue
            if not candidate_token or not secrets.compare_digest(
                    str(candidate_token), token):
                try:
                    SHELL_CHANNELS.put_nowait(
                        (candidate, candidate_addr, candidate_token))
                except queue.Full:
                    try:
                        candidate.close()
                    except OSError:
                        pass
                time.sleep(0.05)
                continue
            conn, addr = candidate, candidate_addr
        if conn is None:
            if op.done.is_set():
                _gui_note('[!] Browser shell: the client refused the shell '
                          '(its message is printed above).')
            else:
                _gui_note('[!] Browser shell: the client did not open the shell '
                          'channel in time. A tunnel may have dropped the '
                          'second connection.')
            return
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        client_os = ((link.env or {}).get('os') or '').lower()
        try:
            rows = int(rows or 0)
        except (TypeError, ValueError):
            rows = 0
        try:
            cols = int(cols or 0)
        except (TypeError, ValueError):
            cols = 0
        gui_shell.attach(conn, client_os)
        _gui_note('[+] Browser shell connected to session {} ({}) - type in '
                  'the shell panel.'.format(link.number, client_os or 'unknown OS'))
        try:
            conn.sendall(struct.pack('!HH', max(1, rows or 24),
                                     max(1, cols or 110)))
        except OSError:
            gui_shell.detach()
            return
        try:
            while True:
                readable, _w, _x = select.select([conn], [], [], 0.25)
                if conn in readable:
                    data = conn.recv(RECV_CHUNK)
                    if not data:
                        break
                    gui_shell.write_out(data)
        except (OSError, ValueError):
            pass
        finally:
            gui_shell.detach()
            try:
                conn.close()
            except OSError:
                pass
            _gui_note('[+] Browser shell ended.')
    finally:
        if op is not None:
            link.drop(op)               # the shell session is its own channel


def gui_shell_start(rows=None, cols=None):
    """Start a browser-driven remote shell on the active session."""
    if GUI_STATE is None:
        return False, 'the GUI is not running'
    link = _active_link()
    if link is None or link.dead:
        return False, 'no connected session'
    if GUI_STATE.shell.conn is not None:
        return False, 'a browser shell is already running'
    threading.Thread(target=_gui_shell_worker,
                     args=(link, GUI_STATE.shell, rows, cols),
                     name='gui-shell', daemon=True).start()
    return True, 'opening an interactive shell on session {}'.format(link.number)


# ---------------------------------------------------------------------------
# Quiet operations: the GUI's hidden hands.
#
# The browser drives the very same requests the terminal does, but nobody
# wants 'ls' spam printed into the prompt while browsing.  A _QuietOp answers
# into the GUI instead of the terminal; the wire protocol is untouched.
# ---------------------------------------------------------------------------

class _QuietOp(Op):
    """An Op that captures the client's answers without printing them.

    Streaming transfers (downloads) still use every bit of the normal
    machinery - only the final printout is silenced."""

    def __init__(self, kind, req_id, label=None, save_as=None):
        Op.__init__(self, kind, req_id, label=label, save_as=save_as)
        self.result = None        # ('output', text) | ('error', text)
        # | ('image', bytes) | ('file', bytes, name)

    def handle(self, msg):
        mtype = msg.get('type')
        if mtype == 'frame':
            return self._frame(msg)
        if not self._is_mine(msg):
            return False
        if mtype == 'search_chunk':
            data = msg.get('data', '')
            if isinstance(data, str) and data:
                if self.result is None or self.result[0] != 'output':
                    self.result = ('output', '')
                self.result = ('output', self.result[1] + data)
            return True
        if mtype == 'search_done':
            code = msg.get('exit_code')
            self.succeeded = not (isinstance(code, int) and code != 0)
            self.done.set()
            return True
        if mtype in ('transfer_progress', 'transfer_begin', 'transfer_entries',
                     'transfer_file_begin', 'transfer_chunk',
                     'transfer_file_end', 'transfer_abort', 'transfer_end'):
            return self._handle_transfer(msg)
        if mtype == 'output':
            data = msg.get('data', '')
            if not isinstance(data, str):
                data = str(data)
            self.result = ('output', data)
            self.succeeded = True
            self.done.set()
            return True
        if mtype == 'error':
            try:
                text = _capture_text(print_client_error, msg)
            except Exception:
                text = json.dumps(msg, default=str)
            self.result = ('error', text)
            self.succeeded = False
            self.done.set()
            return True
        if mtype == 'image' and self.kind == 'screenshot':
            try:
                data = base64.b64decode(msg.get('data', '') or '')
            except Exception:
                data = b''
            self.result = ('image', data)
            self.succeeded = bool(data)
            self.done.set()
            return True
        if mtype == 'file' and self.kind == 'download':
            try:
                data = base64.b64decode(msg.get('data', '') or '')
                name = os.path.basename(str(msg.get('name') or '')
                                        .replace('\\', '/')) or 'downloaded.bin'
            except Exception:
                data, name = b'', 'downloaded.bin'
            self.result = ('file', data, name)
            self.succeeded = bool(data)
            self.done.set()
            return True
        return False


def _gui_run_quiet(link, request, timeout, kind='cmd', label=None):
    """Send one request and collect its answer quietly.  Returns the op."""
    op = _QuietOp(kind, next_request_id(), label=label or 'gui ' + kind)
    op.background = True
    try:
        link.add(op)
        payload = dict(request)
        payload['id'] = op.id
        link.send(payload)
    except OSError:
        link.mark_lost()
        op.result = ('error', 'the session connection is gone')
        op.done.set()
        return op
    deadline = time.time() + timeout
    while not op.done.is_set():
        if link.dead:
            if op.result is None:
                op.result = ('error', 'the session disconnected')
            op.done.set()
            break
        if time.time() > deadline:
            if op.result is None:
                op.result = ('error', 'timed out waiting for the client')
            try:
                op.cancel('GUI timeout')
            except Exception:
                pass
            break
        time.sleep(0.08)
    return op


def _gui_active_link():
    """(link, None) for a usable session, else (None, reason)."""
    link = _active_link()
    if link is None:
        return None, 'no connected session - start a client first'
    if link.dead:
        return None, 'the active session just disconnected'
    return link, None


def _gui_sh_quote(text):
    """POSIX shell quoting for one argument."""
    import re
    text = str(text)
    if not text:
        return "''"
    if not re.search(r"[^A-Za-z0-9_@%+=:,./-]", text):
        return text
    return "'" + text.replace("'", "'\"'\"'") + "'"


def _gui_win_quote(text):
    """cmd.exe double-quote wrapping for one argument."""
    import re
    text = str(text)
    if re.search(r"[\s&()^%!=;,]", text):
        return '"' + text.replace('"', '') + '"'
    return text


def _gui_client_os(link):
    return ((link.env or {}).get('os') or '').lower()


# Directory listing runs as a hidden command on the client.  The client runs
# Python by definition (that is what client.py is), so a tiny interpreter
# one-liner returns JSON - one structured answer works on Windows, macOS,
# Linux and iOS alike, including hidden entries.  The POSIX script keeps to
# double quotes (it is wrapped in single quotes) and the Windows script keeps
# to single quotes (it is wrapped in double quotes), so no escaping fights.

_GUI_LISTER_POSIX = """import os,sys,json
d=os.path.expanduser(sys.argv[1])
try:
    p=os.path.abspath(d)
except Exception:
    p=d
out=[]
if os.path.isdir(d):
    for n in sorted(os.listdir(d)):
        f=os.path.join(d,n)
        try:
            st=os.stat(f)
            out.append({"n":n,"k":("dir" if os.path.isdir(f) else "file"),"s":st.st_size,"m":int(st.st_mtime)})
        except OSError:
            out.append({"n":n,"k":"file","s":-1,"m":0})
else:
    out=None
print("CMONLIST:"+json.dumps({"path":p,"entries":out}))"""

_GUI_LISTER_WINDOWS = (
    "import os,sys,json;d=os.path.expanduser(sys.argv[1]);"
    "p=os.path.abspath(d);"
    "out=[{'n':n,'k':('dir' if os.path.isdir(f) else 'file'),"
    "'s':(os.stat(f).st_size if os.path.exists(f) else 0),"
    "'m':(int(os.stat(f).st_mtime) if os.path.exists(f) else 0)} "
    "for n in (os.listdir(d) if os.path.isdir(d) else []) "
    "for f in [os.path.join(d,n)]]; "
    "print('CMONLIST:'+json.dumps({'path':p,'entries':out}))")

_GUI_PY_CANDIDATES = {'windows': ('python', 'py', 'python3'),
                      'posix': ('python3', 'python')}
_GUI_INTERP_OK = {}               # session number -> interpreter that works


def _gui_parse_listing(op):
    """Pull the CMONLIST payload out of a quiet listing run. None = no data."""
    if op is None or not op.result or op.result[0] != 'output':
        return None
    text = op.result[1]
    marker = text.rfind('CMONLIST:')
    if marker < 0:
        return None
    try:
        data = json.loads(text[marker + len('CMONLIST:'):].strip())
    except ValueError:
        return None
    entries = data.get('entries')
    if not isinstance(entries, list):
        return None
    path = str(data.get('path') or '')
    rows = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get('n') or '')
        if not name or name in ('.', '..'):
            continue
        rows.append({'n': name,
                     'k': 'dir' if entry.get('k') == 'dir' else 'file',
                     's': entry.get('s') if isinstance(entry.get('s'),
                                                       int) else 0,
                     'm': entry.get('m') if isinstance(entry.get('m'),
                                                       int) else 0,
                     'h': name.startswith('.')})
    rows.sort(key=lambda row: (row['k'] != 'dir', row['n'].lower()))
    up = os.path.dirname(path.rstrip('\\/')) if path.rstrip('\\/') else None
    if up == path:
        up = None
    return {'ok': True, 'path': path, 'up': up, 'entries': rows}


def gui_files_list(path):
    """One hidden listing command on the active session -> JSON rows."""
    if GUI_STATE is None:
        return {'ok': False, 'error': 'the GUI is not running'}
    link, error = _gui_active_link()
    if link is None:
        return {'ok': False, 'error': error}
    path = str(path or '~').strip() or '~'
    client_os = _gui_client_os(link)
    if 'win' in client_os:
        candidates = list(_GUI_PY_CANDIDATES['windows'])
        windows = True
    else:
        candidates = list(_GUI_PY_CANDIDATES['posix'])
        windows = False
    remembered = _GUI_INTERP_OK.get(link.number)
    if remembered in candidates:
        candidates.remove(remembered)
        candidates.insert(0, remembered)
    last_op = None
    for interp in candidates:
        if windows:
            quoted = interp if ' ' not in interp else '"{}"'.format(interp)
            command = '{} -c "{}" {}'.format(quoted, _GUI_LISTER_WINDOWS,
                                             _gui_win_quote(path))
        else:
            command = "{} -c '{}' {} ".format(interp, _GUI_LISTER_POSIX,
                                              _gui_sh_quote(path))
        last_op = _gui_run_quiet(link, {'type': 'cmd', 'data': command},
                                 timeout=30, kind='cmd',
                                 label='gui file list')
        result = _gui_parse_listing(last_op)
        if result is not None:
            _GUI_INTERP_OK[link.number] = interp
            result['sep'] = '\\' if windows else '/'
            return result
        if link.dead:
            break
    if last_op is not None and last_op.result \
            and last_op.result[0] == 'error':
        return {'ok': False,
                'error': last_op.result[1].strip() or 'the listing failed'}
    return {'ok': False,
            'error': 'could not list the folder: no usable Python '
                     'interpreter answered on the client'}


# ---------------------------------------------------------------------------
# GUI feature workers: download-to-browser, upload, upload+execute, screenshot
# and the screen share.  Each one presses the same buttons the terminal does,
# only quietly and from a worker thread so the prompt never blocks.
# ---------------------------------------------------------------------------

def _gui_basename(remote_path):
    name = str(remote_path or '').replace('\\', '/').rstrip('/').rpartition('/')[2]
    name = name.strip()
    if not name or name in ('.', '..'):
        name = 'download'
    return name[:150]


def gui_download_start(remote_path):
    """Download a client file/folder with the normal streamed transfer into
    the GUI scratch folder; the browser fetches it via /api/files/item."""
    if GUI_STATE is None:
        return {'ok': False, 'error': 'the GUI is not running'}
    link, error = _gui_active_link()
    if link is None:
        return {'ok': False, 'error': error}
    remote_path = str(remote_path or '').strip()
    if not remote_path:
        return {'ok': False, 'error': 'no path given'}
    name = _gui_basename(remote_path)
    target = os.path.join(GUI_STATE.tmp_dir(), 'dl_{}_{}'.format(
        int(time.time() * 1000 % 100000000000), name))
    op = _QuietOp('download', next_request_id(),
                  label='GUI download {}'.format(name), save_as=target)
    op.transfer_serial = next(TRANSFER_SERIAL)
    op.transfer_name = name
    op.transfer_status = 'scanning'
    op.background = True
    request = {'type': 'download', 'path': remote_path,
               'recursive': True, 'stream': True}
    try:
        link.add(op)
        link.send(dict(request, id=op.id))
    except OSError:
        link.drop(op)
        link.mark_lost()
        return {'ok': False, 'error': 'the session connection is gone'}
    record = GUI_STATE.add_download(remote_path, name, op, link)
    _gui_note('[+] GUI download started: {}'.format(remote_path))

    def worker():
        # TransferOpState._finish() completes the op and clears op.transfer
        # by design (that is how the terminal learns the result), and for a
        # small file that happens before this worker's first poll.  The
        # destination was chosen here (save_as), so simply wait for the op
        # and then look at what arrived on disk.
        deadline = time.time() + 24 * 3600.0
        while not op.done.is_set() and not link.dead:
            if time.time() > deadline:
                try:
                    op.cancel('GUI timeout')
                except Exception:
                    pass
                break
            time.sleep(0.25)
        if link.dead and not op.done.is_set():
            record['status'] = 'error'
            record['error'] = 'the session disconnected'
        legacy = op.result if (op.result and op.result[0] == 'file') else None
        if record['status'] != 'error' and legacy is not None:
            # An older client answered with one single base64 'file' message
            # instead of the streamed transfer: save that.
            record['kind'] = 'file'
            legacy_path = target + '.bin'
            try:
                with open(legacy_path, 'wb') as f:
                    f.write(legacy[1])
                record['ready_path'] = legacy_path
            except OSError as exc:
                record['status'] = 'error'
                record['error'] = 'could not save the file: {}'.format(exc)
        if record['status'] != 'error' and not record['ready_path']:
            if os.path.isdir(target):
                record['kind'] = 'dir'
                record['ready_path'] = target
            elif os.path.isfile(target):
                record['kind'] = 'file'
                record['ready_path'] = target
        if record['status'] != 'error' and not record['ready_path']:
            record['status'] = 'error'
            if not record['error']:
                record['error'] = 'the client sent no transfer data'
        if record['status'] != 'error' and record['kind'] == 'dir':
            base = record['ready_path']
            if not base or not os.path.isdir(base):
                record['status'] = 'error'
                record['error'] = 'the folder did not arrive'
            else:
                record['status'] = 'packing'
                zip_path = base + '.zip'
                try:
                    import zipfile
                    with zipfile.ZipFile(zip_path, 'w',
                                         zipfile.ZIP_DEFLATED) as archive:
                        for root, _dirs, files in os.walk(base):
                            for fname in files:
                                full = os.path.join(root, fname)
                                arc = os.path.relpath(full, base)
                                try:
                                    archive.write(full, arc)
                                except OSError:
                                    pass
                    record['zip_path'] = zip_path
                    record['status'] = 'ready'
                except Exception as exc:
                    record['status'] = 'error'
                    record['error'] = 'could not pack the folder: {}'.format(exc)
        elif record['status'] != 'error':
            ready = record['ready_path']
            if ready and os.path.isfile(ready):
                record['status'] = 'ready'
            else:
                record['status'] = 'error'
                if not record['error']:
                    record['error'] = 'the file did not arrive'
        record['finished'] = time.time()
        if record['status'] == 'ready':
            _gui_note('[+] GUI download ready: {} ({} bytes)'.format(
                record['name'], os.path.getsize(
                    record['zip_path'] or record['ready_path'] or 0)))
        else:
            _gui_note('[!] GUI download failed: {} ({})'.format(
                record['name'], record['error']))
        try:
            link.drop(op)
        except Exception:
            pass

    threading.Thread(target=worker, name='gui-download',
                     daemon=True).start()
    return {'ok': True, 'id': record['id'], 'name': name}


def _gui_parse_multipart(content_type, body):
    """Parse one multipart/form-data body -> [(field, filename, bytes), ...].

    The field name matters for upex: the browser posts the app under 'file'
    and the picked auto launcher under 'auto'."""
    import email.parser
    try:
        message = email.parser.BytesParser().parsebytes(
            b'Content-Type: ' + content_type.encode('utf-8', 'replace') +
            b'\r\n\r\n' + body)
    except Exception:
        return []
    if not message.is_multipart():
        return []
    parts = []
    for part in message.get_payload():
        if not isinstance(part, email.message.Message):
            continue
        filename = part.get_filename() or 'file.bin'
        field = part.get_param('name', header='content-disposition')
        if not isinstance(field, str) or not field:
            field = 'file'
        data = part.get_payload(decode=True)
        if data is None:
            continue
        parts.append((field, filename, data))
    return parts


_GUI_UPLOAD_LIMIT = 1024 * 1024 * 1024      # 1 GiB per browser upload


def _gui_upload_file_quiet(link, local, label, remote_name=None):
    """Upload one local file through the normal pipeline and wait quietly.

Returns the sanitized remote name, or None when the upload failed."""
    name = os.path.basename(local)
    op = Op('upload', next_request_id(), label=label or 'GUI upload')
    op.transfer_serial = next(TRANSFER_SERIAL)
    op.transfer_name = remote_name or name
    op.transfer_kind = 'file'
    op.transfer_status = 'scanning'
    op.background = True
    link.add(op)
    threading.Thread(target=_upload_transfer,
                     args=(link, op, local, remote_name),
                     name='gui-upload', daemon=True).start()
    deadline = time.time() + 24 * 3600.0
    while not op.done.is_set() and not link.dead:
        if time.time() > deadline:
            break
        time.sleep(0.25)
    if link.dead or not op.succeeded:
        try:
            link.drop(op)
        except Exception:
            pass
        return None
    remote_name = op.transfer_name or name
    try:
        link.drop(op)
    except Exception:
        pass
    return remote_name


def _gui_upex_autos():
    """The auto launchers available next to this controller: auto.py,
auto.cs, auto.js and auto.sh from the auto/ folder or the controller's own
folder (exactly where the terminal 'upex auto.<type> ...' reads them)."""
    found = []
    seen = set()
    for folder in (os.path.join(os.getcwd(), 'auto'), os.getcwd()):
        try:
            entries = sorted(os.listdir(folder))
        except OSError:
            continue
        for entry in entries:
            base = entry.lower()
            if not base.startswith('auto.'):
                continue
            ext = base.rpartition('.')[2]
            if ext in UPEX_AUTO_TYPES and entry not in seen:
                seen.add(entry)
                try:
                    size = os.path.getsize(os.path.join(folder, entry))
                except OSError:
                    size = 0
                found.append({'name': entry, 'type': ext, 'size': size})
    found.sort(key=lambda item: item['name'])
    return found


def _gui_upex_report(result, link):
    """Show one upex result in both views (the worker's tail)."""
    if result and result[0] == 'output':
        text = result[1] or ''
        if len(text) > 4000:
            head = text[:2000]
            saved_path = os.path.join(
                GUI_STATE.tmp_dir(), 'upex_output_{}.txt'.format(
                    time.strftime('%H%M%S')))
            try:
                with open(saved_path, 'w', encoding='utf-8',
                          errors='backslashreplace') as f:
                    f.write(text)
            except OSError:
                saved_path = ''
            tail = text[-1200:]
            _gui_note('[+] GUI upex finished: {} bytes of output{}.'
                      .format(len(text),
                              ' (full output saved to {})'.format(
                                  saved_path) if saved_path else ''))
            _gui_note('[upex head]\n' + head)
            _gui_note('[upex tail]\n' + tail)
        else:
            _gui_note('[+] GUI upex output:\n' + (text or '[no output]'))
    elif result and result[0] == 'error':
        _gui_note('[!] GUI upex failed on the client: {}'.format(
            result[1].strip()))
    else:
        _gui_note('[!] GUI upex: no result from the client ({}).'
                  .format('disconnected' if link.dead else 'timeout'))


def gui_upload_start(filename, data, mode='upload', auto_name=None,
                     hidden=False, auto_file=None):
    """Save a browser file and run the normal upload pipeline.

mode='upload' is a plain upload; mode='upex' is Upload & Execute with the
same features the terminal has.  The auto launcher comes either from a file
picked in the browser (auto_file = (name, bytes); any .py/.cs/.js/.sh file
works, exactly like 'upex auto.<type> <app>') or, for compatibility, from
the controller's auto/ folder by name (auto_name).  Hidden mode follows the
terminal rule: it only exists together with an auto launcher, because
'upex -h' is only defined for 'upex -h auto.<type> <app>'."""
    if GUI_STATE is None:
        return {'ok': False, 'error': 'the GUI is not running'}
    link, error = _gui_active_link()
    if link is None:
        return {'ok': False, 'error': error}
    name = str(filename or 'upload.bin').replace('\\', '/').rpartition('/')[2]
    name = name.strip() or 'upload.bin'
    if len(name) > 150:
        name = name[-150:]
    local = os.path.join(GUI_STATE.tmp_dir(), 'up_{}_{}'.format(
        int(time.time() * 1000 % 100000000000), name))
    try:
        with open(local, 'wb') as f:
            f.write(data)
    except OSError as exc:
        return {'ok': False, 'error': 'could not buffer the upload: {}'.format(exc)}
    if mode == 'upex':
        app_type = _upex_type_from_name(name)
        if not app_type:
            return {'ok': False, 'error':
                    'upex does not know how to run .{} files (supported: {})'
                    .format(os.path.splitext(name)[1] or '?',
                            ', '.join(sorted(UPEX_EXTENSIONS)))}
        os_name = _upex_os_name(link)
        auto_path = None
        auto_type = None
        auto_send_name = None          # the clean name the client receives
        if auto_file is not None:
            # A launcher picked from the browser's local-folder dialog.
            auto_filename, auto_data = auto_file
            auto_base = str(auto_filename or '').replace('\\', '/')
            auto_base = auto_base.rpartition('/')[2].strip()
            auto_type = _upex_type_from_name(auto_base)
            if auto_type not in UPEX_AUTO_TYPES:
                return {'ok': False, 'error':
                        'the auto launcher must be a .py, .cs, .js or .sh '
                        'file (like auto.sh or auto.py)'}
            if auto_base == name:
                return {'ok': False, 'error':
                        'the app and the auto launcher cannot have the same name'}
            auto_path = os.path.join(GUI_STATE.tmp_dir(), 'auto_{}_{}'.format(
                int(time.time() * 1000 % 100000000000), auto_base))
            try:
                with open(auto_path, 'wb') as f:
                    f.write(auto_data)
            except OSError as exc:
                return {'ok': False, 'error':
                        'could not buffer the auto launcher: {}'.format(exc)}
            # The client sees the picked file's own name (auto.sh), not the
            # scratch name it is buffered under on this side.
            auto_send_name = auto_base
        elif auto_name:
            # Compatibility: a launcher that already lives next to
            # controller.py (the auto/ folder).
            auto_type = _upex_type_from_name(str(auto_name))
            if auto_type not in UPEX_AUTO_TYPES:
                return {'ok': False, 'error':
                        'the auto launcher must be auto.py, auto.cs, auto.js '
                        'or auto.sh'}
            auto_path = _upex_auto_path(str(auto_name))
            if auto_path is None:
                return {'ok': False, 'error':
                        '{} was not found in the controller\'s auto/ folder '
                        '(or next to controller.py)'.format(auto_name)}
            if os.path.basename(local) == os.path.basename(auto_path) \
                    or name == os.path.basename(auto_path):
                return {'ok': False, 'error':
                        'the app and the auto launcher cannot have the same name'}
            auto_send_name = os.path.basename(auto_path)
        if hidden and auto_path is None:
            # The same rule the checkbox already enforces in the page: hidden
            # mode is an auto-launcher feature ('upex -h auto.<type> <app>').
            return {'ok': False, 'error':
                    'hidden mode needs an auto launcher (upex -h '
                    'auto.<type> <app>)'}
        problem = _upex_validate(app_type, os_name, auto_mode=auto_path is not None)
        if problem:
            return {'ok': False, 'error': problem}
        hidden = bool(hidden and auto_path is not None)
        # The command a terminal user would type for exactly this upload.
        equivalent = 'upex'
        if hidden:
            equivalent += ' -h'
        if auto_path is not None:
            equivalent += ' auto.{}'.format(auto_type)
        equivalent += ' {}'.format(name)

        def upex_worker():
            _gui_note('[+] GUI upex: {} - uploading {}...'.format(
                equivalent, name))
            app_remote = _gui_upload_file_quiet(
                link, local, 'GUI upex upload {}'.format(name),
                remote_name=name)
            if app_remote is None:
                _gui_note('[!] GUI upex: the upload of {} failed.'.format(name))
                return
            auto_remote = None
            if auto_path is not None:
                _gui_note('[+] GUI upex: uploading the launcher {}...'.format(
                    auto_send_name))
                auto_remote = _gui_upload_file_quiet(
                    link, auto_path, 'GUI upex launcher',
                    remote_name=auto_send_name)
                if auto_remote is None:
                    if link.dead:
                        return
                    _gui_note('[!] GUI upex: could not upload the launcher; '
                              'running the app normally.')
                    auto_remote = None
                elif app_remote == auto_remote:
                    _gui_note('[!] GUI upex: the app and the launcher collided; '
                              'refusing to execute.')
                    return
            if auto_remote:
                _gui_note('[+] GUI upex: running {} {}{} on the client...'
                          .format(auto_remote, app_remote,
                                  ' (hidden)' if hidden else ''))
            else:
                _gui_note('[+] GUI upex: running {} on the client...'
                          .format(app_remote))
            exec_op = _QuietOp('cmd', next_request_id(),
                               label='GUI upex run {}'.format(app_remote))
            try:
                link.add(exec_op)
                link.send({'type': 'upex', 'app': app_remote,
                           'app_type': app_type, 'auto': auto_remote,
                           'auto_type': (auto_type if auto_remote else None),
                           'hidden': bool(hidden and auto_remote),
                           'id': exec_op.id})
            except OSError:
                link.mark_lost()
                _gui_note('[!] GUI upex: the session connection is gone.')
                return
            deadline = time.time() + 6 * 3600.0
            while not exec_op.done.is_set() and not link.dead:
                if time.time() > deadline:
                    try:
                        exec_op.cancel('GUI timeout')
                    except Exception:
                        pass
                    break
                time.sleep(0.4)
            _gui_upex_report(exec_op.result, link)
            try:
                link.drop(exec_op)
            except Exception:
                pass

        threading.Thread(target=upex_worker, name='gui-upex',
                         daemon=True).start()
        return {'ok': True, 'mode': 'upex', 'command': equivalent,
                'message': 'upload & execute started ({})'.format(equivalent)}
    op = Op('upload', next_request_id(), label='upload {}'.format(name))
    op.transfer_serial = next(TRANSFER_SERIAL)
    op.transfer_name = name
    op.transfer_kind = 'file'
    op.transfer_status = 'scanning'
    op.background = True
    link.add(op)
    threading.Thread(target=_upload_transfer,
                     args=(link, op, local, name),
                     name='gui-upload', daemon=True).start()
    _gui_note('[+] GUI upload started: {} - the client saves it in its '
              'current directory.'.format(name))
    return {'ok': True, 'mode': 'upload',
            'message': 'uploading {}'.format(name)}


def gui_upload_folder_start(parts):
    """Upload a whole local folder chosen in the browser.

The file picker hands us every file with its path relative to the chosen
folder; the tree is rebuilt in the GUI scratch folder and pushed with one
normal folder upload, so the client receives a real folder."""
    if GUI_STATE is None:
        return {'ok': False, 'error': 'the GUI is not running'}
    link, error = _gui_active_link()
    if link is None:
        return {'ok': False, 'error': error}
    if not parts:
        return {'ok': False, 'error': 'no files in the upload'}
    folder_name = 'uploaded_folder'
    root = None
    count = 0
    base = os.path.join(GUI_STATE.tmp_dir(), 'updir_{}'.format(
        int(time.time() * 1000 % 100000000000)))
    for _field, raw_name, data in parts:
        rel = str(raw_name or '').replace('\\', '/').lstrip('/')
        rel = rel.strip()
        if not rel:
            continue
        pieces = [piece for piece in rel.split('/') if piece not in ('', '.', '..')]
        if not pieces:
            continue
        if root is None:
            root = pieces[0]
            folder_name = pieces[0]
        elif pieces[0] != root:
            return {'ok': False,
                    'error': 'all files must come from one folder'}
        local = os.path.join(base, *pieces)
        try:
            os.makedirs(os.path.dirname(local), exist_ok=True)
            with open(local, 'wb') as f:
                f.write(data)
        except OSError as exc:
            return {'ok': False,
                    'error': 'could not buffer the folder: {}'.format(exc)}
        count += 1
    if root is None or not count:
        return {'ok': False, 'error': 'no files in the upload'}
    op = Op('upload', next_request_id(),
            label='upload folder {}'.format(folder_name))
    op.transfer_serial = next(TRANSFER_SERIAL)
    op.transfer_name = folder_name
    op.transfer_kind = 'folder'
    op.transfer_status = 'scanning'
    op.background = True
    link.add(op)
    threading.Thread(target=_upload_transfer,
                     args=(link, op, base, folder_name),
                     name='gui-upload-folder', daemon=True).start()
    _gui_note('[+] GUI upload started: folder {} ({} files) - the client '
              'receives it as a real folder.'.format(folder_name, count))
    return {'ok': True, 'mode': 'upload',
            'message': 'uploading folder {} ({} files)'.format(folder_name,
                                                               count)}


def gui_screenshot_start():
    """One hidden screenshot request; the image shows up in the browser page.

    Every shot is saved next to controller.py (the controller's own working
    directory, exactly like the terminal 'screenshot' command), under a fresh
    name so repeated shots never overwrite each other; the dashboard's Last
    screenshot card syncs to the newest one."""
    if GUI_STATE is None:
        return {'ok': False, 'error': 'the GUI is not running'}
    link, error = _gui_active_link()
    if link is None:
        return {'ok': False, 'error': error}
    if not GUI_STATE.shot_busy.acquire(blocking=False):
        return {'ok': False, 'error': 'a screenshot is already being captured - '
                                      'it finishes in a moment, then try again'}

    def worker():
        op = None
        try:
            path = _next_free_path(os.path.join(
                os.getcwd(), 'screenshot_{}.jpg'.format(
                    time.strftime('%Y%m%d_%H%M%S'))))
            op = _QuietOp('screenshot', next_request_id(),
                          label='GUI screenshot', save_as=path)
            try:
                link.add(op)
                link.send({'type': 'screenshot', 'id': op.id})
            except OSError:
                link.mark_lost()
                _gui_note('[!] GUI screenshot: the session connection is gone.')
                return
            deadline = time.time() + 60.0
            while not op.done.is_set() and not link.dead:
                if time.time() > deadline:
                    try:
                        op.cancel('GUI timeout')
                    except Exception:
                        pass
                    _gui_note('[!] GUI screenshot timed out - the client did '
                              'not answer. Another shot can be taken now.')
                    break
                time.sleep(0.15)
            result = op.result
            if result and result[0] == 'image' and result[1]:
                try:
                    with open(path, 'wb') as f:
                        f.write(result[1])
                except OSError as exc:
                    _gui_note('[!] GUI screenshot could not be saved: {}'.format(exc))
                    return
                shot = GUI_STATE.add_shot(path, len(result[1]))
                _gui_note('[+] GUI screenshot saved: {} ({} bytes) - the Last '
                          'screenshot card now shows it.'.format(
                              os.path.abspath(path), len(result[1])))
                GUI_STATE.publish({'kind': 'shot', 'id': shot['id']})
            elif not (op.canceled or link.dead):
                why = (result[1].strip() if result and result[0] == 'error'
                       else 'the client sent no image (a desktop/permission '
                            'may be missing on the client)')
                _gui_note('[!] GUI screenshot failed: {}'.format(why))
        finally:
            if op is not None:
                try:
                    link.drop(op)       # never leak the op into later answers
                except Exception:
                    pass
            GUI_STATE.shot_busy.release()

    threading.Thread(target=worker, name='gui-screenshot',
                     daemon=True).start()
    return {'ok': True, 'message': 'capturing a screenshot - it is saved next '
                                   'to controller.py and shown in the page'}


def _gui_active_viewer():
    """The BrowserViewer of the live screen share (GUI or terminal started)."""
    if GUI_STATE is not None:
        op = GUI_STATE.screen_op
        if (op is not None and not op.done.is_set() and not op.stopping
                and op.viewer is not None):
            return op.viewer
    with SESSIONS_COND:
        links = list(SESSIONS.values())
    best = None
    for link in links:
        for op in link.snapshot():
            if (op.kind == 'screenshare' and not op.done.is_set()
                    and not op.stopping and op.viewer is not None):
                if best is None or op.stream_start > best.stream_start:
                    best = op
    return best.viewer if best is not None else None


def gui_screen_start(fps=None, interval=None):
    """Start a screen share the same way the terminal 'screenshare' command
    does; the browser watches /api/screen/stream (usually in its own tab).

    ``interval`` selects screenshot-render mode: one silent picture every N
    seconds instead of a live fps stream.  Both modes share the same viewer
    and the same client-side frame pipeline."""
    if GUI_STATE is None:
        return {'ok': False, 'error': 'the GUI is not running'}
    render_seconds = None
    if interval is not None:
        render_seconds = _render_interval(interval)
        if render_seconds is None:
            return {'ok': False, 'error': 'the interval must be between '
                                          '0.5 and 3600 seconds'}
    link, error = _gui_active_link()
    if link is None:
        return {'ok': False, 'error': error}
    if not GUI_STATE.screen_lock.acquire(blocking=False):
        return {'ok': False, 'error': 'a screen share is already running - '
                                      'open the Screen tab or stop it first'}

    def worker():
        op = None
        try:
            _retire_screenshares(link)
            viewer = BrowserViewer()
            try:
                viewer.start()
            except Exception as exc:
                _gui_note('[!] GUI screen share: could not start the viewer: '
                          '{}'.format(exc))
                return
            label = ('GUI screenshot render' if render_seconds is not None
                     else 'GUI screenshare')
            op = _QuietOp('screenshare', next_request_id(), label=label)
            op.viewer = viewer
            op.render = render_seconds is not None
            # Only screen-render gets the instant page-Stop callback; a normal
            # GUI screenshare keeps its previous behaviour untouched.
            if render_seconds is not None:
                viewer.on_stop = op.ask_stop
            op.background = True
            GUI_STATE.screen_op = op
            if render_seconds is not None:
                request = {'type': 'screenshot_render',
                           'interval': render_seconds}
            else:
                request = {'type': 'screenshare'}
                # fps is parsed defensively: anything that is not a positive
                # integer simply means "let the client pick its default rate".
                # (The old code crashed the worker here and the released lock
                # left the dashboard refusing every later click.)
                try:
                    fps_value = int(fps)
                    if fps_value > 0:
                        request['fps'] = fps_value
                except (TypeError, ValueError):
                    pass
            try:
                link.add(op)
                link.send(request)
            except OSError:
                link.mark_lost()
                viewer.stop()
                _gui_note('[!] GUI screen share: the session connection is gone.')
                return
            if render_seconds is not None:
                _gui_note('[+] GUI screenshot render started on session {} '
                          '(every {:g}s) - open the Screen tab.'.format(
                              link.number, render_seconds))
            else:
                _gui_note('[+] GUI screen share started on session {} - open '
                          'the Screen tab.'.format(link.number))
            GUI_STATE.publish({'kind': 'open_screen'})
            # Block on the op instead of polling: a 1 h render would otherwise
            # wake this worker 2.5 times a second for an hour for nothing.
            while not link.dead and not op.done.wait(0.5):
                pass
            if op.viewer is not None:
                op.viewer.stop()
                op.viewer = None
            if render_seconds is not None:
                _gui_note('[+] GUI screenshot render ended.')
            else:
                _gui_note('[+] GUI screen share ended.')
        except Exception as exc:               # never die silently holding state
            try:
                if op is not None and op.viewer is not None:
                    op.viewer.stop()
                    op.viewer = None
            except Exception:
                pass
            _gui_note('[!] GUI screen share error: {}'.format(exc))
        finally:
            GUI_STATE.screen_op = None
            try:
                link.drop(op)
            except Exception:
                pass
            GUI_STATE.screen_lock.release()

    threading.Thread(target=worker, name='gui-screenshare',
                     daemon=True).start()
    return {'ok': True, 'message': 'screen share starting'}


def gui_screen_stop():
    """Stop the GUI screen share (and any other live share) like 'stop'."""
    stopped = 0
    if GUI_STATE is not None:
        op = GUI_STATE.screen_op
        if op is not None and not op.done.is_set() and not op.stopping:
            try:
                op.cancel('GUI stop')
                stopped += 1
            except Exception:
                pass
    with SESSIONS_COND:
        links = list(SESSIONS.values())
    for link in links:
        for op in link.snapshot():
            if op.kind == 'screenshare' and not op.done.is_set() \
                    and not op.stopping:
                try:
                    op.cancel('GUI stop')
                    stopped += 1
                except Exception:
                    pass
    return stopped


def gui_switch_session(number):
    """The click version of 'session <id>'."""
    try:
        number = int(number)
    except (TypeError, ValueError):
        return {'ok': False, 'error': 'bad session number'}
    link, error = _switch_session(number)
    if error:
        return {'ok': False, 'error': error}
    _gui_note('[+] Active session is now {} - {} ({}).   [gui: session {}]'
              .format(number, _session_env_label(link),
                      _fmt_addr(link.addr), number))
    return {'ok': True, 'number': number,
            'message': 'switched to session {}'.format(number)}


def gui_cancel_transfer(serial=None, gui_id=None):
    """The click version of 'cancel' for one transfer row."""
    target = None
    if gui_id and GUI_STATE is not None:
        record = GUI_STATE.download_record(str(gui_id))
        if record is not None:
            target = record.get('op')
    if target is None:
        with SESSIONS_COND:
            links = list(SESSIONS.values())
        for link in links:
            for op in link.snapshot():
                if op.kind in ('upload', 'download', 'screenshare') \
                        and not op.done.is_set() \
                        and serial is not None \
                        and op.transfer_serial == serial:
                    target = op
                    break
            if target is not None:
                break
    if target is None:
        return {'ok': False, 'error': 'that transfer is not running any more'}
    try:
        target.cancel('GUI stop')
    except Exception as exc:
        return {'ok': False, 'error': str(exc)}
    _gui_note('[+] GUI stop requested: {}'.format(target.label))
    return {'ok': True, 'message': 'stop requested'}


def _relay_mjpeg(read_chunk, write, stop_check):
    """Copy an MJPEG stream, surviving idle gaps longer than a socket timeout.

    ``read_chunk(n)`` returns bytes (b'' at EOF) and may raise socket.timeout
    when the upstream is idle - which a screenshot-render with an interval
    above 20 s does on purpose.  An idle timeout is not an error: poll
    ``stop_check()`` and keep waiting, so the browser tab stays connected.
    Other OSErrors propagate to the caller."""
    while True:
        try:
            chunk = read_chunk(65536)
        except socket.timeout:
            if stop_check():
                return
            continue
        if not chunk:
            return
        write(chunk)


class _GuiServer(getattr(http_server, 'ThreadingHTTPServer',
                         http_server.HTTPServer)):
    daemon_threads = True
    allow_reuse_address = True


class _GuiRequestHandler(http_server.BaseHTTPRequestHandler):
    server_version = 'CMonGUI/3'
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        pass                            # the dashboard logs real events only

    # -- small helpers -------------------------------------------------------
    def _authorized(self):
        token = GUI_SETTINGS.get('token') or ''
        if not token:
            return True
        got = self.headers.get('X-Gui-Token') or ''
        if not got and '?' in self.path:
            for pair in self.path.split('?', 1)[1].split('&'):
                key, _sep, value = pair.partition('=')
                if key == 'token':
                    got = unquote(value)
        return bool(got) and secrets.compare_digest(got, token)

    def _send(self, code, ctype, body, extra=()):
        try:
            self.send_response(code)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            for key, value in extra:
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _json(self, code, obj):
        self._send(code, 'application/json; charset=utf-8',
                   (json.dumps(obj) + '\n').encode('utf-8'))

    def _read_json(self, limit=65536):
        try:
            length = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            return None
        if length <= 0 or length > limit:
            return None
        try:
            data = json.loads(self.rfile.read(length).decode('utf-8', 'replace'))
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    def _send_file(self, path, download_name, mime='application/octet-stream'):
        """Stream a finished GUI file to the browser as a download."""
        try:
            size = os.path.getsize(path)
        except OSError:
            return self._json(404, {'error': 'the file vanished'})
        safe_name = ''.join(ch if ord(ch) < 128 and ch not in '"\\\r\n'
                            else '_' for ch in download_name) or 'download.bin'
        try:
            self.send_response(200)
            self.send_header('Content-Type', mime)
            self.send_header('Content-Length', str(size))
            self.send_header('Content-Disposition',
                             'attachment; filename="{}"'.format(safe_name))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            with open(path, 'rb') as f:
                while True:
                    chunk = f.read(1024 * 1024)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    # -- GET -------------------------------------------------------------------
    def do_GET(self):
        path = self.path.split('?', 1)[0]
        query = {}
        if '?' in self.path:
            for pair in self.path.split('?', 1)[1].split('&'):
                key, _sep, value = pair.partition('=')
                if key:
                    query[key] = unquote(value)
        if path in ('/', '/index.html'):
            self._send(200, 'text/html; charset=utf-8',
                       _GUI_PAGE_HTML.encode('utf-8'))
            return
        if path == '/screen':
            self._send(200, 'text/html; charset=utf-8',
                       _GUI_SCREEN_HTML.encode('utf-8'))
            return
        if path == '/favicon.ico':
            self._send(204, 'image/x-icon', b'')
            return
        if not self._authorized():
            return self._json(401, {'error': 'unauthorized'})
        if path == '/api/state':
            self._json(200, GUI_STATE.state())
            return
        if path == '/api/log':
            self._json(200, {'lines': GUI_STATE.tail()})
            return
        if path == '/api/events':
            self._events()
            return
        if path == '/api/upex/autos':
            self._json(200, {'autos': _gui_upex_autos()})
            return
        if path == '/api/files/list':
            self._json(200, gui_files_list(query.get('path') or '~'))
            return
        if path == '/api/files/item':
            self._files_item(query.get('id') or '')
            return
        if path == '/api/screenshot/latest':
            self._screenshot_latest(query.get('id') or '')
            return
        if path == '/api/screen/stream':
            self._screen_stream()
            return
        self._json(404, {'error': 'unknown path'})

    def _files_item(self, did):
        record = GUI_STATE.download_record(did)
        if record is None:
            return self._json(404, {'error': 'unknown download id'})
        status = record.get('status')
        if status == 'error':
            return self._json(500, {'error': record.get('error') or 'failed'})
        if status != 'ready':
            return self._json(202, {'status': status or 'working'})
        if record.get('kind') == 'dir':
            zip_path = record.get('zip_path') or ''
            if zip_path and os.path.isfile(zip_path):
                return self._send_file(zip_path,
                                       record['name'] + '.zip',
                                       'application/zip')
            return self._json(202, {'status': 'packing'})
        ready = record.get('ready_path') or ''
        if ready and os.path.isfile(ready):
            return self._send_file(ready, record['name'])
        return self._json(404, {'error': 'the file vanished'})

    def _screenshot_latest(self, shot_id):
        shot = (GUI_STATE.shot_by_id(shot_id) if shot_id
                else GUI_STATE.last_shot())
        if shot is None:
            return self._json(404, {'error': 'no screenshot yet'})
        try:
            with open(shot['path'], 'rb') as f:
                data = f.read()
        except OSError:
            return self._json(404, {'error': 'the screenshot vanished'})
        self._send(200, 'image/jpeg', data)

    def _screen_stream(self):
        """Relay the live MJPEG stream of the active share through this
        server, so the GUI page (and its second tab) need this port only."""
        viewer = _gui_active_viewer()
        if viewer is None or not getattr(viewer, 'url', None):
            return self._json(404, {'error': 'no active screen share'})
        import urllib.request
        try:
            upstream = urllib.request.urlopen(viewer.url + 'stream', timeout=20)
        except Exception as exc:
            return self._json(502, {'error': 'the viewer relay failed: '
                                            '{}'.format(exc)})
        # read1() returns as soon as the viewer flushes one frame; a plain
        # read(N) waits for N bytes, which would batch a slow screenshot
        # render (and a 12 fps share) into an extra frame of latency.
        read_chunk = getattr(upstream, 'read1', None) or upstream.read
        try:
            self.send_response(200)
            self.send_header('Content-Type',
                             upstream.headers.get(
                                 'Content-Type',
                                 'multipart/x-mixed-replace; boundary=frame'))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Connection', 'close')
            self.end_headers()
            self.close_connection = True

            def write_chunk(data):
                self.wfile.write(data)
                self.wfile.flush()

            _relay_mjpeg(read_chunk, write_chunk,
                         lambda: viewer.stop_requested)
        except (BrokenPipeError, ConnectionResetError, OSError, ValueError):
            pass
        finally:
            try:
                upstream.close()
            except Exception:
                pass

    def _events(self):
        """Server-sent events: live log lines, shell output, state refreshes."""
        box = GUI_STATE.subscribe()
        try:
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream; charset=utf-8')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Connection', 'close')
            self.end_headers()
            self.close_connection = True
            self._sse('state', json.dumps(GUI_STATE.state()))
            idle = 0.0
            while True:
                try:
                    event = box.get(timeout=1.0)
                    kind = event.get('kind')
                    if kind == 'log':
                        self._sse('log', json.dumps(event))
                    elif kind == 'shell_out':
                        self._sse('shell_out', json.dumps(event))
                    elif kind == 'shot':
                        self._sse('shot', json.dumps(event))
                except queue.Empty:
                    idle += 1.0
                    if idle >= 2.0:
                        idle = 0.0
                        self._sse('state', json.dumps(GUI_STATE.state()))
                    else:
                        self.wfile.write(b': ping\n\n')
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError, ValueError):
            pass
        finally:
            GUI_STATE.unsubscribe(box)

    def _sse(self, kind, payload):
        self.wfile.write('event: {}\ndata: {}\n\n'.format(
            kind, payload).encode('utf-8'))

    # -- POST --------------------------------------------------------------------
    def do_POST(self):
        path = self.path.split('?', 1)[0]
        if not self._authorized():
            return self._json(401, {'error': 'unauthorized'})
        if path == '/api/files/upload':
            return self._upload_request()
        data = self._read_json()
        if path == '/api/cmd':
            line = str((data or {}).get('line') or '')
            if not line.strip():
                return self._json(400, {'error': 'empty command'})
            gui_submit_command(line)
            self._json(200, {'ok': True, 'queued': True})
            return
        if path == '/api/shell/start':
            started, message = gui_shell_start((data or {}).get('rows'),
                                               (data or {}).get('cols'))
            self._json(200 if started else 409,
                       {'ok': started, 'message': message})
            return
        if path == '/api/shell/input':
            payload = (data or {}).get('data')
            if not isinstance(payload, str):
                return self._json(400, {'error': 'data must be text'})
            if GUI_STATE.shell.write_in(payload.encode('utf-8')):
                self._json(200, {'ok': True})
            else:
                self._json(409, {'error': 'no active browser shell'})
            return
        if path == '/api/shell/stop':
            stopped = GUI_STATE.shell.stop()
            self._json(200, {'ok': True, 'stopped': stopped})
            return
        if path == '/api/session/switch':
            result = gui_switch_session((data or {}).get('number'))
            self._json(200 if result.get('ok') else 400, result)
            return
        if path == '/api/files/download':
            result = gui_download_start((data or {}).get('path'))
            self._json(200 if result.get('ok') else 400, result)
            return
        if path == '/api/screenshot':
            result = gui_screenshot_start()
            self._json(200 if result.get('ok') else 409, result)
            return
        if path == '/api/screen/start':
            result = gui_screen_start((data or {}).get('fps'))
            self._json(200 if result.get('ok') else 409, result)
            return
        if path == '/api/render/start':
            # An explicit {"interval": null} must still start a render, not a
            # normal 12 fps share: gui_screen_start(None) is the share path.
            raw_interval = (data or {}).get('interval')
            if raw_interval is None:
                raw_interval = SCREENSHOT_RENDER_DEFAULT_INTERVAL
            result = gui_screen_start(interval=raw_interval)
            self._json(200 if result.get('ok') else 409, result)
            return
        if path == '/api/screen/stop':
            stopped = gui_screen_stop()
            self._json(200, {'ok': True, 'stopped': stopped})
            return
        if path == '/api/jobs/cancel':
            result = gui_cancel_transfer((data or {}).get('serial'),
                                         (data or {}).get('gui_id'))
            self._json(200 if result.get('ok') else 404, result)
            return
        self._json(404, {'error': 'unknown path'})

    def _upload_request(self):
        try:
            length = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            return self._json(400, {'error': 'bad upload size'})
        if length <= 0 or length > _GUI_UPLOAD_LIMIT:
            return self._json(400, {'error': 'upload too large (limit 1 GiB)'})
        try:
            body = self.rfile.read(length)
        except OSError:
            return self._json(400, {'error': 'the upload was cut off'})
        content_type = self.headers.get('Content-Type') or ''
        if 'multipart/form-data' not in content_type:
            return self._json(400, {'error': 'expected multipart/form-data'})
        parts = _gui_parse_multipart(content_type, body)
        if not parts:
            return self._json(400, {'error': 'no file in the upload'})
        # The query decides what to do: mode=upload (default), mode=uploaddir
        # (a whole folder picked with the directory picker; every part keeps
        # its path relative to the chosen folder) or mode=upex (Upload &
        # Execute).  For upex the browser posts the app under the 'file'
        # field and the picked auto launcher (auto.py / auto.cs / auto.js /
        # auto.sh, or any .py/.cs/.js/.sh launcher) under 'auto'; hidden=1
        # asks for hidden mode, which the backend only allows together with
        # an auto launcher (exactly like 'upex -h auto.<type> <app>').
        query = {}
        if '?' in self.path:
            for pair in self.path.split('?', 1)[1].split('&'):
                key, _sep, value = pair.partition('=')
                if key:
                    query[unquote(key)] = unquote(value)
        mode = query.get('mode') or 'upload'
        if mode not in ('upload', 'uploaddir', 'upex'):
            mode = 'upload'
        if mode == 'uploaddir':
            result = gui_upload_folder_start(parts)
            return self._json(200 if result.get('ok') else 400, result)
        if mode == 'upex':
            auto_name = query.get('auto') or None
            hidden = str(query.get('hidden') or '').lower() in ('1', 'true',
                                                                'yes', 'on')
            app_part = None
            auto_part = None
            for field, filename, data in parts:
                if field == 'auto' and auto_part is None:
                    auto_part = (filename, data)
                elif field != 'auto' and app_part is None:
                    app_part = (filename, data)
            if app_part is None:
                return self._json(400, {'error': 'no app file in the upload'})
            filename, data = app_part
            result = gui_upload_start(filename, data, mode='upex',
                                      auto_name=auto_name, hidden=hidden,
                                      auto_file=auto_part)
            return self._json(200 if result.get('ok') else 400, result)
        results = []
        for _field, filename, data in parts:
            results.append(gui_upload_start(filename, data, mode='upload'))
        self._json(200, {'ok': all(r.get('ok') for r in results),
                         'results': results})


_GUI_PAGE_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CMon Controller — Interactive</title>
<style>
:root { color-scheme: dark; --bg:#0d1117; --panel:#10161d; --edge:#1d2733;
  --edge2:#223041; --txt:#d7dde5; --dim:#7d8896; --dim2:#667484;
  --good:#58d5a9; --goodbg:#17402f; --warn:#ffb454; --bad:#ff8f9a; }
* { box-sizing: border-box; }
html, body { height: 100%; }
body { margin: 0; background: var(--bg); color: var(--txt); min-height: 100vh;
  font: 14px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
        "Helvetica Neue", Arial, sans-serif; }
header { display: flex; flex-wrap: wrap; gap: 8px; align-items: baseline;
  padding: 12px 18px; border-bottom: 1px solid var(--edge); background: var(--panel); }
.brand { font-weight: 700; font-size: 17px; color: var(--good); letter-spacing: .3px; }
.brand small { color: var(--dim); font-weight: 400; }
.meta { margin-left: auto; color: var(--dim); font-size: 13px; display:flex; gap:14px; flex-wrap:wrap;}
.meta b { color: #c8d1db; }
.dot { display:inline-block; width:9px; height:9px; border-radius:50%;
  background:#444; margin-right:5px; vertical-align:baseline;}
.dot.on { background: var(--good); box-shadow:0 0 6px var(--good); }
#app { display: grid; grid-template-columns: 320px minmax(0,1fr);
  gap: 14px; padding: 14px 18px; align-items: start; }
@media (max-width: 980px) { #app { grid-template-columns: 1fr; } }
.col { display: flex; flex-direction: column; gap: 14px; min-width: 0; }
.card { background: var(--panel); border: 1px solid var(--edge); border-radius: 10px;
  padding: 13px 15px; min-width: 0; }
.card h2 { margin: 0 0 10px; font-size: 12.5px; text-transform: uppercase;
  letter-spacing: .8px; color: #8fa1b3; display:flex; align-items:center; gap:8px;}
.card h2 .pill { text-transform: none; letter-spacing: 0; margin-left: auto; }
.hint { color: var(--dim2); font-size: 12.5px; margin: 4px 0 10px; }
.sessions { display: flex; flex-direction: column; gap: 8px; }
.sess { border: 1px solid var(--edge2); border-radius: 8px; padding: 9px 12px;
  background: #0d141b; cursor: pointer; transition: border-color .15s, background .15s; }
.sess:hover { border-color: #3a5570; }
.sess.active { border-color: #2e6e54; background: #0e1a16; cursor: default; }
.sess .row1 { display: flex; gap: 8px; align-items: baseline; flex-wrap: wrap; }
.sess .num { font-weight: 700; color: var(--good); }
.sess .addr { color: #9aa8b6; font-family: ui-monospace, SFMono-Regular, Menlo,
  Consolas, monospace; font-size: 12px; }
.badge { font-size: 11px; padding: 1px 7px; border-radius: 20px;
  background: var(--edge); color: #8fa1b3; }
.badge.on { background: var(--goodbg); color: var(--good); }
.sess .label { color: #b8c2cc; font-size: 13px; margin-top: 2px; }
.sess .clicknote { color: var(--dim2); font-size: 11.5px; margin-top: 3px; }
.empty { color: var(--dim2); padding: 8px 2px; }
button { background: var(--goodbg); color: var(--good); border: 1px solid #2e6e54;
  padding: 8px 13px; border-radius: 7px; cursor: pointer; font: inherit; }
button:hover { filter: brightness(1.15); }
button:disabled { opacity: .45; cursor: default; filter: none; }
button.danger { background: #402226; border-color: #7d3a44; color: var(--bad); }
button.key { padding: 5px 10px; font-size: 12.5px; background: #1a2230;
  border-color: #2c3a4d; color: #a9b7c4; }
button.wide { width: 100%; text-align: left; margin-bottom: 7px; }
.row { display: flex; gap: 8px; align-items: center; }
.row.wrap { flex-wrap: wrap; }
input, select { flex: 1; background: #0b1117; border: 1px solid var(--edge2); color: #e6edf3;
  border-radius: 7px; padding: 8px 11px; font: inherit; min-width: 0; }
input:focus { outline: none; border-color: #2e6e54; }
input[type=checkbox]{ flex:0 0 auto; min-width:0; width:15px; height:15px; margin:0; padding:0;
  -webkit-appearance:none; appearance:none; background:#0b1117;
  border:1px solid #2c3a4d; border-radius:4px; cursor:pointer; }
input[type=checkbox]:hover{ border-color:#3a5570; }
input[type=checkbox]:checked{ background:#17402f; border-color:#2e6e54;
  background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Cpath d='M3 8.5 6.5 12 13 4.5' fill='none' stroke='%2358d5a9' stroke-width='2.5' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E");
  background-size:12px 12px; background-position:center; background-repeat:no-repeat; }
input[type=checkbox]:disabled{ opacity:.4; cursor:default; }
input[type=checkbox]:disabled:checked{ opacity:.6; }
.spacer { flex: 1; }
.pill { font-size: 11.5px; padding: 2px 9px; border-radius: 20px;
  background: var(--edge); color: #8fa1b3; white-space: nowrap; }
.pill.on { background: var(--goodbg); color: var(--good); }
.pill.warn { background:#41301c; color: var(--warn); }
.pill.bad { background:#402226; color: var(--bad); }
.tabs { display: flex; gap: 6px; margin-bottom: 0; }
.tabs button { background: var(--panel); border: 1px solid var(--edge); color: var(--dim);
  border-radius: 9px 9px 0 0; border-bottom: none; padding: 9px 18px; font-weight: 600;}
.tabs button:hover { color: var(--txt); }
.tabs button.on { color: var(--good); background: #0d141b; }
.tabbox { border: 1px solid var(--edge); border-radius: 0 10px 10px 10px;
  background: var(--panel); padding: 13px 15px; min-height: 480px; }
.term { background: #080d12; border: 1px solid #1a232e; border-radius: 8px;
  padding: 10px 12px; overflow-y: auto; white-space: pre-wrap; word-break: break-word;
  font: 12.5px/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.term > div { min-height: 1.5em; }
#term { height: 460px; outline: none; cursor: text; }
#term.focus { border-color: #2e6e54; }
#log { height: 430px; }
.toolbar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-bottom: 10px; }
table.files { width: 100%; border-collapse: collapse; font-size: 13.5px; }
table.files th { text-align: left; color: var(--dim2); font-weight: 600; font-size: 12px;
  padding: 6px 8px; border-bottom: 1px solid var(--edge); position: sticky; top: 0;
  background: var(--panel); }
table.files td { padding: 6px 8px; border-bottom: 1px solid #141c26; }
table.files tr.dir td.name { cursor: pointer; font-weight: 600; }
table.files tr.file td.name { cursor: default; }
table.files tr:hover td { background: #131b25; }
.fname { display:flex; align-items:center; gap:8px; word-break: break-all; }
.ficon { width: 18px; text-align: center; flex: 0 0 18px; }
.dim { color: var(--dim2); font-size: 12px; }
.ibtn { padding: 3px 9px; font-size: 13px; border-radius: 6px; background:#1a2230;
  border-color:#2c3a4d; color:#a9b7c4; }
.ibtn.go { color: var(--good); }
#drop { border: 2px dashed #2c3a4d; border-radius: 8px; padding: 18px; text-align:center;
  color: var(--dim2); margin-bottom: 10px; transition: all .15s; }
#drop.over { border-color: var(--good); color: var(--good); background: #0e1a16; }
.filescroll { overflow: auto; max-height: 520px; }
.crumbs { display:flex; gap:2px; flex-wrap:wrap; align-items:center; margin-bottom:8px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12.5px;}
.crumb { color:#8fa1b3; cursor:pointer; padding:2px 6px; border-radius:5px; }
.crumb:hover { background:#1a2230; color:var(--txt); }
.crumb.last { color: var(--good); cursor: default; }
.crumbsep { color:#3a4a5c; }
.trow { display:flex; gap:8px; align-items:center; padding:7px 2px;
  border-bottom:1px solid #141c26; font-size:12.5px; }
.tname { flex:1; min-width:0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;}
.tbar { height:5px; background:#141c26; border-radius:4px; overflow:hidden; margin-top:4px;}
.tbar i { display:block; height:100%; background:var(--good); width:0%; transition:width .4s;}
.tbar.stall i { background: var(--warn); }
#shotimg { width:100%; border-radius:8px; border:1px solid var(--edge); cursor:zoom-in;
  display:block; background:#080d12; min-height:60px; object-fit: contain; }
#lightbox { position:fixed; inset:0; background:rgba(3,6,10,.92); display:none;
  align-items:center; justify-content:center; z-index:50; cursor:zoom-out; padding:20px;}
#lightbox img { max-width:96%; max-height:94%; border-radius:8px; }
#toasts { position: fixed; right: 16px; bottom: 16px; display:flex; flex-direction:column;
  gap:8px; z-index:60; max-width: 420px; }
.toast { background:#141d27; border:1px solid #2c3a4d; border-left:4px solid var(--good);
  color:var(--txt); padding:10px 14px; border-radius:8px; font-size:13px;
  box-shadow:0 6px 20px rgba(0,0,0,.45); word-break:break-word;
  animation: tin .18s ease-out; }
.toast.warn { border-left-color: var(--warn); }
.toast.bad { border-left-color: var(--bad); }
@keyframes tin { from { transform: translateY(8px); opacity:0; } to { transform:none; opacity:1;} }
footer { padding: 8px 20px 16px; color: #556474; font-size: 12px; }
.hiddenfile { display:none; }
.psym { color: var(--good); font-weight: 700; }
.conline { white-space: pre-wrap; word-break: break-word; min-height: 19px; }
.caret { display: inline-block; width: 8px; height: 14px; margin-left: 1px;
  background: var(--good); vertical-align: text-bottom;
  animation: conblink 1.1s steps(1) infinite; }
@keyframes conblink { 50% { opacity: 0; } }
#conterm { height: 480px; cursor: text; }
#conterm.focus { border-color: #2e6e54; }
.upexbox { border: 1px solid var(--edge2); border-radius: 8px; padding: 8px 10px;
  margin: 8px 0 4px; font-size: 12.5px; }
.upexbox summary { cursor: pointer; color: #8fa1b3; }
.upexbox .row { margin: 7px 0 2px; }
.upexbox select { background: #0b1117; border: 1px solid var(--edge2);
  color: #e6edf3; border-radius: 6px; padding: 5px 8px; font: inherit; }
.upexbox .dim { margin-top: 7px; line-height: 1.55; }
#drop { cursor: pointer; }
#drop:hover { border-color: #3a5570; color: #9aa8b6; }
table.files tr td.act { white-space: nowrap; }
</style>
</head>
"""
_GUI_PAGE_HTML += r"""<body>
<header>
  <div class="brand">CMon Controller <small>interactive</small></div>
  <div class="meta">
    <span><span class="dot" id="livedot"></span><span id="livetxt">connecting</span></span>
    <span>ctrl port <b id="cport">–</b></span>
    <span><b id="sesscount">0 sessions</b></span>
    <span>up <b id="uptime">0s</b></span>
    <span id="queued"></span>
  </div>
</header>
<div id="app">
  <div class="col">
    <div class="card">
      <h2>Sessions <span class="pill" id="sesspill">–</span></h2>
      <div id="sessions" class="sessions"><div class="empty">Waiting for a client to connect…</div></div>
      <p class="hint">Click a session to jump to it (the controller runs
        <b>session &lt;id&gt;</b> for you). Everything below acts on the
        <b>active</b> session.</p>
    </div>
    <div class="card">
      <h2>One-click actions</h2>
      <button class="wide" id="btn-shot">📸 Screenshot</button>
      <button class="wide" id="btn-screen">🖥 Screen share (opens a tab)</button>
      <div class="row" style="gap:8px; align-items:center; margin:6px 0;">
        <span class="dim">Screenshot render every</span>
        <input type="number" id="renderiv" value="1" min="0.5" max="3600"
               step="0.5" style="width:82px;">
        <span class="dim">s (0.5-3600)</span>
      </div>
      <button class="wide" id="btn-render">🎞 Screenshot render (opens a tab)</button>
      <button class="wide" id="btn-upload">⬆ Upload file(s)…</button>
      <button class="wide" id="btn-uploaddir">🗂 Upload a whole folder…</button>
      <button class="wide" id="btn-upex">🚀 Upload &amp; execute (upex)…</button>
      <input type="file" id="filepick" class="hiddenfile" multiple>
      <input type="file" id="filepickdir" class="hiddenfile" webkitdirectory directory>
      <input type="file" id="filepickapp" class="hiddenfile">
      <input type="file" id="filepickauto" class="hiddenfile">
      <details class="upexbox" id="upexopts">
        <summary>upex — app file, auto launcher &amp; hidden mode</summary>
        <div class="row">
          <button class="key" id="btn-upex-app" type="button">📂 App file…</button>
          <span class="dim" id="upexappname">none</span>
        </div>
        <div class="row">
          <button class="key" id="btn-upex-auto" type="button">📂 Auto launcher…</button>
          <span class="dim" id="upexautoname">none</span>
        </div>
        <label class="row" style="gap:6px;">
          <input type="checkbox" id="upexhidden" disabled> hidden
          (needs an auto launcher)</label>
        <div class="row">
          <button id="btn-upex-run" disabled>🚀 Run upex</button>
        </div>
        <div class="dim" id="upexcmd">upex &lt;app.ext&gt;</div>
        <div class="dim">The app file is uploaded and executed (py / c / c++ /
          cs / js / ts / swift / sh / bat / ps1 / vbs / exe / elf / macho).
          With an auto launcher (.py / .cs / .js / .sh, like auto.sh) the
          client runs the launcher with your app, and hidden runs it with no
          visible window - the same as <b>upex -h auto.&lt;type&gt;
          &lt;app&gt;</b> in the terminal. Type <b>upex</b> in the Console
          tab for the full usage.</div>
      </details>
      <p class="hint" id="actionnote">Uploads arrive in the client's current
        directory. upex uploads, then compiles/runs the file on the client.</p>
    </div>
    <div class="card">
      <h2>Last screenshot</h2>
      <img id="shotimg" alt="no screenshot yet" title="click to enlarge">
      <p class="hint">Captured on the active session — click to enlarge.</p>
    </div>
    <div class="card">
      <h2>Transfers <span class="pill" id="tcount">0</span></h2>
      <div id="transfers"><div class="empty" id="tempty">No active transfers.</div></div>
    </div>
  </div>
  <div class="col">
    <div class="tabs">
      <button id="tabbtn-shell" class="on" data-tab="shell">⌨ Shell</button>
      <button id="tabbtn-files" data-tab="files">📁 Files</button>
      <button id="tabbtn-console" data-tab="console">📜 Console</button>
    </div>
    <div class="tabbox">
      <section id="tab-shell">
        <div class="toolbar">
          <button id="shellstart">Start shell</button>
          <button id="shellstop" class="danger" disabled>Stop</button>
          <span class="pill" id="shellstate">off</span>
          <span class="spacer"></span>
          <button class="key" data-key="C">Ctrl+C</button>
          <button class="key" data-key="Z">Ctrl+Z</button>
          <button class="key" data-key="D">Ctrl+D</button>
          <button class="key" data-key="L">Ctrl+L</button>
        </div>
        <p class="hint">Click the black area, then type — every keystroke goes
          to the client's PTY (same channel as the terminal <b>shell</b>).
          Paste works too.</p>
        <pre id="term" class="term" tabindex="0"></pre>
        <form id="shform" class="row" style="margin-top:9px;">
          <input id="shin" placeholder="or type a line here and press Enter" autocomplete="off" disabled>
          <button type="submit" id="shsend" disabled>Send</button>
        </form>
      </section>
      <section id="tab-files" hidden>
        <div id="drop" title="click to browse your computer">Drop files here to
          upload — or click to browse your computer</div>
        <div class="toolbar">
          <button class="ibtn" id="btn-home" title="client home">🏠</button>
          <button class="ibtn" id="btn-up" title="parent folder">⬆</button>
          <button class="ibtn" id="btn-reload" title="reload">🔄</button>
          <input id="pathbox" placeholder="~" spellcheck="false">
          <button id="btn-go">Go</button>
          <label class="dim" style="display:flex;gap:5px;align-items:center;">
            <input type="checkbox" id="showhidden" checked> hidden</label>
        </div>
        <div class="toolbar">
          <button class="key" id="btn-pick">📂 Browse files…</button>
          <button class="key" id="btn-pickdir">🗂 Browse a folder…</button>
          <span class="dim">picked files upload to the folder you are viewing</span>
        </div>
        <div class="crumbs" id="crumbs"></div>
        <div class="filescroll">
          <table class="files">
            <thead><tr><th style="width:26px;"></th><th>Name</th>
              <th style="width:110px;">Size</th><th style="width:160px;">Modified</th>
              <th style="width:70px;"></th></tr></thead>
            <tbody id="filebody"><tr><td colspan="5" class="dim">Loading…</td></tr></tbody>
          </table>
        </div>
        <p class="hint" id="filesnote">The list is fetched invisibly (a hidden
          listing command on the client — hidden files included). The ⬇ icon
          downloads with the normal streamed transfer, then your browser
          saves it (folders arrive as .zip). Click a folder name to open it,
          double-click a file name to download it.</p>
      </section>
      <section id="tab-console" hidden>
        <p class="hint">The controller prompt <b>inside</b> the page: click
          the terminal below and type — Enter runs the command on the active
          session, ↑/↓ walks the history, Tab completes, Ctrl+L clears.
          <b>shell</b> here opens the interactive shell in the Shell tab;
          <b>screenshare</b> opens the live tab, and
          <b>screen-render &lt;seconds&gt;</b> opens a silent
          one-picture-per-N-seconds view in the same tab
          (alias: screenshot-render).</p>
        <div class="toolbar">
          <button class="key" data-cmd="session">session</button>
          <button class="key" data-cmd="jobs">jobs</button>
          <button class="key" data-cmd="show options">show options</button>
          <button class="key" data-cmd="upex">upex help</button>
          <button class="key" data-cmd="shell">shell</button>
          <span class="spacer"></span>
          <button class="key" id="conclear">Clear</button>
        </div>
        <div id="conterm" class="term" tabindex="0"></div>
      </section>
    </div>
  </div>
</div>
<div id="lightbox"><img id="lightimg" alt=""></div>
<div id="toasts"></div>
<footer>Terminal and browser work side by side — whatever you click here, the
  prompt could have typed itself.</footer>
"""
_GUI_PAGE_HTML += r"""<script>
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var token = new URLSearchParams(location.search).get('token') || '';
  var qs = token ? ('?token=' + encodeURIComponent(token)) : '';
  var S = {
    state: null,
    tab: 'shell',
    path: '~',
    hidden: true,
    listToken: 0,
    lastShotId: '',
    shellVersion: -1,
    dlWatch: {}
  };

  // ---------- tiny helpers -------------------------------------------------
  function post(path, body) {
    return fetch(path + qs, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Gui-Token': token },
      body: JSON.stringify(body || {})
    }).then(function (r) { return r.json(); })
      .catch(function () { return { error: 'network error' }; });
  }
  function toast(text, kind, ms) {
    var box = $('toasts');
    var el = document.createElement('div');
    el.className = 'toast' + (kind ? ' ' + kind : '');
    el.textContent = text;
    box.appendChild(el);
    setTimeout(function () {
      el.style.opacity = '0';
      el.style.transition = 'opacity .3s';
      setTimeout(function () { el.remove(); }, 350);
    }, ms || 4200);
  }
  function esc(text) {
    return String(text == null ? '' : text).replace(/[&<>"]/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c];
    });
  }
  function fmtBytes(n) {
    if (n === null || n === undefined || isNaN(n)) return '—';
    if (n < 0) return '?';
    var units = ['B', 'KB', 'MB', 'GB', 'TB'], i = 0, v = n;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return (i ? v.toFixed(1) : v.toFixed(0)) + ' ' + units[i];
  }
  function fmtTime(ts) {
    if (!ts) return '—';
    var d = new Date(ts * 1000);
    function p(x) { return (x < 10 ? '0' : '') + x; }
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) +
      ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  }
  function fmtUptime(s) {
    s = s | 0;
    var m = Math.floor(s / 60), h = Math.floor(m / 60);
    if (h) return h + 'h' + (m % 60) + 'm';
    if (m) return m + 'm' + (s % 60) + 's';
    return s + 's';
  }
  function nearBottom(el) {
    return el.scrollHeight - el.scrollTop - el.clientHeight < 80;
  }
  // ---------- Shell tab terminal --------------------------------------------
  // A remote shell redraws: it echoes each keystroke, rewinds the line with
  // \r, fixes typos with \b and breaks lines with \n.  Rendering every
  // network chunk as its own div stacked the echoed letters vertically (one
  // per chunk) - the "l / s" GUI bug.  The terminal keeps a proper line
  // model instead and updates the last line in place.
  var TERM = { lines: [''], cursor: 0 };
  function termReset() {
    TERM.lines = [''];
    TERM.cursor = 0;
    var el = $('term');
    el.innerHTML = '';
    el.scrollTop = 0;
  }
  function termPaint() {
    var el = $('term');
    var lines = TERM.lines;
    var stick = nearBottom(el);
    while (el.childNodes.length > lines.length) {
      el.removeChild(el.firstChild);
    }
    while (el.childNodes.length < lines.length) {
      el.appendChild(document.createElement('div'));
    }
    // Only the tail can have changed; syncing a few lines keeps typing cheap.
    var from = Math.max(0, lines.length - 4);
    for (var i = from; i < lines.length; i++) {
      el.childNodes[i].textContent = lines[i];
    }
    if (stick) el.scrollTop = el.scrollHeight;
  }
  function termWrite(text) {
    if (!text) return;
    var lines = TERM.lines;
    var line = lines[lines.length - 1];
    var cursor = TERM.cursor;
    if (line === undefined) { line = ''; lines.push(''); }
    for (var i = 0; i < text.length; i++) {
      var ch = text.charAt(i);
      if (ch === '\n') {
        lines[lines.length - 1] = line;
        lines.push('');
        line = '';
        cursor = 0;
        continue;
      }
      if (ch === '\r') { cursor = 0; continue; }
      if (ch === '\b') { if (cursor > 0) cursor -= 1; continue; }
      if (ch === '\x01') {                     // EL: cut the line at the cursor
        line = line.slice(0, cursor);
        continue;
      }
      if (ch === '\x02') {                     // ED: clear the screen
        lines.length = 1;
        lines[0] = '';
        line = '';
        cursor = 0;
        $('term').innerHTML = '';
        continue;
      }
      if (ch === '\t') {
        var stop = 8 - (cursor % 8);
        while (stop-- > 0) {
          line = line.slice(0, cursor) + ' '
            + (cursor < line.length ? line.slice(cursor + 1) : '');
          cursor += 1;
        }
        continue;
      }
      if (ch < ' ') continue;
      line = line.slice(0, cursor) + ch
        + (cursor < line.length ? line.slice(cursor + 1) : '');
      cursor += 1;
    }
    lines[lines.length - 1] = line;
    TERM.cursor = cursor;
    while (lines.length > 2000) {
      lines.shift();
      var first = $('term').firstChild;
      if (first) $('term').removeChild(first);
    }
    termPaint();
  }
  var noteTimer = null;
  function note(text) {
    $('actionnote').textContent = text;
    clearTimeout(noteTimer);
    noteTimer = setTimeout(function () {
      $('actionnote').textContent = 'Uploads arrive in the client\u2019s current ' +
        'directory. upex uploads, then compiles/runs the file on the client.';
    }, 8000);
  }

  // ---------- state rendering ----------------------------------------------
  function renderState(st) {
    if (!st) return;
    S.state = st;
    $('livedot').className = 'dot on';
    $('livetxt').textContent = 'live';
    $('cport').textContent = st.port;
    $('uptime').textContent = fmtUptime(st.uptime_s);
    var sessions = st.sessions || [];
    $('sesscount').textContent = sessions.length +
      (sessions.length === 1 ? ' session' : ' sessions');
    $('sesspill').textContent = sessions.length ? sessions.length + ' live' : 'none';
    $('queued').textContent = st.queued_commands
      ? (st.queued_commands + ' queued') : '';
    renderSessions(sessions);
    renderTransfers(st.transfers || []);
    renderShellBit(st.shell || {});
    renderScreenBit(st.screen || {});
    if (st.last_shot && st.last_shot.id !== S.lastShotId) {
      S.lastShotId = st.last_shot.id;
      $('shotimg').src = '/api/screenshot/latest?id=' + st.last_shot.id + qs;
    }
  }

  function renderSessions(sessions) {
    var box = $('sessions');
    if (!sessions.length) {
      box.innerHTML = '<div class="empty">Waiting for a client to connect\u2026</div>';
      return;
    }
    box.innerHTML = '';
    sessions.forEach(function (s) {
      var d = document.createElement('div');
      d.className = 'sess' + (s.active ? ' active' : '');
      d.innerHTML = '<div class="row1">' +
        '<span class="num">#' + s.number + '</span>' +
        '<span class="addr">' + esc(s.address) + '</span>' +
        (s.active ? '<span class="badge on">active</span>' : '') +
        '<span class="badge">' + esc(s.os) + '</span></div>' +
        '<div class="label">' + esc(s.label) + '</div>' +
        (s.active ? '' : '<div class="clicknote">click to switch</div>');
      if (!s.active) {
        d.addEventListener('click', function () {
          post('/api/session/switch', { number: s.number }).then(function (r) {
            if (r && r.ok) toast('Switched to session ' + s.number +
              '  (hidden: session ' + s.number + ')');
            else toast((r && r.error) || 'switch failed', 'bad');
          });
        });
      }
      box.appendChild(d);
    });
  }

  function transferRow(t) {
    var row = document.createElement('div');
    row.className = 'trow';
    var icon = t.kind === 'screenshare' ? '🖥' :
      (t.kind === 'upload' ? '⬆' : '⬇');
    var pct = null;
    if (t.kind !== 'screenshare' && t.total > 0) {
      pct = Math.min(100, Math.round(100 * (t.done || 0) / t.total));
    }
    var status = t.status || 'running';
    var left = document.createElement('div');
    left.style.flex = '1';
    left.style.minWidth = '0';
    left.innerHTML = '<div class="tname">' + icon + ' ' + esc(t.name) +
      '</div><div class="dim">' + esc(status) +
      (t.kind !== 'screenshare' ? ' · ' + fmtBytes(t.done) +
        (t.total ? ' / ' + fmtBytes(t.total) : '') : '') +
      (t.error ? ' · <span style="color:var(--bad)">' + esc(t.error) + '</span>' : '') +
      '</div>' + (pct !== null ? '<div class="tbar"><i style="width:' + pct + '%"></i></div>' : '');
    row.appendChild(left);
    var stop = document.createElement('button');
    stop.className = 'ibtn';
    stop.textContent = '✕';
    stop.title = 'stop this transfer';
    stop.addEventListener('click', function () {
      post('/api/jobs/cancel', { serial: t.serial, gui_id: t.gui_id })
        .then(function (r) {
          if (r && r.ok) toast('Stop requested');
          else toast((r && r.error) || 'could not stop', 'warn');
        });
    });
    row.appendChild(stop);
    return row;
  }

  function renderTransfers(transfers) {
    var box = $('transfers');
    $('tcount').textContent = String(transfers.length);
    if (!transfers.length) {
      box.innerHTML = '<div class="empty">No active transfers.</div>';
      Object.keys(S.dlWatch).forEach(function (id) {
        var watcher = S.dlWatch[id];
        if (!transfers.some(function (t) { return t.gui_id === id; })) {
          delete S.dlWatch[id];
        }
      });
      return;
    }
    box.innerHTML = '';
    transfers.forEach(function (t) { box.appendChild(transferRow(t)); });
    // watch GUI downloads: when ready, hand the file to the browser
    transfers.forEach(function (t) {
      if (t.gui_id && t.status === 'ready' && S.dlWatch[t.gui_id]) {
        var watcher = S.dlWatch[t.gui_id];
        delete S.dlWatch[t.gui_id];
        fetch('/api/files/item?id=' + t.gui_id + qs,
              { headers: { 'X-Gui-Token': token } })
          .then(function (r) {
            if (!r.ok) throw new Error('fetch failed');
            return r.blob();
          })
          .then(function (blob) {
            var url = URL.createObjectURL(blob);
            var a = document.createElement('a');
            a.href = url;
            a.download = watcher.name;
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(function () { URL.revokeObjectURL(url); }, 20000);
            toast('Download ready: ' + watcher.name);
          })
          .catch(function () { toast('Could not fetch ' + watcher.name, 'bad'); });
      }
    });
  }

  function renderShellBit(shell) {
    var active = !!shell.active;
    var pill = $('shellstate');
    pill.textContent = active ? ('live · ' + (shell.client_os || 'target')) : 'off';
    pill.className = 'pill' + (active ? ' on' : '');
    $('shellstart').disabled = active || !(S.state && S.state.sessions.length);
    $('shellstop').disabled = !active;
    $('shin').disabled = !active;
    $('shsend').disabled = !active;
    if (active) {
      if (shell.version !== S.shellVersion && !$('term').dataset.seeded) {
        termReset();
        termWrite((shell.tail || []).join(''));
        $('term').dataset.seeded = '1';
      }
      S.shellVersion = shell.version;
    } else {
      delete $('term').dataset.seeded;
      S.shellVersion = -1;
    }
  }

  function renderScreenBit(screen) {
    var btn = $('btn-screen');
    if (screen.active) {
      btn.textContent = '🖥 Screen share live (' + screen.frames + ' frames)';
    } else {
      btn.textContent = '🖥 Screen share (opens a tab)';
    }
  }

  // ---------- actions -------------------------------------------------------
  $('btn-shot').addEventListener('click', function () {
    post('/api/screenshot', {}).then(function (r) {
      if (r && r.ok) { toast('Capturing screenshot…'); }
      else toast((r && r.error) || 'screenshot failed', 'bad');
    });
  });

  $('btn-screen').addEventListener('click', function () {
    post('/api/screen/start', {}).then(function (r) {
      if (r && r.ok) {
        toast('Screen share starting — opening the Screen tab…');
        window.open('/screen' + qs, 'cmonscreen');
      } else if (r && /already running/.test(r.error || '')) {
        window.open('/screen' + qs, 'cmonscreen');
        toast('Share already running — opened the tab');
      } else {
        toast((r && r.error) || 'could not start the screen share', 'bad');
      }
    });
  });

  $('btn-render').addEventListener('click', function () {
    var iv = parseFloat(($('renderiv') || {}).value || '1');
    if (!(iv > 0)) iv = 1;
    post('/api/render/start', { interval: iv }).then(function (r) {
      if (r && r.ok) {
        toast('Screenshot render starting - opening the live tab...');
        window.open('/screen' + qs, 'cmonscreen');
      } else if (r && /already running/.test(r.error || '')) {
        window.open('/screen' + qs, 'cmonscreen');
        toast('A stream is already running - opened the tab');
      } else {
        toast((r && r.error) || 'could not start the screenshot render', 'bad');
      }
    });
  });

  $('shotimg').addEventListener('click', function () {
    if (!$('shotimg').src || $('shotimg').src.indexOf('screenshot') < 0) return;
    $('lightimg').src = $('shotimg').src;
    $('lightbox').style.display = 'flex';
  });
  $('lightbox').addEventListener('click', function () {
    $('lightbox').style.display = 'none';
  });
  $('shotimg').addEventListener('error', function () {
    $('shotimg').removeAttribute('src');
  });
"""
_GUI_PAGE_HTML += r"""
  // ---------- files tab -----------------------------------------------------
  function sepJoin(base, name) {
    var sep = (S.lastSep || '/');
    if (/[\\\/]$/.test(base)) return base + name;
    return base + sep + name;
  }
  function loadFiles(path) {
    S.path = path || S.path;
    var myToken = ++S.listToken;
    $('filebody').innerHTML = '<tr><td colspan="5" class="dim">Listing…</td></tr>';
    var url = '/api/files/list?path=' + encodeURIComponent(S.path) +
      (token ? '&token=' + encodeURIComponent(token) : '');
    fetch(url, { headers: { 'X-Gui-Token': token } })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (myToken !== S.listToken) return;
        renderFiles(data);
      })
      .catch(function () {
        if (myToken === S.listToken)
          $('filebody').innerHTML = '<tr><td colspan="5" class="dim">Listing failed.</td></tr>';
      });
  }
  function renderFiles(data) {
    if (!data || !data.ok) {
      $('filebody').innerHTML = '<tr><td colspan="5" class="dim">' +
        esc((data && data.error) || 'listing failed') + '</td></tr>';
      $('crumbs').innerHTML = '';
      return;
    }
    S.lastSep = data.sep || '/';
    S.path = data.path || S.path;
    $('pathbox').value = S.path;
    renderCrumbs();
    var rows = (data.entries || []).filter(function (e) {
      return S.hidden || !e.h;
    });
    if (!rows.length) {
      $('filebody').innerHTML = '<tr><td colspan="5" class="dim">Empty folder.</td></tr>';
      return;
    }
    var body = $('filebody');
    body.innerHTML = '';
    rows.forEach(function (e) {
      var tr = document.createElement('tr');
      tr.className = e.k;
      var isDir = e.k === 'dir';
      tr.innerHTML =
        '<td class="ficon">' + (isDir ? '📁' : '📄') + '</td>' +
        '<td class="name"><span class="fname">' + esc(e.n) +
          (e.h ? ' <span class="dim">(hidden)</span>' : '') + '</span></td>' +
        '<td class="dim">' + (isDir ? '—' : fmtBytes(e.s)) + '</td>' +
        '<td class="dim">' + (e.m ? fmtTime(e.m) : '—') + '</td>' +
        '<td class="act"><button class="ibtn go" title="' +
          (isDir ? 'download this folder (arrives as .zip)'
                 : 'download this file') + '">⬇</button></td>';
      if (isDir) {
        tr.querySelector('.name').addEventListener('click', function () {
          loadFiles(sepJoin(S.path, e.n));
        });
      } else {
        tr.querySelector('.name').addEventListener('dblclick', function () {
          startDownload(sepJoin(S.path, e.n), e.n);
        });
      }
      tr.querySelector('button').addEventListener('click', function () {
        startDownload(sepJoin(S.path, e.n), e.n);
      });
      body.appendChild(tr);
    });
  }
  function renderCrumbs() {
    var box = $('crumbs');
    box.innerHTML = '';
    var sep = S.lastSep || '/';
    var home = document.createElement('span');
    home.className = 'crumb';
    home.textContent = '🏠 ~';
    home.addEventListener('click', function () { loadFiles('~'); });
    box.appendChild(home);
    if (!S.path || S.path === '~') return;
    var parts = S.path.split(/[\\\/]/).filter(function (p) { return p !== ''; });
    var acc = (S.path.charAt(0) === '/' ? '/' :
      (sep === '\\' && /^[A-Za-z]:/.test(S.path) ? '' : ''));
    parts.forEach(function (part, idx) {
      acc = acc ? (/[\\\/]$/.test(acc) ? acc + part : acc + sep + part)
                : (part + (sep === '\\' ? '\\' : ''));
      if (sep === '\\' && idx === 0 && /^[A-Za-z]:$/.test(part)) {
        acc = part + '\\';
      }
      var piece = document.createElement('span');
      piece.className = 'crumb' + (idx === parts.length - 1 ? ' last' : '');
      piece.textContent = part;
      if (idx !== parts.length - 1) {
        (function (target) {
          piece.addEventListener('click', function () { loadFiles(target); });
        })(acc);
      }
      box.appendChild(piece);
      if (idx !== parts.length - 1) {
        var sepc = document.createElement('span');
        sepc.className = 'crumbsep';
        sepc.textContent = sep;
        box.appendChild(sepc);
      }
    });
  }
  function startDownload(remotePath, name) {
    post('/api/files/download', { path: remotePath }).then(function (r) {
      if (r && r.ok) {
        S.dlWatch[r.id] = { name: name };
        toast('Downloading ' + name + '… (browser saves it when ready)');
        refreshSoon();
      } else {
        toast((r && r.error) || 'download failed', 'bad');
      }
    });
  }
  $('btn-up').addEventListener('click', function () {
    var p = S.path || '~';
    if (p === '~') { loadFiles('~'); return; }
    var cut = p.replace(/[\\\/][^\\\/]*[\\\/]?$/, '') ||
      (p.charAt(0) === '/' ? '/' : p);
    loadFiles(cut || '/');
  });
  $('btn-home').addEventListener('click', function () { loadFiles('~'); });
  $('btn-reload').addEventListener('click', function () { loadFiles(); });
  $('btn-go').addEventListener('click', function () {
    loadFiles($('pathbox').value.trim() || '~');
  });
  $('pathbox').addEventListener('keydown', function (ev) {
    if (ev.key === 'Enter') { ev.preventDefault(); loadFiles($('pathbox').value.trim() || '~'); }
  });
  $('showhidden').addEventListener('change', function () {
    S.hidden = $('showhidden').checked;
    loadFiles();
  });

  function uploadUrl(params) {
    var parts = [];
    Object.keys(params || {}).forEach(function (key) {
      if (params[key] !== undefined && params[key] !== null && params[key] !== '')
        parts.push(encodeURIComponent(key) + '=' + encodeURIComponent(params[key]));
    });
    if (token) parts.push('token=' + encodeURIComponent(token));
    return '/api/files/upload' + (parts.length ? '?' + parts.join('&') : '');
  }
  // ---------- upex: app file + auto launcher + hidden ----------------------
  // Rules (mirroring the terminal):
  //   upex <app.ext>                      app only
  //   upex auto.<type> <app.ext>          app + auto launcher
  //   upex -h auto.<type> <app.ext>       app + auto launcher, hidden
  // The hidden checkbox can only be ticked while an auto launcher (a
  // .py/.cs/.js/.sh file) is selected.
  var UPEX = { app: null, auto: null };
  function upexFileExt(name) {
    name = String(name || '');
    var dot = name.lastIndexOf('.');
    return dot < 0 ? '' : name.slice(dot + 1).toLowerCase();
  }
  function upexAutoExt() {
    if (!UPEX.auto) return '';
    var ext = upexFileExt(UPEX.auto.name);
    return (ext === 'py' || ext === 'cs' || ext === 'js' || ext === 'sh')
      ? ext : '';
  }
  function upexRefresh() {
    var appName = UPEX.app ? UPEX.app.name : '';
    var autoExt = upexAutoExt();
    var hasAuto = !!(UPEX.auto && autoExt);
    // Without a valid auto launcher the hidden box cannot be ticked.
    $('upexhidden').disabled = !hasAuto;
    if (!hasAuto) $('upexhidden').checked = false;
    $('upexappname').textContent = appName || 'none';
    $('upexautoname').textContent =
      UPEX.auto ? (UPEX.auto.name || 'auto') : 'none';
    $('btn-upex-run').disabled = !UPEX.app;
    var cmd = 'upex';
    if (hasAuto && $('upexhidden').checked) cmd += ' -h';
    if (hasAuto) cmd += ' auto.' + autoExt;
    cmd += ' ' + (appName || '<app.ext>');
    $('upexcmd').textContent = cmd;
  }
  $('btn-upex-app').addEventListener('click', function () {
    $('filepickapp').click();
  });
  $('btn-upex-auto').addEventListener('click', function () {
    $('filepickauto').click();
  });
  $('filepickapp').addEventListener('change', function () {
    UPEX.app = ($('filepickapp').files && $('filepickapp').files[0]) || null;
    if (UPEX.app) toast('App file: ' + UPEX.app.name);
    upexRefresh();
  });
  $('filepickauto').addEventListener('change', function () {
    var file = ($('filepickauto').files && $('filepickauto').files[0]) || null;
    var ext = upexFileExt(file && file.name);
    if (file && !(ext === 'py' || ext === 'cs' || ext === 'js' || ext === 'sh')) {
      toast('The auto launcher must be a .py, .cs, .js or .sh file '
        + '(like auto.sh)', 'bad');
      $('filepickauto').value = '';
      UPEX.auto = null;
      upexRefresh();
      return;
    }
    UPEX.auto = file;
    if (file) toast('Auto launcher: ' + file.name);
    upexRefresh();
  });
  $('upexhidden').addEventListener('change', upexRefresh);
  $('btn-upex-run').addEventListener('click', function () {
    if (!UPEX.app) return;
    var form = new FormData();
    form.append('file', UPEX.app, UPEX.app.name);
    var params = { mode: 'upex' };
    if (upexAutoExt()) {
      form.append('auto', UPEX.auto, UPEX.auto.name);
      if ($('upexhidden').checked) params.hidden = 1;
    }
    note('Running upex on ' + UPEX.app.name + '…');
    fetch(uploadUrl(params),
          { method: 'POST', headers: { 'X-Gui-Token': token }, body: form })
      .then(function (r) { return r.json(); })
      .then(function (r) {
        if (r && r.ok) {
          toast('upex started: ' + (r.command || r.message || ''));
          UPEX.app = null;
          UPEX.auto = null;
          $('filepickapp').value = '';
          $('filepickauto').value = '';
          upexRefresh();
          switchTab('console');
          refreshSoon();
        } else {
          toast((r && r.error) || 'upex failed', 'bad');
        }
      })
      .catch(function () { toast('upex failed: network error', 'bad'); });
  });
  upexRefresh();
  function uploadFiles(fileList, mode) {
    var files = Array.prototype.slice.call(fileList || []);
    if (!files.length) return;
    if (mode === 'folder') {
      // A whole local folder: every part keeps its relative path, the
      // controller rebuilds the tree and runs one real folder upload.
      var form = new FormData();
      files.forEach(function (file) {
        form.append('file', file,
          (file.webkitRelativePath || file.name));
      });
      note('Uploading folder (' + files.length + ' files)…');
      fetch(uploadUrl({ mode: 'uploaddir' }),
            { method: 'POST', headers: { 'X-Gui-Token': token }, body: form })
        .then(function (r) { return r.json(); })
        .then(function (r) {
          if (r && r.ok) { toast(r.message || 'Folder upload started'); refreshSoon(); }
          else toast((r && r.error) || 'folder upload failed', 'bad');
        })
        .catch(function () { toast('upload failed: network error', 'bad'); });
      return;
    }
    files.forEach(function (file) {
      var form = new FormData();
      form.append('file', file, file.name);
      note('Uploading ' + file.name + ' (' + fmtBytes(file.size) + ')…');
      fetch(uploadUrl({}),
            { method: 'POST', headers: { 'X-Gui-Token': token }, body: form })
        .then(function (r) { return r.json(); })
        .then(function (r) {
          if (r && r.ok) {
            toast('Uploading ' + file.name);
            refreshSoon();
          } else {
            toast((r && r.error) || 'upload failed', 'bad');
          }
        })
        .catch(function () { toast('upload failed: network error', 'bad'); });
    });
  }
  $('btn-upload').addEventListener('click', function () { $('filepick').click(); });
  $('btn-uploaddir').addEventListener('click', function () { $('filepickdir').click(); });
  $('btn-pick').addEventListener('click', function () { $('filepick').click(); });
  $('btn-pickdir').addEventListener('click', function () { $('filepickdir').click(); });
  // The sidebar upex button opens the options box: the app file, the auto
  // launcher and the hidden tick are chosen there, then Run upex submits.
  $('btn-upex').addEventListener('click', function () {
    $('upexopts').open = true;
    upexRefresh();
    toast('Choose the app file (and an optional auto launcher), '
      + 'then Run upex');
  });
  $('upexopts').addEventListener('toggle', function () {
    if ($('upexopts').open) upexRefresh();
  });
  $('filepick').addEventListener('change', function () {
    uploadFiles($('filepick').files, 'upload');
    $('filepick').value = '';
  });
  $('filepickdir').addEventListener('change', function () {
    uploadFiles($('filepickdir').files, 'folder');
    $('filepickdir').value = '';
  });
  var drop = $('drop');
  drop.addEventListener('click', function () { $('filepick').click(); });
  ['dragenter', 'dragover'].forEach(function (name) {
    drop.addEventListener(name, function (ev) {
      ev.preventDefault();
      drop.className = 'over';
    });
  });
  ['dragleave', 'drop'].forEach(function (name) {
    drop.addEventListener(name, function (ev) {
      ev.preventDefault();
      drop.className = '';
    });
  });
  drop.addEventListener('drop', function (ev) {
    if (ev.dataTransfer && ev.dataTransfer.files.length) {
      uploadFiles(ev.dataTransfer.files, 'upload');
    }
  });

  function refreshSoon() {
    setTimeout(function () {
      fetch('/api/state' + qs, { headers: { 'X-Gui-Token': token } })
        .then(function (r) { return r.json(); })
        .then(renderState)
        .catch(function () {});
    }, 350);
  }
"""
_GUI_PAGE_HTML += r"""
  // ---------- shell tab -----------------------------------------------------
  var keyMap = {
    Enter: '\r', Backspace: '\x7f', Tab: '\t', Escape: '\x1b',
    ArrowUp: '\x1b[A', ArrowDown: '\x1b[B', ArrowRight: '\x1b[C',
    ArrowLeft: '\x1b[D', Home: '\x1b[H', End: '\x1b[F',
    Delete: '\x1b[3~', PageUp: '\x1b[5~', PageDown: '\x1b[6~',
    Insert: '\x1b[2~'
  };
  // Keystrokes must reach the client in exactly the order they were typed.
  // Separate fetch() calls can race on pooled connections (a fast "echo hi"
  // once arrived as "ehco hi"), so keys are batched for a few milliseconds
  // and every batch is chained behind the previous one.
  var shellPend = '';
  var shellTimer = null;
  var shellChain = Promise.resolve();
  function shellSend(data) {
    if (!data) return;
    shellPend += data;
    if (shellTimer === null) {
      shellTimer = setTimeout(function () {
        shellTimer = null;
        var batch = shellPend;
        shellPend = '';
        shellChain = shellChain.then(function () {
          return post('/api/shell/input', { data: batch })
            .catch(function () {});
        });
      }, 12);
    }
  }
  $('term').addEventListener('keydown', function (ev) {
    if (!$('term').dataset.seeded && !$('shellstate').className.match('on')) return;
    if (ev.ctrlKey && ev.altKey) return;
    if (ev.ctrlKey && !ev.shiftKey && ev.key.length === 1) {
      var code = ev.key.toUpperCase().charCodeAt(0) - 64;
      if (code >= 1 && code <= 26) {
        ev.preventDefault();
        shellSend(String.fromCharCode(code));
      }
      return;
    }
    if (keyMap[ev.key] !== undefined) {
      ev.preventDefault();
      shellSend(keyMap[ev.key]);
      return;
    }
    if (ev.key.length === 1 && !ev.metaKey) {
      ev.preventDefault();
      shellSend(ev.key);
    }
  });
  $('term').addEventListener('paste', function (ev) {
    var text = (ev.clipboardData || window.clipboardData).getData('text');
    if (text) {
      ev.preventDefault();
      shellSend(text.replace(/\r?\n/g, '\r'));
    }
  });
  $('term').addEventListener('focus', function () {
    $('term').className = 'term focus';
  });
  $('term').addEventListener('blur', function () {
    $('term').className = 'term';
  });
  Array.prototype.forEach.call(document.querySelectorAll('#tab-shell [data-key]'),
    function (b) {
      b.addEventListener('click', function () {
        var map = { C: '\x03', Z: '\x1a', D: '\x04', L: '\x0c' };
        var key = map[b.getAttribute('data-key')] || '';
        if (key) shellSend(key);
        $('term').focus();
      });
    });
  $('shform').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var value = $('shin').value;
    if (!value) return;
    $('shin').value = '';
    shellSend(value + '\r');
  });
  $('shellstart').addEventListener('click', function () {
    termReset();
    post('/api/shell/start', { rows: 34, cols: 120 }).then(function (r) {
      if (r && r.ok) {
        toast('Shell opening on the active session…');
        setTimeout(function () { $('term').focus(); }, 600);
      } else {
        toast((r && (r.message || r.error)) || 'could not start the shell', 'bad');
      }
    });
  });
  $('shellstop').addEventListener('click', function () {
    post('/api/shell/stop', {});
  });

  // ---------- console tab: a real prompt inside the page --------------------
  var CON = { buf: '', hist: [], pos: -1, stash: '' };
  try {
    CON.hist = JSON.parse(localStorage.getItem('cmon_console_hist') || '[]');
  } catch (err) { CON.hist = []; }

  function conScroll() {
    var el = $('conterm');
    el.scrollTop = el.scrollHeight;
  }
  function conSaveHist() {
    try {
      localStorage.setItem('cmon_console_hist', JSON.stringify(CON.hist));
    } catch (err) {}
  }
  function conLine(text, isPrompt) {
    // One committed line; command echoes get the colored prompt.
    var term = $('conterm');
    var div = document.createElement('div');
    div.className = 'conline';
    if (isPrompt) {
      var b = document.createElement('span');
      b.className = 'psym';
      b.textContent = 'controller>';
      div.appendChild(b);
      div.appendChild(document.createTextNode(' ' + text));
    } else {
      div.textContent = text;
    }
    term.insertBefore(div, $('coninrow'));
    while (term.childNodes.length > 3000) term.removeChild(term.firstChild);
    conScroll();
  }
  function conRender() {
    $('conintext').textContent = CON.buf;
    conScroll();
  }
  function conSubmit() {
    var line = CON.buf;
    CON.buf = '';
    CON.pos = -1;
    CON.stash = '';
    conLine(line, true);
    conRender();
    if (!line.trim()) return;
    CON.hist.push(line);
    if (CON.hist.length > 200) CON.hist.shift();
    CON.pos = -1;
    conSaveHist();
    post('/api/cmd', { line: line }).then(function (r) {
      if (r && r.error) conLine(r.error);
    });
  }
  function conHistory(dir) {
    if (!CON.hist.length) return;
    if (CON.pos === -1 && dir < 0) {
      CON.stash = CON.buf;
      CON.pos = CON.hist.length;
    }
    CON.pos += dir;
    if (CON.pos < 0) CON.pos = 0;
    if (CON.pos >= CON.hist.length) {
      CON.pos = -1;
      CON.buf = CON.stash;
    } else {
      CON.buf = CON.hist[CON.pos];
    }
    conRender();
  }
  function conComplete() {
    var line = CON.buf;
    if (!line.trim()) return;
    var matches = CON.hist.filter(function (h) {
      return h !== line && h.indexOf(line) === 0;
    });
    if (matches.length === 1) {
      CON.buf = matches[0];
      conRender();
    } else if (matches.length > 1) {
      conLine(line, true);
      matches.slice(-8).forEach(function (m) { conLine(m); });
    }
  }
  function conClear() {
    var term = $('conterm');
    while (term.childNodes.length > 1) term.removeChild(term.firstChild);
  }
  // The live prompt row is created once, always the last line.
  (function () {
    var row = document.createElement('div');
    row.className = 'conline';
    row.id = 'coninrow';
    var b = document.createElement('span');
    b.className = 'psym';
    b.textContent = 'controller>';
    var t = document.createElement('span');
    t.id = 'conintext';
    var c = document.createElement('span');
    c.className = 'caret';
    row.appendChild(b);
    row.appendChild(document.createTextNode(' '));
    row.appendChild(t);
    row.appendChild(c);
    $('conterm').appendChild(row);
  })();
  $('conterm').addEventListener('mousedown', function (ev) {
    if (ev.target.closest && ev.target.closest('a,button')) return;
    // Let the caret land: focus after the default selection handling.
    setTimeout(function () { $('conterm').focus(); }, 0);
  });
  $('conterm').addEventListener('focus', function () {
    $('conterm').className = 'term focus';
  });
  $('conterm').addEventListener('blur', function () {
    $('conterm').className = 'term';
  });
  $('conterm').addEventListener('paste', function (ev) {
    var text = (ev.clipboardData || window.clipboardData).getData('text');
    if (text) {
      ev.preventDefault();
      CON.buf += text.replace(/[\r\n]+/, ' ').trim();
      conRender();
    }
  });
  $('conterm').addEventListener('keydown', function (ev) {
    if (ev.ctrlKey && !ev.altKey && (ev.key === 'l' || ev.key === 'L')) {
      ev.preventDefault(); conClear(); return;
    }
    if (ev.ctrlKey && !ev.altKey && (ev.key === 'c' || ev.key === 'C')) {
      ev.preventDefault();
      conLine(CON.buf + '^C', true);
      CON.buf = ''; CON.pos = -1; CON.stash = '';
      conRender(); return;
    }
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;  // browser shortcuts
    if (ev.key === 'Enter') { ev.preventDefault(); conSubmit(); return; }
    if (ev.key === 'Backspace') {
      ev.preventDefault();
      CON.buf = CON.buf.slice(0, -1); conRender(); return;
    }
    if (ev.key === 'ArrowUp') { ev.preventDefault(); conHistory(-1); return; }
    if (ev.key === 'ArrowDown') { ev.preventDefault(); conHistory(1); return; }
    if (ev.key === 'Escape') {
      ev.preventDefault(); CON.buf = ''; conRender(); return;
    }
    if (ev.key === 'Tab') { ev.preventDefault(); conComplete(); return; }
    if (ev.key === 'Home') { /* left for a future day */ return; }
    if (ev.key.length === 1) {
      ev.preventDefault();
      CON.buf += ev.key;
      conRender();
    }
  });
  $('conclear').addEventListener('click', conClear);
  Array.prototype.forEach.call(document.querySelectorAll('[data-cmd]'),
    function (b) {
      b.addEventListener('click', function () {
        CON.buf = b.getAttribute('data-cmd');
        switchTab('console');
        conSubmit();
        $('conterm').focus();
      });
    });

  // ---------- tabs ----------------------------------------------------------
  function switchTab(name) {
    S.tab = name;
    ['shell', 'files', 'console'].forEach(function (tab) {
      $('tabbtn-' + tab).className = (tab === name) ? 'on' : '';
      $('tab-' + tab).hidden = (tab !== name);
    });
    if (name === 'files' && !$('filebody').dataset.loaded) {
      $('filebody').dataset.loaded = '1';
      loadFiles('~');
    }
    if (name === 'shell') $('term').focus();
    if (name === 'console') $('conterm').focus();
  }
  ['shell', 'files', 'console'].forEach(function (tab) {
    $('tabbtn-' + tab).addEventListener('click', function () { switchTab(tab); });
  });

  // ---------- live events ---------------------------------------------------
  var es = new EventSource('/api/events' + qs);
  es.addEventListener('log', function (e) {
    try {
      var d = JSON.parse(e.data);
      (d.lines || []).forEach(function (line) { conLine(line); });
    } catch (err) {}
  });
  es.addEventListener('shell_out', function (e) {
    try { termWrite(JSON.parse(e.data).data); } catch (err) {}
  });
  es.addEventListener('shot', function () { refreshSoon(); });
  es.addEventListener('open_screen', function () {
    window.open('/screen' + qs, 'cmonscreen');
  });
  es.addEventListener('state', function (e) {
    try { renderState(JSON.parse(e.data)); } catch (err) {}
  });
  es.onerror = function () {
    $('livedot').className = 'dot';
    $('livetxt').textContent = 'reconnecting…';
  };
  // Fallback poll in case a proxy blocks EventSource.
  setInterval(function () {
    fetch('/api/state' + qs, { headers: { 'X-Gui-Token': token } })
      .then(function (r) { return r.json(); })
      .then(renderState)
      .catch(function () {});
  }, 3000);

  // ---------- initial fill --------------------------------------------------
  fetch('/api/log' + qs, { headers: { 'X-Gui-Token': token } })
    .then(function (r) { return r.json(); })
    .then(function (d) {
      (d.lines || []).forEach(function (line) { conLine(line); });
    })
    .catch(function () {});
  fetch('/api/state' + qs, { headers: { 'X-Gui-Token': token } })
    .then(function (r) { return r.json(); })
    .then(renderState)
    .catch(function () {});
})();
</script>
</body>
</html>
"""

_GUI_SCREEN_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CMon — Live screen</title>
<style>
:root { color-scheme: dark; }
body { margin: 0; background: #070b10; color: #d7dde5; height: 100vh;
  display: flex; flex-direction: column;
  font: 14px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
header { display: flex; gap: 10px; align-items: center; padding: 8px 14px;
  background: #10161d; border-bottom: 1px solid #1d2733; }
.brand { font-weight: 700; color: #58d5a9; }
.pill { font-size: 11.5px; padding: 2px 9px; border-radius: 20px;
  background: #1d2733; color: #8fa1b3; }
.pill.on { background: #17402f; color: #58d5a9; }
button { background: #17402f; color: #58d5a9; border: 1px solid #2e6e54;
  padding: 6px 12px; border-radius: 7px; cursor: pointer; font: inherit; }
button.red { background: #402226; border-color: #7d3a44; color: #ff8f9a; }
.spacer { flex: 1; }
#stage { flex: 1; display: flex; align-items: center; justify-content: center;
  overflow: hidden; padding: 10px; }
#stream { max-width: 100%; max-height: 100%; border-radius: 6px;
  border: 1px solid #1d2733; background: #0d1117; }
#wait { color: #667484; }
</style>
</head>
<body>
<header>
  <div class="brand">CMon <small>live screen</small></div>
  <span class="pill" id="state">connecting…</span>
  <span class="spacer"></span>
  <button id="start">Start share</button>
  <button id="stop" class="red">Stop share</button>
</header>
<div id="stage">
  <img id="stream" alt="">
  <div id="wait">Waiting for the stream — if nothing appears, press
    <b>Start share</b> (or start it from the main dashboard).</div>
</div>
<script>
(function () {
  'use strict';
  var token = new URLSearchParams(location.search).get('token') || '';
  var qs = token ? ('?token=' + encodeURIComponent(token)) : '';
  var alive = false;
  function post(path) {
    return fetch(path + qs, {
      method: 'POST', headers: { 'X-Gui-Token': token },
      body: '{}'
    }).then(function (r) { return r.json(); })
      .catch(function () { return {}; });
  }
  function setState(text, on) {
    var pill = document.getElementById('state');
    pill.textContent = text;
    pill.className = 'pill' + (on ? ' on' : '');
  }
  function listen() {
    var img = document.getElementById('stream');
    img.src = '/api/screen/stream' + qs;
    img.onload = function () { alive = true; setState('live', true); };
    img.onerror = function () {
      alive = false;
      setState('not streaming', false);
      setTimeout(listen, 2500);
    };
  }
  document.getElementById('start').addEventListener('click', function () {
    post('/api/screen/start').then(function (r) {
      // A share that is already running is not an error for this page: just
      // re-attach to the live stream (the button also recovers a share the
      // terminal 'screenshare' command started).
      if (r && r.ok) setState('starting…', false);
      else setState((r && r.error) || 'could not start', false);
      setTimeout(listen, 800);
    });
  });
  document.getElementById('stop').addEventListener('click', function () {
    post('/api/screen/stop').then(function () { setState('stopping…', false); });
  });
  setState('connecting…', false);
  listen();
})();
</script>
</body>
</html>
"""



def start_gui_dashboard(host=None, port=None, token=None):
    """Bring up the browser dashboard.  It never blocks the controller: any
    failure here is reported and the controller keeps running normally."""
    global GUI_STATE
    GUI_SETTINGS['host'] = host or GUI_SETTINGS['host'] or '127.0.0.1'
    try:
        GUI_SETTINGS['port'] = int(port or GUI_SETTINGS['port'] or 8080)
    except (TypeError, ValueError):
        GUI_SETTINGS['port'] = 8080
    GUI_SETTINGS['token'] = str(token or '')
    GUI_STATE = GuiDashboard()
    # The browser console's prompt thread: runs dashboard commands the
    # moment they arrive, even while the terminal prompt waits for a key.
    threading.Thread(target=_gui_command_dispatcher, name='gui-dispatcher',
                     daemon=True).start()
    try:
        sys.stdout = _GuiTee(sys.stdout, GUI_STATE)
    except Exception:
        pass                            # the terminal must never depend on the GUI

    def run():
        candidate = GUI_SETTINGS['port']
        server = None
        for _attempt in range(20):
            try:
                server = _GuiServer((GUI_SETTINGS['host'], candidate),
                                    _GuiRequestHandler)
                break
            except OSError:
                candidate += 1
        if server is None:
            print('[!] Web GUI: no free port in {}-{}; the dashboard stays '
                  'off and the terminal works as usual.'.format(
                      GUI_SETTINGS['port'], candidate))
            return
        GUI_SETTINGS['port'] = candidate
        shown_host = 'localhost' if GUI_SETTINGS['host'] in ('127.0.0.1',
                                                             '0.0.0.0',
                                                             '::') \
            else GUI_SETTINGS['host']
        print('[+] Web GUI ready:  http://{}:{}   (open it in any browser; '
              'the terminal keeps working here)'.format(shown_host, candidate))
        if GUI_SETTINGS['host'] not in ('127.0.0.1', 'localhost', '::1'):
            print('[!] Web GUI is bound to {} - everyone who can reach '
                  'that address can see this dashboard{}.'.format(
                    GUI_SETTINGS['host'],
                    ' (token required)' if GUI_SETTINGS['token'] else
                    ' and drive the sessions (no token set: --gui-token)'))
        try:
            server.serve_forever(poll_interval=0.5)
        except Exception:
            pass
        print('[!] Web GUI stopped.')

    threading.Thread(target=run, name='gui-dashboard', daemon=True).start()
    if (os.environ.get('CMON_GUI_OPEN') == '1'
            or ((sys.platform == 'darwin' or os.name == 'nt')
                and sys.stdout.isatty())):
        try:
            import webbrowser
            url = 'http://{}:{}'.format(
                'localhost' if GUI_SETTINGS['host'] in ('127.0.0.1', '0.0.0.0',
                                                        '::')
                else GUI_SETTINGS['host'], GUI_SETTINGS['port'])
            threading.Timer(1.0, lambda: webbrowser.open(url)).start()
        except Exception:
            pass


def repl():
    """The prompt. It survives sessions coming and going; with no client it
    waits, watching stdin so 'exit' works and typed commands are queued."""
    waiting_printed = True              # main() printed the first one
    help_done = False
    while True:
        link = _active_link()
        if link is None:
            if not waiting_printed:
                print("[+] Waiting for a client to connect...")
            waiting_printed = True
            link, leave = _wait_for_session()
            if leave:
                print("[+] Leaving the controller - every client keeps running "
                      "and reconnects when this controller is back.")
                return True
            _print_help()
            help_done = True
        elif not help_done:
            # a client connected before this loop got going
            _print_help()
            help_done = True
        waiting_printed = False         # a session is served: announce next idle
        if serve(link):
            return True


def _ipv4_interfaces():
    """name -> IPv4 address for the local interfaces (POSIX only, {} on
    Windows); interfaces that are down are left out."""
    if os.name == 'nt':
        return {}
    try:
        import fcntl
    except ImportError:
        return {}
    result = {}
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for _index, name in socket.if_nameindex():
            try:
                with open('/sys/class/net/{}/operstate'.format(name)) as f:
                    if f.read().strip() == 'down':
                        continue        # e.g. a dormant docker0
            except OSError:
                pass                    # no sysfs (macOS): keep it
            try:
                data = fcntl.ioctl(probe.fileno(), 0x8915,     # SIOCGIFADDR
                                   struct.pack('256s', name[:15].encode('ascii')))
                result[name] = socket.inet_ntoa(data[20:24])
            except OSError:
                continue
    except OSError:
        pass
    finally:
        probe.close()
    return result


def local_ipv4_addresses():
    """The machine's non-loopback IPv4 addresses; the routed one comes first
    (that is the address a client on the LAN should use)."""
    addrs = []

    def add(ip):
        if ip and not ip.startswith('127.') and ip not in addrs:
            addrs.append(ip)

    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # No packet is sent: the kernel only picks the outgoing source address.
        probe.connect(('8.8.8.8', 53))
        add(probe.getsockname()[0])
    except OSError:
        pass
    finally:
        probe.close()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            add(info[4][0])
    except OSError:
        pass
    return addrs


def _local_distro_id():
    """This machine's distro ID ('' when unknown, e.g. Windows/macOS)."""
    try:
        with open('/etc/os-release') as f:
            for line in f:
                if line.startswith('ID='):
                    return line.split('=', 1)[1].strip().strip('"').lower()
    except OSError:
        pass
    return ''


def _print_connect_hint(port):
    """Print the exact address another machine (or a VM) should connect to.

    Most 'it does not connect' reports are a wrong address or VM networking:
    a NAT guest reaches the host, but the host needs a NAT port-forward (or
    Bridged/Host-only) to reach the guest."""
    names = _ipv4_interfaces()
    addrs = local_ipv4_addresses()
    if names:
        # Only addresses of interfaces that are actually up (skips docker0...).
        addrs = [ip for ip in addrs if ip in names.values()]
    if not addrs:
        print("[i] No LAN address found - check 'ip addr' (Linux) / 'ipconfig' "
              "(Windows) before connecting from another machine.")
        return
    by_ip = {addr: name for name, addr in names.items()}
    print("[+] Start the client on the other machine (or VM) with one of these:")
    for ip in addrs:
        name = by_ip.get(ip)
        note = '   ({})'.format(name) if name else ''
        print("        python client.py {} {}{}".format(ip, port, note))
    print("[i] All of these are equivalent and auto-detected:")
    print("        python client.py tcp://{}:{}".format(addrs[0], port))
    print("        python client.py http://{}:{}".format(addrs[0], port))
    print("        python client.py https://{}:{}".format(addrs[0], port))
    print("[i] For a public link, start a tunnel to this port and give the client")
    print("    the URL/host:port the tunnel prints.  Examples:")
    print("        ssh -p 443 -R0:localhost:{} free.pinggy.io".format(port))
    print("        python client.py https://<name>.run.pinggy-free.link")
    print("        ssh -p 443 -R0:localhost:{} tcp@free.pinggy.io".format(port))
    print("        python client.py tcp://<host>:<port>   # Pinggy raw TCP URL")
    print("        ngrok http {}".format(port))
    print("        python client.py https://<name>.ngrok-free.app")
    print("        ngrok tcp {}".format(port))
    print("[i] Pinggy free HTTP URLs expire after 60 minutes.  Restart the")
    print("    tunnel and give the client the new URL; the controller stays up.")
    print("    Open WebSockets pass through both Pinggy and ngrok.")
    print("[i] VMware/VirtualBox: a NAT guest reaches this machine on the NAT")
    print("    address above; for THIS machine to reach a NAT guest, add a port")
    print("    forward (Virtual Network Editor) or use Bridged/Host-only mode.")
    print("[i] Still failing? This machine's firewall must allow TCP {} inbound:".format(port))
    distro = _local_distro_id()
    if os.name == 'nt':
        print("    Windows: allow python.exe on private networks when Defender asks.")
    elif sys.platform == 'darwin':
        print("    macOS: allow incoming connections when the firewall asks.")
    elif (os.environ.get('PREFIX') or '').startswith('/data/data/com.termux'):
        print("    Termux: allow Nearby devices (Android 17+), or LAN is blocked.")
    elif distro == 'omarchy':
        print("    Omarchy enables ufw (deny incoming):  sudo ufw allow {}/tcp".format(port))
    elif distro in ('ubuntu', 'debian', 'kali', 'linuxmint', 'lmde', 'pop',
                    'zorin', 'elementary', 'raspbian', 'devuan'):
        print("    Ubuntu/Debian: only if ufw is enabled (it is off by default):")
        print("    sudo ufw allow {}/tcp".format(port))
    elif distro in ('fedora', 'nobara'):
        print("    Fedora Workstation allows ports >= 1025; Fedora Server does not.")
        print("    If firewalld is blocking it:")
        print("    sudo firewall-cmd --permanent --add-port={}/tcp && "
              "sudo firewall-cmd --reload".format(port))
    elif distro in ('rhel', 'centos', 'rocky', 'almalinux', 'ol'):
        print("    RHEL Server: firewalld is ON and blocks this port by default:")
        print("    sudo firewall-cmd --permanent --add-port={}/tcp && "
              "sudo firewall-cmd --reload".format(port))
    elif distro in ('arch', 'manjaro', 'endeavouros', 'garuda', 'cachyos', 'artix'):
        print("    Arch: no firewall by default; with ufw:  sudo ufw allow {}/tcp".format(port))
    else:
        print("    Linux: open TCP {} in ufw/firewalld.".format(port))


def _ensure_sigint_default():
    """Ctrl+C (and the browser GUI's 'exit') must raise KeyboardInterrupt.

Started as a shell background job, via nohup or from some launchers, the
process inherits SIGINT as 'ignored' - and Python then never installs its
KeyboardInterrupt handler, so Ctrl+C and the GUI exit silently do nothing.
Restoring the standard handler keeps the normal, clean leave path."""
    try:
        if signal.getsignal(signal.SIGINT) in (signal.SIG_IGN, None):
            signal.signal(signal.SIGINT, signal.default_int_handler)
    except (AttributeError, OSError, ValueError, RuntimeError):
        pass


def main():
    _harden_console()
    _ensure_sigint_default()
    if CONNECTION_TYPE not in VALID_CONNECTION_TYPES:
        print("[!] Unknown connection_type {!r}. Use auto, tcp, http or https."
              .format(CONNECTION_TYPE))
        return
    # Web dashboard (browser view of this controller).  Off only with
    # --no-gui; everything else stays exactly as it has always been.
    gui_enabled = '--no-gui' not in sys.argv[1:]

    def _gui_flag(name, cast=None):
        args = sys.argv[1:]
        if name in args:
            index = args.index(name)
            if index + 1 < len(args):
                value = args[index + 1]
                try:
                    return value if cast is None else cast(value)
                except (TypeError, ValueError):
                    print("[!] {} needs a valid value; using the default."
                          .format(name))
        return None

    if gui_enabled:
        start_gui_dashboard(
            host=_gui_flag('--gui-host', str),
            port=_gui_flag('--gui-port', int),
            token=_gui_flag('--gui-token', str))

    if sys.platform == 'ios':
        try:
            import termios  # noqa: F401
        except ImportError:
            print("[-] Stock iOS/iPadOS cannot run controller.py: Python apps there")
            print("    have no real terminal (no termios/readline) and are suspended")
            print("    in the background.")
            print("    Run the controller on a Mac/Linux/Windows machine and connect")
            print("    from your iPhone/iPad with an SSH app (Termius, Blink, ...).")
            print("    To watch a live screen in Safari, start it with --viewer-lan")
            print("    and open the printed LAN URL.")
            return

    tls_context = None
    tls_cert = tls_key = None
    try:
        tls_context, tls_cert, tls_key = _server_tls_context()
        print("[+] Direct-TLS certificate: {}".format(tls_cert))
    except OSError as e:
        # Plain TCP and plain HTTP remain fully usable.  A public tunnel
        # terminates TLS at its edge, so it does not need a local certificate
        # at all.
        print("[i] Direct TLS is unavailable on this machine: {}".format(e))
        print("    TCP and HTTP still work, and Pinggy/ngrok HTTPS URLs still work")
        print("    because those services terminate TLS at their edge.")
    if tls_context is not None:
        print("[i] TLS 1.2/1.3 are negotiated dynamically.  The tunnel inside")
        print("    TLS is HTTP/1.1 (the Python standard library has no HTTP/2).")
        print("[i] A client on a private LAN may accept this self-signed cert.")
        print("    Public tunnel certificates are verified normally.  For a")
        print("    verified direct-LAN certificate set CONTROLLER_TLS_VERIFY=1")
        print("    and CONTROLLER_TLS_CA to a CA bundle in the client environment.")

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    # Allow rebinding even when a previous connection is stuck in TIME-WAIT,
    # otherwise restarting quickly fails with "[Errno 98] Address already in use"
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        server_socket.bind((HOST, PORT))
    except OSError as e:
        print("[!] Could not bind port {}: {}".format(PORT, e))
        print("[!] Another controller is probably still running on this machine.")
        print("[!] Find it with:  pgrep -af controller.py")
        print("[!] Stop it with:  kill <PID>")
        return

    # A deeper backlog absorbs a burst of reconnecting clients (for example
    # every client at once after a network blip) without the kernel dropping
    # SYNs, which the clients would then have to retry with a delay.
    server_socket.listen(128)
    print("[+] Controller v20 listening on port {} ({})".format(
        PORT, _http_connection_name()))
    print("[i] One port now accepts everything automatically: raw TCP, direct TLS,")
    print("    HTTP/1.0, HTTP/1.1, HTTPS, WebSocket, Pinggy and ngrok traffic.")
    print("[i] Start the client with any form it understands:  IP, host:port,")
    print("    tcp://host:port, http://..., https://..., or a full tunnel URL.")
    print("[i] No matching connection_type is required.  'auto' is recommended;")
    print("    tcp/http/https are only preferences shown by the client.")
    if tls_context is None:
        print("[i] Direct https://host:port is disabled until a certificate is ready;")
        print("    HTTPS tunnel URLs are unaffected.")
    _print_connect_hint(PORT)
    print("[i] Type 'show options' at any prompt for the full command cheat sheet.")
    if (os.environ.get('PREFIX') or '').startswith('/data/data/com.termux'):
        print("[i] Termux: Android 17+ needs the Nearby devices permission for LAN;")
        print("    disable battery optimization/phantom trimming to stay reachable.")
    if VIEWER_LAN:
        print("[i] --viewer-lan: live shares will be reachable on this LAN (Safari on")
        print("    iPhone/iPad); anyone on the network can watch while sharing.")

    # Ctrl+Z normally suspends the process. While an operation runs on the
    # client it must instead act as "stop that", so SIGTSTP is caught here.
    # The self-pipes make that - and every finished operation - take effect
    # immediately instead of on the next poll tick.
    old_tstp = None
    if os.name != 'nt':
        try:
            old_tstp = signal.signal(signal.SIGTSTP, _handle_tstp)
        except (AttributeError, ValueError, OSError):
            old_tstp = None
    _setup_wakeup()
    _setup_op_pipe()

    try:
        print("[+] Waiting for a client to connect...")
        acceptor = threading.Thread(target=_accept_loop,
                                    args=(server_socket, tls_context),
                                    name='session-acceptor')
        acceptor.daemon = True
        acceptor.start()
        repl()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
    finally:
        _shutdown_sessions()
        while True:
            try:
                stale = SHELL_CHANNELS.get_nowait()
            except queue.Empty:
                break
            try:
                stale[0].close()
            except (OSError, IndexError):
                pass
        if WAKEUP_W is not None:
            try:
                signal.set_wakeup_fd(-1)
            except (AttributeError, ValueError, OSError):
                pass
        if old_tstp is not None:
            try:
                signal.signal(signal.SIGTSTP, old_tstp)
            except (AttributeError, ValueError, OSError):
                pass
        for fd in (WAKEUP_R, WAKEUP_W, OP_R, OP_W):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        try:
            server_socket.shutdown(socket.SHUT_RDWR)   # wake the accept thread
        except OSError:
            pass
        server_socket.close()
        print("[+] Controller closed.")


# Applied at import too, so even the first client-supplied string is safe
# (main() calls it again; this also covers tests and embedders).
_harden_console()


if __name__ == "__main__":
    main()
