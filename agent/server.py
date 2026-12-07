#!/usr/bin/env python3
"""Workspace agent, Phase 0 prototype.

- Streams the virtual desktop (Xvfb) to the browser as low-latency H.264, over WebRTC/UDP
  when the network allows it, otherwise over the WebSocket (TCP).
- Injects mouse and keyboard input with XTest.
- "Send to my workspace": file uploads and server-side link downloads land in ~/Inbox,
  with a job receipt that survives the phone disconnecting.
"""
import asyncio
import collections
import ctypes
import ipaddress
import json
import os
import secrets
import shutil
import struct
import threading
import time
import uuid
import zlib
from pathlib import Path
from urllib.parse import quote, unquote, urljoin, urlparse

import gi

gi.require_version("Gst", "1.0")
gi.require_version("GstVideo", "1.0")
gi.require_version("GstWebRTC", "1.0")
gi.require_version("GstSdp", "1.0")
from gi.repository import Gst, GstSdp, GstVideo, GstWebRTC  # noqa: E402

from aiohttp import ClientSession, ClientTimeout, WSMsgType, web  # noqa: E402
from Xlib import X, XK  # noqa: E402
from Xlib import display as xdisplay  # noqa: E402
from Xlib.ext import damage as xdamage  # noqa: E402
from Xlib.ext import xtest  # noqa: E402

DISPLAY = os.environ.get("DISPLAY", ":1")
WIDTH = int(os.environ.get("WIDTH", "1280"))
HEIGHT = int(os.environ.get("HEIGHT", "720"))
# CAPTURE=event (default): grab the screen only when X reports something was drawn, so a
#   still screen costs ~0% CPU. CAPTURE=poll: grab FPS times a second (old behaviour).
CAPTURE = os.environ.get("CAPTURE", "event")
# After the first change, wait SETTLE_MS so the app can finish drawing (letter + cursor):
# fewer, complete frames for a few ms of delay.
SETTLE_MS = float(os.environ.get("SETTLE_MS", "4"))
# On a still screen, re-send the last frame every KEEPALIVE_S seconds (browsers declare a
# stream frozen after ~3 s and then drop the next frame while waiting for a keyframe).
KEEPALIVE_S = float(os.environ.get("KEEPALIVE_S", "1.5"))
# Motion is encoded at a quality the bitrate allows, so the last frame of a scroll or an
# animation is often blurry, and a still screen kept it until the next keep-alive. After the
# screen stops changing, re-encode the same picture SHARPEN_COUNT times, SHARPEN_S apart:
# an unchanged frame lets the encoder spend its bits on detail, so text turns crisp quickly.
SHARPEN_COUNT = int(os.environ.get("SHARPEN_COUNT", "2"))
SHARPEN_S = float(os.environ.get("SHARPEN_S", "0.15"))
FPS = int(os.environ.get("FPS", "240"))           # poll mode only
# Continuous motion (scrolling, video) is encoded at most ENCODE_FPS times a second. The
# first frame answering a click/key is never held back. 24 keeps motion smooth enough and
# costs ~20% less CPU than 30.
ENCODE_FPS = int(os.environ.get("ENCODE_FPS", "24"))
# Small changes nobody caused (a loading spinner, a blinking ad, a clock) are sent at most
# IDLE_FPS times a second: each frame costs a full-screen grab, convert and encode, and a
# 36x36 spinner at 20 fps cost ~12% of a core. Big changes (a video, an app scrolling by
# itself) and anything within ACTIVE_S of the user's last input keep ENCODE_FPS.
IDLE_FPS = float(os.environ.get("IDLE_FPS", "6"))
ACTIVE_S = float(os.environ.get("ACTIVE_S", "1.0"))
SMALL_CHANGE = float(os.environ.get("SMALL_CHANGE", "0.03"))  # share of the screen
PATCHES = os.environ.get("PATCHES", "1") == "1"
# Small changes (< PATCH_MAX_AREA of screen, <= PATCH_MAX_RECTS rects, after PATCH_QUIET_S
# without big motion) are sent as lossless zlib patches instead of a full video frame.
PATCH_MAX_AREA = float(os.environ.get("PATCH_MAX_AREA", "0.04"))
PATCH_MAX_RECTS = int(os.environ.get("PATCH_MAX_RECTS", "24"))
PATCH_MAX_BYTES = int(os.environ.get("PATCH_MAX_BYTES", str(96 * 1024)))
PATCH_QUIET_S = float(os.environ.get("PATCH_QUIET_S", "0.3"))
DEBUG = os.environ.get("DEBUG") == "1"
# XDamage: copy only the screen areas X reports as changed, instead of the full frame.
USE_DAMAGE = os.environ.get("USE_DAMAGE", "1") == "1"
# 1 thread: 2 threads convert 1.5 ms faster but use more total CPU (thread handoffs).
CONVERT_THREADS = int(os.environ.get("CONVERT_THREADS", "1"))
# Keep 1: sliced multi-thread encoding made Chrome's WebCodecs decoder fail on the frames.
ENCODE_THREADS = int(os.environ.get("ENCODE_THREADS", "1"))
BITRATE_KBPS = int(os.environ.get("BITRATE_KBPS", "3000"))
# WebRTC (UDP): the container publishes these UDP ports 1:1, and the server's public
# addresses are announced to the browser in place of the container's private one.
RTC_PORT_MIN = int(os.environ.get("RTC_PORT_MIN", "40000"))
RTC_PORT_MAX = int(os.environ.get("RTC_PORT_MAX", "40019"))
PUBLIC_IPS = [ip for ip in os.environ.get("PUBLIC_IPS", "").split(",") if ip]
PORT = int(os.environ.get("PORT", "8090"))
TOKEN = os.environ.get("TOKEN") or secrets.token_urlsafe(24)
INBOX = Path(os.environ.get("INBOX", str(Path.home() / "Inbox")))
MAX_FILE = int(os.environ.get("MAX_FILE_MB", "2048")) * 1024 * 1024
MIN_FREE = int(os.environ.get("MIN_FREE_MB", "3072")) * 1024 * 1024
STATIC = Path(__file__).resolve().parent / "static"
COOKIE = "ws_token"

# Video packet header: type (1 = video), flags (bit 0 = keyframe), server send time in ms,
# the input sequence number whose result this frame shows (0 = none), the server's own
# capture-to-send time in ms, and covers (newest patch id already included in this frame).
HEADER = struct.Struct("!BBdIHI")
# Patch packet header: type (2 = patch), patch id (uint32), capture time in ms (float64),
# input sequence number (0 = none), server input-to-send time in ms, and rect count.
PATCH_HEADER = struct.Struct("!BIdIHH")
# Per-rect header: x, y, w, h (uint16) and compressed byte length (uint32).
PATCH_RECT = struct.Struct("!HHHHI")


# --------------------------------------------------------------------------- video

_gobject = ctypes.CDLL("libgobject-2.0.so.0")
_gobject.g_object_unref.argtypes = [ctypes.c_void_p]
ctypes.pythonapi.PyCapsule_GetPointer.restype = ctypes.c_void_p
ctypes.pythonapi.PyCapsule_GetPointer.argtypes = [ctypes.py_object, ctypes.c_char_p]


def set_ice_port_range(webrtcbin, low, high):
    """Limit WebRTC to the UDP ports the container publishes.

    Done through the C API on purpose: reading webrtcbin's "ice-agent" property from Python
    (PyGObject + GStreamer 1.22) drops a reference it does not own and destroys the agent.
    """
    element = ctypes.pythonapi.PyCapsule_GetPointer(webrtcbin.__gpointer__, None)
    agent = ctypes.c_void_p()
    get = _gobject.g_object_get
    get.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    get(element, b"ice-agent", ctypes.byref(agent), None)
    if not agent.value:
        raise RuntimeError("webrtcbin has no ICE agent")
    put = _gobject.g_object_set
    put.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint, ctypes.c_void_p]
    put(agent, b"min-rtp-port", low, None)
    put(agent, b"max-rtp-port", high, None)
    _gobject.g_object_unref(agent)  # g_object_get gave us a reference


class DamageWatcher(threading.Thread):
    """Listens for X's own "something was drawn" notifications (XDamage), so the capture
    probe knows instantly whether the screen changed, without hashing whole frames, and
    knows exactly when the app finished drawing."""

    def __init__(self):
        super().__init__(daemon=True, name="xdamage")
        self.display = xdisplay.Display(DISPLAY)
        self.display.damage_query_version()
        # One event per drawn rectangle: no re-arming needed.
        self.damage = self.display.screen().root.damage_create(xdamage.DamageReportRawRectangles)
        self.display.sync()
        self.count = 0      # number of change notifications so far
        self.last = 0.0     # time.monotonic() of the latest one
        self.area = 0       # pixels drawn since the grabber last reset it (overlaps counted twice)
        self._rects = []    # (x, y, w, h) drawn since the grabber last drained it
        self._overflow = False
        self._lock = threading.Lock()
        self.on_damage = None  # called on every change (wakes the screen grabber)

    def drain(self):
        """Return (rects, area, last, overflow) since the last drain and reset them."""
        with self._lock:
            rects = self._rects
            area = self.area
            last = self.last
            overflow = self._overflow
            self._rects = []
            self.area = 0
            self._overflow = False
        return rects, area, last, overflow

    def run(self):
        while True:
            event = self.display.next_event()
            # Compare by name: python-xlib registers its own event class for the extension,
            # which is not the xdamage.DamageNotify object, so isinstance() never matches.
            if type(event).__name__ == "DamageNotify":
                now = time.monotonic()
                area = event.area
                with self._lock:
                    self.last = now
                    self.count += 1
                    self.area += area.width * area.height
                    if not self._overflow and area.width > 0 and area.height > 0:
                        if len(self._rects) >= 512:
                            self._overflow = True
                            self._rects.clear()
                        else:
                            self._rects.append((area.x, area.y, area.width, area.height))
                if self.on_damage is not None:
                    self.on_damage()


def merge_rects(raw_rects, width, height, pad=2):
    """Pad damaged rectangles, clip to screen bounds, and merge overlapping/adjacent ones."""
    boxes = []
    for x, y, w, h in raw_rects:
        if w <= 0 or h <= 0:
            continue
        x0 = max(0, x - pad)
        y0 = max(0, y - pad)
        x1 = min(width, x + w + pad)
        y1 = min(height, y + h + pad)
        if x1 > x0 and y1 > y0:
            boxes.append([x0, y0, x1, y1])
    merged = True
    while merged:
        merged = False
        out = []
        for box in boxes:
            for existing in out:
                if (box[0] <= existing[2] and existing[0] <= box[2]
                        and box[1] <= existing[3] and existing[1] <= box[3]):
                    existing[0] = min(existing[0], box[0])
                    existing[1] = min(existing[1], box[1])
                    existing[2] = max(existing[2], box[2])
                    existing[3] = max(existing[3], box[3])
                    merged = True
                    break
            else:
                out.append(box)
        boxes = out
    return [(x0, y0, x1 - x0, y1 - y0) for x0, y0, x1, y1 in boxes]


def _pack_patch(patch_id, capture_ms, seq, server_ms, rects):
    parts = [PATCH_HEADER.pack(2, patch_id, capture_ms, seq, server_ms, len(rects))]
    for x, y, w, h, comp in rects:
        parts.append(PATCH_RECT.pack(x, y, w, h, len(comp)))
        parts.append(comp)
    return b"".join(parts)


class _XImage(ctypes.Structure):
    # Leading fields of Xlib's XImage; we only read the data pointer and line size.
    _fields_ = [("width", ctypes.c_int), ("height", ctypes.c_int), ("xoffset", ctypes.c_int),
                ("format", ctypes.c_int), ("data", ctypes.c_void_p), ("byte_order", ctypes.c_int),
                ("bitmap_unit", ctypes.c_int), ("bitmap_bit_order", ctypes.c_int),
                ("bitmap_pad", ctypes.c_int), ("depth", ctypes.c_int),
                ("bytes_per_line", ctypes.c_int), ("bits_per_pixel", ctypes.c_int)]


class _ShmSegmentInfo(ctypes.Structure):
    _fields_ = [("shmseg", ctypes.c_ulong), ("shmid", ctypes.c_int),
                ("shmaddr", ctypes.c_void_p), ("readOnly", ctypes.c_int)]


_X_ERROR_HANDLER_TYPE = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)


@_X_ERROR_HANDLER_TYPE
def _x_error_handler(display, event):
    # Xlib's default handler prints the error and EXITS the whole process. Log instead: a
    # failed grab costs one frame, never the session.
    print("video: X error during grab (ignored)", flush=True)
    return 0


class ShmGrabber:
    """Grabs the whole screen on demand through X's shared-memory extension (MIT-SHM):
    one X request, the pixels land in memory we share with the X server."""

    def __init__(self):
        x11 = self.x11 = ctypes.CDLL("libX11.so.6")
        x11.XSetErrorHandler.argtypes = [_X_ERROR_HANDLER_TYPE]
        x11.XSetErrorHandler.restype = ctypes.c_void_p
        x11.XSetErrorHandler(_x_error_handler)
        xext = self.xext = ctypes.CDLL("libXext.so.6")
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        x11.XOpenDisplay.restype = ctypes.c_void_p
        x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
        for name, restype in (("XDefaultScreen", ctypes.c_int), ("XDefaultDepth", ctypes.c_int)):
            getattr(x11, name).restype = restype
        x11.XDefaultScreen.argtypes = [ctypes.c_void_p]
        x11.XDefaultDepth.argtypes = [ctypes.c_void_p, ctypes.c_int]
        x11.XRootWindow.restype = ctypes.c_ulong
        x11.XRootWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
        x11.XDefaultVisual.restype = ctypes.c_void_p
        x11.XDefaultVisual.argtypes = [ctypes.c_void_p, ctypes.c_int]
        x11.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
        xext.XShmQueryExtension.argtypes = [ctypes.c_void_p]
        xext.XShmCreateImage.restype = ctypes.POINTER(_XImage)
        xext.XShmCreateImage.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint,
                                         ctypes.c_int, ctypes.c_char_p,
                                         ctypes.POINTER(_ShmSegmentInfo), ctypes.c_uint,
                                         ctypes.c_uint]
        xext.XShmAttach.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ShmSegmentInfo)]
        xext.XShmGetImage.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(_XImage),
                                      ctypes.c_int, ctypes.c_int, ctypes.c_ulong]
        libc.shmget.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.c_int]
        libc.shmat.restype = ctypes.c_void_p
        libc.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
        libc.shmctl.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
        libc.shmdt.argtypes = [ctypes.c_void_p]
        xext.XShmDetach.argtypes = [ctypes.c_void_p, ctypes.POINTER(_ShmSegmentInfo)]
        x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
        self.libc = libc

        self.dpy = x11.XOpenDisplay(DISPLAY.encode())
        if not self.dpy or not xext.XShmQueryExtension(self.dpy):
            raise RuntimeError("X display or MIT-SHM unavailable")
        screen = x11.XDefaultScreen(self.dpy)
        self.root = x11.XRootWindow(self.dpy, screen)
        self.info = _ShmSegmentInfo()
        self.image = xext.XShmCreateImage(self.dpy, x11.XDefaultVisual(self.dpy, screen),
                                          x11.XDefaultDepth(self.dpy, screen), 2,  # ZPixmap
                                          None, ctypes.byref(self.info), WIDTH, HEIGHT)
        if not self.image or self.image.contents.bits_per_pixel != 32:
            raise RuntimeError("unexpected screen pixel format")
        self.stride = self.image.contents.bytes_per_line
        self.size = self.stride * HEIGHT
        shmid = libc.shmget(0, self.size, 0o1000 | 0o600)  # IPC_PRIVATE, IPC_CREAT | rw
        address = libc.shmat(shmid, None, 0)
        if shmid < 0 or address in (None, ctypes.c_void_p(-1).value):
            raise RuntimeError("shared memory unavailable")
        self.info.shmid, self.info.shmaddr, self.info.readOnly = shmid, address, 0
        self.image.contents.data = address
        if not xext.XShmAttach(self.dpy, ctypes.byref(self.info)):
            raise RuntimeError("XShmAttach failed")
        x11.XSync(self.dpy, 0)
        libc.shmctl(shmid, 0, None)  # IPC_RMID: freed automatically when we exit
        self._shm_array = (ctypes.c_ubyte * self.size).from_address(address)
        self.view = memoryview(self._shm_array)

    def grab_to_shm(self):
        """Copies the current screen into the shared-memory segment."""
        self.xext.XShmGetImage(self.dpy, self.root, self.image, 0, 0, 0xFFFFFFFF)

    def read_full(self):
        """Returns the shared-memory segment as BGRx bytes (a copy)."""
        return ctypes.string_at(self.info.shmaddr, self.size)

    def grab(self):
        """Returns the current screen as BGRx bytes (a copy)."""
        self.grab_to_shm()
        return self.read_full()

    def close(self):
        """Release the shared memory and the X connection (after a resolution change)."""
        self.view.release()
        self._shm_array = None
        self.xext.XShmDetach(self.dpy, ctypes.byref(self.info))
        self.x11.XCloseDisplay(self.dpy)
        self.libc.shmdt(self.info.shmaddr)


def set_screen_mode(width, height, dpi):
    """Switch the virtual screen to width x height and set the text scaling (DPI).
    Runs xrandr against Xorg's dummy driver; returns True on success."""
    env = dict(os.environ, DISPLAY=DISPLAY)
    name = f"{width}x{height}"
    import subprocess  # local: only used here
    run = lambda *args: subprocess.run(args, env=env, capture_output=True, text=True)  # noqa: E731
    run("xrandr", "--newmode", name, "60", *[str(width)] * 4, *[str(height)] * 4)  # may exist
    run("xrandr", "--addmode", "DUMMY0", name)                                         # may exist
    result = run("xrandr", "--output", "DUMMY0", "--mode", name)
    if result.returncode != 0:
        print(f"screen: could not switch to {name}: {result.stderr.strip()}", flush=True)
        return False
    # Text size: Xfce passes this to running GTK apps live; xrdb covers new X apps (xterm).
    if run("xfconf-query", "-c", "xsettings", "-p", "/Xft/DPI", "-s", str(dpi)).returncode != 0:
        run("xfconf-query", "-c", "xsettings", "-p", "/Xft/DPI", "-n", "-t", "int", "-s", str(dpi))
    subprocess.run(["xrdb", "-merge"], input=f"Xft.dpi: {dpi}\n", env=env, text=True,
                   capture_output=True)
    print(f"screen: {name} at {dpi} dpi", flush=True)
    return True


class Video:
    """Capture -> encode pipeline. Runs only while someone is watching (zero CPU when idle)."""

    def __init__(self, loop):
        self.loop = loop
        self.viewers = set()
        self.pipeline = None
        self.encoder = None
        self.last_keyframe_request = 0.0
        self.last_digest = None
        self.last_passed = 0.0
        self.force_next = True
        self.last_input = 0.0      # when the user last did anything
        self.last_change = 0.0     # when the screen last changed
        self.last_check = 0.0      # when we last compared a captured frame
        self.waiting_seq = 0       # input whose on-screen result we have not sent yet
        self.waiting_since = 0.0
        self.frame_meta = collections.deque(maxlen=64)  # (input seq, timing start, capture time)
        self.mode = None           # "ws" or "rtc"
        self.webrtc = None
        self.rtc_ws = None         # the WebSocket that signals for the WebRTC session
        self.last_rtp_ts = None
        self.channel = None        # WebRTC data channel carrying input over UDP
        self.channel_handlers = {}  # WebSocket -> function(text, t) for its data-channel input
        # Stage timing (time.monotonic seconds) for the latency breakdown in the browser.
        self.input_times = collections.OrderedDict()  # input seq -> {recv, handle, injected}
        self.current_frame = None  # meta of the frame flowing through the pipeline right now
        self.rtp_meta = {}         # RTP timestamp -> frame meta, until its last packet is sent
        self.net_probe = False     # probe on webrtcbin's network sink attached?
        self.damage = None         # DamageWatcher, if X supports it (else: hash frames)
        self.seen_damage = 0
        self.verify_next = False
        try:
            self.damage = DamageWatcher()
            self.damage.start()
            print("video: change detection via XDamage", flush=True)
        except Exception as error:  # noqa: BLE001 - fall back to hashing frames
            print(f"video: XDamage unavailable ({error!r}); hashing frames", flush=True)
        # Event-driven capture: a thread sleeps until X reports a change, then grabs once.
        self.grabber = None
        self.appsrc = None
        self.capture_lock = threading.Lock()  # guards appsrc + the frame records
        self.hidden = set()  # WebSockets whose page is hidden (tab in background, phone locked)
        self.urgent = threading.Event()  # input arrived: re-check a frame held back by the cap
        self.last_frame = None  # last grabbed picture, re-sent as keep-alive on a still screen
        self.sharpen_left = 0   # sharpening re-sends still due after the last change
        self.wake = threading.Event()
        self.capture_fifo = collections.deque(maxlen=64)  # meta, in order, for the convert probe
        self.patch_id = 0
        self.last_frame_covers = 0
        self.last_big_change = 0.0
        self.last_video_passed = 0.0
        self.all_patches_ok = False
        if CAPTURE == "event" and self.damage is not None:
            try:
                self.grabber = ShmGrabber()
                self.damage.on_damage = self._on_damage
                threading.Thread(target=self._capture_loop, daemon=True, name="grab").start()
                print("video: event-driven capture (grab only on change)", flush=True)
            except Exception as error:  # noqa: BLE001 - fall back to polling
                print(f"video: on-demand grab unavailable ({error!r}); polling", flush=True)
                self.grabber = None

    def mark(self, seq, **times):
        """Record stage times for an input (recv, handle, injected)."""
        if not seq:
            return
        self.input_times.setdefault(seq, {}).update(times)
        while len(self.input_times) > 128:
            self.input_times.popitem(last=False)

    def on_input(self, seq=0):
        """A click/key/scroll arrived: the next changed frame skips the encode-rate cap,
        so its result goes out as soon as the app repaints."""
        self.last_input = time.monotonic()
        if DEBUG:
            print(f"input: seq={seq}", flush=True)
        if seq:
            self.waiting_seq = seq
            self.waiting_since = self.last_input
        self.urgent.set()  # a frame held back by the idle cap is now due at full rate

    def on_activity(self):
        self.last_input = time.monotonic()
        self.urgent.set()

    def _on_damage(self):
        self.wake.set()
        if self.waiting_seq:
            self.urgent.set()  # this may be the repaint answering a click: don't hold it
        elif self.damage.area >= SMALL_CHANGE * WIDTH * HEIGHT:
            self.urgent.set()  # grew into a big change (video, scrolling): full rate

    @property
    def paused(self):
        """Send nothing while every viewer's page is hidden."""
        return bool(self.viewers) and all(v.ws in self.hidden for v in self.viewers)

    def set_hidden(self, ws, hidden):
        if hidden:
            self.hidden.add(ws)
        elif ws in self.hidden:
            self.hidden.discard(ws)
            print("video: resumed", flush=True)
            self.request_keyframe(force=True)  # a fresh picture right away

    def update_patch_capability(self):
        self.all_patches_ok = bool(self.viewers) and all(v.supports_patches for v in self.viewers)

    def add(self, viewer):
        self.viewers.add(viewer)
        self.update_patch_capability()
        if self.pipeline is None:
            self._start("ws")  # a fresh encoder always starts with a keyframe
        else:
            self.request_keyframe(force=True)

    def remove(self, viewer):
        self.viewers.discard(viewer)
        self.update_patch_capability()
        self.hidden.discard(viewer.ws)
        if self.rtc_ws is viewer.ws:
            self.rtc_stop()
        if not self.viewers:
            self._stop()

    # -- pipelines --------------------------------------------------------------
    # "ws":  frames go to an appsink and out over the WebSocket (TCP). Always works.
    # "rtc": frames are packetised as RTP and sent by webrtcbin over UDP. A lost packet
    #        costs one frame instead of stalling the whole connection like TCP does.

    def _start(self, mode):
        if self.grabber is not None:
            # A nominal frame rate is required: with framerate=0/1 (variable) the encoder
            # waits for the next frame to learn this one's duration, i.e. it held every
            # frame until the next screen change. Frames still only come on change.
            source = (
                "appsrc name=src is-live=true format=time do-timestamp=true max-bytes=0 "
                f"caps=video/x-raw,format=BGRx,width={WIDTH},height={HEIGHT},"
                f"framerate={ENCODE_FPS}/1 "
            )
        else:
            source = (
                f"ximagesrc name=src display-name={DISPLAY} "
                f"use-damage={'true' if USE_DAMAGE else 'false'} show-pointer=false "
                f"! video/x-raw,framerate={FPS}/1 "
            )
        capture = (
            source +
            f"! videoconvert name=conv n-threads={CONVERT_THREADS} ! video/x-raw,format=I420 "
            "! x264enc name=enc tune=zerolatency speed-preset=ultrafast bframes=0 "
            f"key-int-max={ENCODE_FPS * 30} bitrate={BITRATE_KBPS} vbv-buf-capacity=100 "
            f"threads={ENCODE_THREADS} {'sliced-threads=true ' if ENCODE_THREADS > 1 else ''}"
            "byte-stream=true "
            "! video/x-h264,profile=constrained-baseline,stream-format=byte-stream,alignment=au "
            "! h264parse config-interval=-1 "
        )
        if mode == "rtc":
            # alignment=au: each buffer is one whole frame. Without it the packetiser waits
            # for the next frame to learn where this one ended: invisible at a constant frame
            # rate, but with change-only capture it held frames until the next key press.
            sink = (
                "! video/x-h264,stream-format=byte-stream,alignment=au "
                "! rtph264pay name=pay config-interval=-1 aggregate-mode=zero-latency mtu=1200 "
                "! application/x-rtp,media=video,encoding-name=H264,payload=102,clock-rate=90000 "
                "! webrtcbin name=rtc bundle-policy=max-bundle latency=0"
            )
        else:
            sink = (
                "! video/x-h264,stream-format=byte-stream,alignment=au "
                "! appsink name=sink emit-signals=true max-buffers=1 drop=true sync=false"
            )
        self.mode = mode
        self.pipeline = Gst.parse_launch(capture + sink)
        self.encoder = self.pipeline.get_by_name("enc")
        if self.grabber is None:
            self.pipeline.get_by_name("src").get_static_pad("src").add_probe(
                Gst.PadProbeType.BUFFER, self._skip_unchanged)
        # The convert -> encode chain runs on one thread with no queues, so the frame meta
        # taken by the convert probe is the frame reaching the encode probe.
        self.pipeline.get_by_name("conv").get_static_pad("src").add_probe(
            Gst.PadProbeType.BUFFER, self._stamp, "converted")
        self.encoder.get_static_pad("src").add_probe(
            Gst.PadProbeType.BUFFER, self._stamp, "encoded")
        if self.grabber is not None:
            # A keyframe request (e.g. the browser's PLI after a hiccup) only produces a
            # keyframe when a frame is encoded, so grab one now instead of at the next change.
            self.encoder.get_static_pad("src").add_probe(
                Gst.PadProbeType.EVENT_UPSTREAM, self._on_upstream_event)
        self.force_next = True
        self.patch_id = 0
        self.last_frame_covers = 0
        self.last_frame = None
        self.sharpen_left = 0
        self.frame_meta.clear()
        self.capture_fifo.clear()
        self.rtp_meta.clear()
        self.net_probe = False
        if mode == "rtc":
            self._setup_webrtc()
        else:
            self.pipeline.get_by_name("sink").connect("new-sample", self._on_sample)
        self.pipeline.set_state(Gst.State.PLAYING)
        if self.grabber is not None:
            with self.capture_lock:
                self.frame_meta.clear()
                self.capture_fifo.clear()
                self.appsrc = self.pipeline.get_by_name("src")
            self.wake.set()  # first picture right away
        print(f"video: started ({'UDP/WebRTC' if mode == 'rtc' else 'TCP/WebSocket'})", flush=True)

    def switch_screen(self, width, height, dpi):
        """Change the X screen size and the grabber together, under the capture lock: a grab
        at the old size on the new, smaller screen is an X error (BadMatch). The encoder
        restarts itself on the new input size (new keyframe); WebRTC needs no renegotiation."""
        global WIDTH, HEIGHT
        if self.grabber is None:
            return False
        with self.capture_lock:
            if not set_screen_mode(width, height, dpi):
                return False
            if (width, height) == (WIDTH, HEIGHT):
                return True
            old = self.grabber
            WIDTH, HEIGHT = width, height
            self.grabber = ShmGrabber()
            old.close()
            self.last_frame = None
            self.patch_id = 0
            self.last_frame_covers = 0
            if self.damage is not None:
                self.damage.drain()
            if self.appsrc is not None:
                self.appsrc.set_property("caps", Gst.Caps.from_string(
                    f"video/x-raw,format=BGRx,width={width},height={height},"
                    f"framerate={ENCODE_FPS}/1"))
        self.request_keyframe(force=True)
        return True

    def _encode_patch_rects(self, rects):
        """Slice raw BGRx sub-rects from the SHM grab and compress each with zlib level 1.
        Returns None if total packet bytes would exceed PATCH_MAX_BYTES."""
        stride = self.grabber.stride
        mv = self.grabber.view
        encoded = []
        total_bytes = PATCH_HEADER.size
        for x, y, w, h in rects:
            row_bytes = w * 4
            buf = bytearray(h * row_bytes)
            x_off = x * 4
            for row in range(h):
                src_off = (y + row) * stride + x_off
                dst_off = row * row_bytes
                buf[dst_off:dst_off + row_bytes] = mv[src_off:src_off + row_bytes]
            comp = zlib.compress(buf, 1)
            total_bytes += PATCH_RECT.size + len(comp)
            if total_bytes > PATCH_MAX_BYTES:
                return None
            encoded.append((x, y, w, h, comp))
        return encoded

    def _capture_loop(self):
        """Sleeps until X reports a change, then grabs one frame (or lossless patches for
        small changes). A still screen therefore costs nothing. Continuous change is capped
        at ENCODE_FPS; the frame answering a click/key is never held back."""
        while True:
            timeout = KEEPALIVE_S
            if self.sharpen_left > 0:
                timeout = max(0.0, min(timeout, self.last_video_passed + SHARPEN_S - time.monotonic()))
            changed = self.wake.wait(timeout=timeout)
            src = self.appsrc
            if src is None or self.paused:
                self.wake.clear()
                continue
            # A keyframe is owed (new viewer, keyframe request): grab now even if X reported
            # nothing. A reconnect race can clear the wake-up, and without this a new viewer
            # would wait for its first picture until something on screen changed.
            if not changed and not self.force_next:
                # Still screen: browsers treat ~3 s without frames as a frozen stream, then
                # demand a keyframe and discard the next normal frame (a lost key echo).
                # Re-send the last video picture instead: no grab, and an unchanged frame
                # encodes to a few bytes. Keep its old covers id so any patches stay on top.
                since = time.monotonic() - self.last_video_passed
                sharpen = self.sharpen_left > 0 and since >= SHARPEN_S - 0.005
                if sharpen:
                    self.sharpen_left -= 1
                if self.last_frame is not None and (sharpen or since >= KEEPALIVE_S):
                    with self.capture_lock:
                        if self.appsrc is src and self.last_frame is not None:
                            now = time.monotonic()
                            meta = {"seq": 0, "started": now, "prev_check": self.last_passed,
                                    "damaged": self.damage.last, "captured": now,
                                    "covers": self.last_frame_covers}
                            self.last_video_passed = now
                            self.capture_fifo.append(meta)
                            self.frame_meta.append(meta)
                            src.emit("push-buffer", Gst.Buffer.new_wrapped(self.last_frame))
                continue
            if SETTLE_MS:
                time.sleep(SETTLE_MS / 1000)  # let the app finish drawing this burst
            answers = self._hold_back()
            # Anything drawn from here on wakes us again for another frame.
            self.wake.clear()
            raw_rects, raw_area, last_damage, overflow = self.damage.drain()
            # Grab, record and push under one lock: the frame and its timing record must
            # enter the pipeline together (a lone record would shift every later frame onto
            # the previous key press), and a resolution change must not swap the grabber
            # mid-grab.
            with self.capture_lock:
                if self.appsrc is not src:
                    continue
                seq = self.waiting_seq if answers else 0
                started = self.waiting_since if seq else 0.0
                if seq:
                    self.waiting_seq = 0
                use_patches = (
                    PATCHES and self.all_patches_ok and not self.force_next
                    and self.last_frame is not None and not overflow
                )
                merged_rects = None
                if use_patches:
                    merged_rects = merge_rects(raw_rects, WIDTH, HEIGHT, pad=2)
                    if not merged_rects:
                        if seq:
                            self.waiting_seq = seq
                        continue
                    rect_area = sum(w * h for _, _, w, h in merged_rects)
                    now = time.monotonic()
                    if (len(merged_rects) > PATCH_MAX_RECTS
                            or rect_area >= PATCH_MAX_AREA * WIDTH * HEIGHT):
                        self.last_big_change = now
                        use_patches = False
                    elif now - self.last_big_change < PATCH_QUIET_S:
                        use_patches = False
                elif overflow or raw_area >= PATCH_MAX_AREA * WIDTH * HEIGHT:
                    self.last_big_change = time.monotonic()

                try:
                    self.grabber.grab_to_shm()
                except Exception as error:  # noqa: BLE001
                    print(f"video: grab failed ({error!r})", flush=True)
                    if seq:
                        self.waiting_seq = seq
                    continue

                now = time.monotonic()
                if use_patches:
                    patch_rects = self._encode_patch_rects(merged_rects)
                    if patch_rects is not None:
                        self.patch_id = (self.patch_id + 1) & 0xFFFFFFFF or 1
                        pid = self.patch_id
                        self.last_passed = now
                        capture_wall_ms = time.time() * 1000
                        server_ms = min(65535, int((now - started) * 1000)) if seq else 0
                        packet = _pack_patch(pid, capture_wall_ms, seq, server_ms, patch_rects)
                        self.loop.call_soon_threadsafe(self._fan_out_patch, packet)
                        if (self.mode == "rtc" and self.last_frame is not None
                                and now - self.last_video_passed >= KEEPALIVE_S):
                            # Keep WebRTC RTP alive during sustained small-change patching without
                            # replacing the overlay (keeps old last_frame and old covers id).
                            ka_meta = {"seq": 0, "started": now, "prev_check": self.last_passed,
                                       "damaged": last_damage, "captured": now,
                                       "covers": self.last_frame_covers}
                            self.last_video_passed = now
                            self.capture_fifo.append(ka_meta)
                            self.frame_meta.append(ka_meta)
                            src.emit("push-buffer", Gst.Buffer.new_wrapped(self.last_frame))
                        if DEBUG:
                            print(f"patch: id={pid} rects={len(patch_rects)} "
                                  f"bytes={len(packet)} seq={seq}", flush=True)
                        continue

                data = self.grabber.read_full()
                covers = self.patch_id
                meta = {"seq": seq, "started": started if seq else now,
                        "prev_check": self.last_passed, "damaged": last_damage,
                        "captured": now, "covers": covers}
                self.last_passed = now
                self.last_video_passed = now
                self.force_next = False
                self.last_change = now
                self.capture_fifo.append(meta)
                self.frame_meta.append(meta)
                src.emit("push-buffer", Gst.Buffer.new_wrapped(data))
                self.last_frame = data
                self.last_frame_covers = covers
                self.sharpen_left = SHARPEN_COUNT
                if DEBUG:
                    print(f"grab: pushed seq={seq} covers={covers} t={now:.3f}", flush=True)

    def _hold_back(self):
        """Wait until the next frame is due under the rate cap. Returns whether the frame
        answers the user's input; such a frame is never held back, and new input cuts the
        wait short."""
        while True:
            answers = bool(self.waiting_seq and self.damage.last >= self.waiting_since)
            if answers or self.force_next:
                return answers
            now = time.monotonic()
            small = self.damage.area < SMALL_CHANGE * WIDTH * HEIGHT
            idle = now - self.last_input > ACTIVE_S
            fps = IDLE_FPS if (small and idle) else ENCODE_FPS
            wait = self.last_passed + 1.0 / fps - now
            if wait <= 0:
                return False
            self.urgent.clear()
            self.urgent.wait(wait)

    def _setup_webrtc(self):
        rtc = self.webrtc = self.pipeline.get_by_name("rtc")
        set_ice_port_range(rtc, RTC_PORT_MIN, RTC_PORT_MAX)
        rtc.connect("on-negotiation-needed", self._on_negotiation_needed)
        rtc.connect("on-ice-candidate", self._on_ice_candidate)
        rtc.connect("notify::ice-connection-state", self._on_ice_state)
        self.pipeline.set_state(Gst.State.READY)
        transceiver = rtc.emit("get-transceiver", 0)
        transceiver.set_property("direction", GstWebRTC.WebRTCRTPTransceiverDirection.SENDONLY)
        transceiver.set_property("do-nack", True)  # resend a lost packet if there is time
        # Declare the format up front so the offer can be written before the first frame.
        transceiver.set_property("codec-preferences", Gst.Caps.from_string(
            "application/x-rtp,media=video,encoding-name=H264,payload=102,clock-rate=90000,"
            "packetization-mode=(string)1,level-asymmetry-allowed=(string)1"))
        # Input rides UDP too: unordered and never retransmitted (a resend would arrive too
        # late to matter). The browser sends each click/key three times instead.
        options = Gst.Structure.new_from_string(
            "options,ordered=(boolean)false,max-retransmits=(int)0")
        self.channel = rtc.emit("create-data-channel", "input", options)
        if self.channel is not None:
            self.channel.connect("on-message-string", self._on_channel_message)
        self.last_rtp_ts = None
        self.pipeline.get_by_name("pay").get_static_pad("src").add_probe(
            Gst.PadProbeType.BUFFER | Gst.PadProbeType.BUFFER_LIST, self._on_rtp)

    def _on_upstream_event(self, pad, info):
        event = info.get_event()
        structure = event.get_structure() if event is not None else None
        if structure is not None and structure.get_name() == "GstForceKeyUnit":
            if DEBUG:
                print(f"encoder: keyframe requested t={time.monotonic():.3f}", flush=True)
            self.force_next = True
            self.wake.set()
        return Gst.PadProbeReturn.OK

    def _stamp(self, pad, info, stage):
        if stage == "converted" and self.grabber is not None:
            # Event mode: frames reach the converter in the order they were grabbed.
            self.current_frame = self.capture_fifo.popleft() if self.capture_fifo else None
        if self.current_frame is not None:
            self.current_frame[stage] = time.monotonic()
        return Gst.PadProbeReturn.OK

    def _on_channel_message(self, channel, text):
        now = time.monotonic()
        if text.startswith('{"t":"p"'):
            # Keep-warm ping: echo straight back from this thread, adding the server's clock
            # so the browser can line up the two clocks. The steady trickle of tiny packets
            # also stops mobile radios from dozing between key presses.
            channel.emit("send-string", text[:-1] + f',"s":{now * 1000:.3f}}}')
            if self.rtc_ws in self.hidden:  # pings come only from a visible page
                self.loop.call_soon_threadsafe(self.set_hidden, self.rtc_ws, False)
            return
        handler = self.channel_handlers.get(self.rtc_ws)
        if handler is not None:
            self.loop.call_soon_threadsafe(handler, text, now)

    def _send_signal(self, message):
        ws = self.rtc_ws
        if ws is not None and not ws.closed:
            self.loop.call_soon_threadsafe(asyncio.ensure_future, ws.send_str(json.dumps(message)))

    def _on_negotiation_needed(self, element):
        promise = Gst.Promise.new_with_change_func(self._on_offer_created, element, None)
        element.emit("create-offer", None, promise)

    def _on_offer_created(self, promise, element, _):
        promise.wait()
        reply = promise.get_reply()
        offer = reply.get_value("offer") if reply and reply.has_field("offer") else None
        if offer is None or offer.sdp is None:
            print(f"rtc: offer failed ({reply.to_string() if reply else 'no reply'}); "
                  "staying on TCP", flush=True)
            self._send_signal({"t": "rtc-unavailable"})
            self.loop.call_soon_threadsafe(self.rtc_stop)
            return
        element.emit("set-local-description", offer, Gst.Promise.new())
        self._send_signal({"t": "rtc-offer", "sdp": offer.sdp.as_text()})

    def _on_ice_candidate(self, element, mline, candidate):
        """The server runs in Docker, so it only sees its private address. Announce the
        server's public IPv4/IPv6 with the same port instead (ports are published 1:1)."""
        parts = candidate.split()
        if len(parts) < 8 or parts[2].upper() != "UDP":
            return  # UDP only: a TCP candidate would bring back the stalls we are avoiding
        try:
            private = ipaddress.ip_address(parts[4]).is_private
        except ValueError:
            return
        if not private:
            self._send_signal({"t": "rtc-ice", "candidate": candidate, "sdpMLineIndex": mline})
            return
        for number, address in enumerate(PUBLIC_IPS):
            parts[4] = address
            parts[0] = f"candidate:{9000 + number}"
            self._send_signal({"t": "rtc-ice", "candidate": " ".join(parts), "sdpMLineIndex": mline})

    def _on_ice_state(self, element, _pspec):
        state = element.get_property("ice-connection-state")
        print(f"rtc: ice {state.value_nick}", flush=True)

    def _on_rtp(self, pad, info):
        """For each new RTP frame, tell the client which input it answers, keyed by the
        RTP timestamp the browser reports when it shows the frame."""
        if info.type & Gst.PadProbeType.BUFFER_LIST:
            buffers = info.get_buffer_list()
            buffer = buffers.get(0) if buffers.length() else None
        else:
            buffer = info.get_buffer()
        if buffer is None:
            return Gst.PadProbeReturn.OK
        ok, mapped = buffer.map(Gst.MapFlags.READ)
        if not ok:
            return Gst.PadProbeReturn.OK
        try:
            rtp_ts = int.from_bytes(bytes(mapped.data[4:8]), "big")
        finally:
            buffer.unmap(mapped)
        if rtp_ts != self.last_rtp_ts:
            self.last_rtp_ts = rtp_ts
            if not self.net_probe:
                self._attach_net_probe()
            if self.frame_meta:
                meta = self.frame_meta.popleft()
                meta["payloaded"] = time.monotonic()
                if meta["seq"] or self.all_patches_ok or meta.get("covers", 0):
                    if self.net_probe:
                        self.rtp_meta[rtp_ts] = meta  # reported when its last packet leaves
                        if len(self.rtp_meta) > 64:
                            self.rtp_meta.pop(next(iter(self.rtp_meta)))
                    else:
                        self._send_frame_meta(rtp_ts, meta)
        return Gst.PadProbeReturn.OK

    def _attach_net_probe(self):
        """Watch packets at webrtcbin's network sink (after encryption) to time the moment
        a frame's last packet is handed to the network."""
        iterator = self.webrtc.iterate_recurse()
        while True:
            result, element = iterator.next()
            if result != Gst.IteratorResult.OK:
                break
            factory = element.get_factory()
            if factory is not None and factory.get_name() == "nicesink":
                element.get_static_pad("sink").add_probe(
                    Gst.PadProbeType.BUFFER | Gst.PadProbeType.BUFFER_LIST, self._on_net_send)
                self.net_probe = True

    def _on_net_send(self, pad, info):
        if info.type & Gst.PadProbeType.BUFFER_LIST:
            blist = info.get_buffer_list()
            buffers = [blist.get(i) for i in range(blist.length())]
        else:
            buffers = [info.get_buffer()]
        for buffer in buffers:
            ok, mapped = buffer.map(Gst.MapFlags.READ)
            if not ok:
                continue
            try:
                head = bytes(mapped.data[:8])
            finally:
                buffer.unmap(mapped)
            # SRTP keeps the RTP header readable: version 2, marker bit = last packet of a frame.
            if len(head) < 8 or head[0] & 0xC0 != 0x80 or head[1] != 0x80 | 102:
                continue
            if DEBUG:
                print(f"net: frame sent rtp={int.from_bytes(head[4:8], 'big')} "
                      f"t={time.monotonic():.3f}", flush=True)
            meta = self.rtp_meta.pop(int.from_bytes(head[4:8], "big"), None)
            if meta is not None:
                meta["sent"] = time.monotonic()
                self._send_frame_meta(int.from_bytes(head[4:8], "big"), meta)
        return Gst.PadProbeReturn.OK

    def _send_frame_meta(self, rtp_ts, meta):
        """Tell the browser which input this frame answers and which patch id it covers,
        keyed by the RTP timestamp the browser also sees."""
        seq = meta["seq"]
        msg = {"t": "fm", "ts": rtp_ts, "seq": seq, "covers": meta.get("covers", 0)}
        if seq:
            stages = dict(self.input_times.pop(seq, {}))
            stages.update({k: v for k, v in meta.items() if k not in ("seq", "covers")})
            msg["srv"] = int((meta["payloaded"] - meta["started"]) * 1000)
            msg["st"] = {k: round(v * 1000, 2) for k, v in stages.items()}
        self._send_signal(msg)

    def _reset_viewers(self):
        for viewer in list(self.viewers):
            viewer.reset()

    def rtc_start(self, ws):
        self._stop()
        self._reset_viewers()
        self.rtc_ws = ws
        try:
            self._start("rtc")
        except Exception as error:  # noqa: BLE001 - never lose the picture over UDP setup
            print(f"rtc: could not start ({error!r}); staying on TCP", flush=True)
            self.rtc_ws = None
            self._stop()
            self._reset_viewers()
            self._start("ws")
            asyncio.ensure_future(ws.send_str(json.dumps({"t": "rtc-unavailable"})))

    def rtc_answer(self, sdp):
        _, message = GstSdp.SDPMessage.new()
        GstSdp.sdp_message_parse_buffer(sdp.encode(), message)
        answer = GstWebRTC.WebRTCSessionDescription.new(GstWebRTC.WebRTCSDPType.ANSWER, message)
        self.webrtc.emit("set-remote-description", answer, Gst.Promise.new())

    def rtc_ice(self, candidate, mline):
        if self.webrtc is not None and candidate:
            self.webrtc.emit("add-ice-candidate", int(mline or 0), candidate)

    def rtc_stop(self):
        """Back to the WebSocket path (UDP blocked, or the browser gave up)."""
        if self.mode != "rtc":
            return
        self.rtc_ws = None
        self._stop()
        self._reset_viewers()
        if self.viewers:
            self._start("ws")

    def _skip_unchanged(self, pad, info):
        if self.paused:
            return Gst.PadProbeReturn.DROP
        if self.damage is not None:
            return self._decide_by_damage()
        return self._decide_by_hash(info)

    def _decide_by_damage(self):
        """X tells us when anything is drawn, so no frame needs hashing.

        - No change since the last frame we sent: drop (one frame per second still goes out).
        - Changed, and it answers a click/key: send immediately.
        - Changed otherwise (animation, scrolling): send at most ENCODE_FPS times a second.
        - After any changed frame, send one more: a change drawn just after this frame was
          grabbed is then never lost.
        """
        now = time.monotonic()
        count, last_damage = self.damage.count, self.damage.last
        dirty = count != self.seen_damage
        if DEBUG and (dirty or self.waiting_seq):
            print(f"damage: count={count} seen={self.seen_damage} waiting={self.waiting_seq} "
                  f"dmg-input={1000 * (last_damage - self.waiting_since):.1f}ms", flush=True)
        if not dirty and not self.verify_next and not self.force_next \
                and now - self.last_passed < 1.0:
            return Gst.PadProbeReturn.DROP
        answers_input = bool(dirty and self.waiting_seq and last_damage >= self.waiting_since)
        if dirty and not answers_input and not self.force_next \
                and now - self.last_passed < 1.0 / ENCODE_FPS:
            return Gst.PadProbeReturn.DROP  # still dirty: goes out with a later frame
        if dirty:
            self.seen_damage = count
            self.verify_next = True
            self.last_change = now
        else:
            self.verify_next = False
        self.last_passed, self.force_next = now, False
        meta = {"seq": self.waiting_seq if answers_input else 0,
                "started": self.waiting_since if answers_input else now,
                "prev_check": self.last_check, "damaged": last_damage, "captured": now}
        self.last_check = now
        self.frame_meta.append(meta)
        self.current_frame = meta
        if answers_input:
            self.waiting_seq = 0
        return Gst.PadProbeReturn.OK

    def _decide_by_hash(self, info):
        """Fallback without XDamage: compare a hash of each captured frame.

        - Idle (no input for 1.5 s and no recent change): compare only 10 frames a second,
          so a still screen costs almost no CPU. One frame per second still goes out.
        - Active: compare every captured frame (up to FPS/s). The first change after a
          click goes out immediately; continuous motion is capped at ENCODE_FPS.
        """
        now = time.monotonic()
        active = now - self.last_input < 1.5 or now - self.last_change < 0.5
        if not active and not self.force_next and now - self.last_check < 0.1:
            return Gst.PadProbeReturn.DROP
        prev_check, self.last_check = self.last_check, now

        buffer = info.get_buffer()
        ok, mapped = buffer.map(Gst.MapFlags.READ)
        if not ok:
            return Gst.PadProbeReturn.OK
        try:
            digest = zlib.crc32(mapped.data)
        finally:
            buffer.unmap(mapped)

        changed = digest != self.last_digest
        if DEBUG and (changed or self.waiting_seq):
            print(f"probe: changed={changed} waiting={self.waiting_seq} active={active}", flush=True)
        if not changed and not self.force_next and now - self.last_passed < 1.0:
            return Gst.PadProbeReturn.DROP
        answers_input = changed and self.waiting_seq
        if changed and not answers_input and not self.force_next \
                and now - self.last_passed < 1.0 / ENCODE_FPS:
            return Gst.PadProbeReturn.DROP  # keep last_digest: this change is sent next time

        self.last_digest, self.last_passed, self.force_next = digest, now, False
        if changed:
            self.last_change = now
        # Remember which input this frame answers. For such a frame the server time counts
        # from the input's arrival (includes the app's repaint). prev_check is the last look
        # at the screen before this one: the app finished drawing somewhere in between.
        meta = {"seq": self.waiting_seq if answers_input else 0,
                "started": self.waiting_since if answers_input else now,
                "prev_check": prev_check, "captured": now}
        self.frame_meta.append(meta)
        self.current_frame = meta
        if answers_input:
            self.waiting_seq = 0
        return Gst.PadProbeReturn.OK

    def _stop(self):
        with self.capture_lock:
            self.appsrc = None
        if self.pipeline is not None:
            self.pipeline.set_state(Gst.State.NULL)
            print("video: stopped (no viewers)", flush=True)
        self.pipeline = None
        self.encoder = None
        self.webrtc = None
        self.channel = None
        self.mode = None

    def request_keyframe(self, force=False):
        now = time.monotonic()
        if self.encoder is None or (not force and now - self.last_keyframe_request < 0.5):
            return
        self.last_keyframe_request = now
        self.force_next = True  # let the next frame through even if the screen is still
        event = GstVideo.video_event_new_upstream_force_key_unit(Gst.CLOCK_TIME_NONE, True, 0)
        self.encoder.get_static_pad("src").send_event(event)
        self.wake.set()  # event mode: grab a frame so the keyframe is actually produced

    def _on_sample(self, sink):
        # Runs on the GStreamer streaming thread: copy the frame and hand it to asyncio.
        sample = sink.emit("pull-sample")
        buffer = sample.get_buffer()
        ok, info = buffer.map(Gst.MapFlags.READ)
        if not ok:
            return Gst.FlowReturn.OK
        try:
            data = bytes(info.data)
        finally:
            buffer.unmap(info)
        keyframe = not buffer.has_flags(Gst.BufferFlags.DELTA_UNIT)
        # Frames leave the encoder in the order they were captured (no B-frames, no drops
        # between probe and sink), so the oldest pending entry describes this frame.
        now = time.monotonic()
        held = len(self.frame_meta)
        meta = (self.frame_meta.popleft() if held
                else {"seq": 0, "started": now, "captured": now, "covers": self.last_frame_covers})
        seq, started, captured = meta["seq"], meta["started"], meta["captured"]
        covers = meta.get("covers", 0)
        server_ms = min(65535, int((now - started) * 1000))
        if seq and DEBUG:
            print(f"timing seq={seq}: input->captured {1000 * (captured - started):.0f} ms, "
                  f"captured->encoded {1000 * (now - captured):.0f} ms, "
                  f"frames held in encoder {held - 1}", flush=True)
        self.loop.call_soon_threadsafe(self._fan_out, data, keyframe, seq, server_ms, covers)
        return Gst.FlowReturn.OK

    def _fan_out(self, data, keyframe, seq, server_ms, covers):
        packet = HEADER.pack(1, 1 if keyframe else 0, time.time() * 1000, seq, server_ms, covers) + data
        for viewer in list(self.viewers):
            viewer.offer(packet, keyframe)

    def _fan_out_patch(self, packet):
        for viewer in list(self.viewers):
            viewer.offer_patch(packet)

    async def watch_errors(self):
        while True:
            await asyncio.sleep(1)
            if self.pipeline is None:
                continue
            message = self.pipeline.get_bus().pop_filtered(Gst.MessageType.ERROR)
            if message:
                error, debug = message.parse_error()
                print(f"video: error {error.message} ({debug})", flush=True)


class Viewer:
    """One connected browser. Never lets frames pile up: a backlog is dropped and the
    stream resumes at the next keyframe, so a slow network costs quality, not latency."""

    def __init__(self, ws, video):
        self.ws = ws
        self.video = video
        self.queue = asyncio.Queue(maxsize=64)
        self.queued_video = 0
        self.need_keyframe = True
        self.supports_patches = False
        self.task = asyncio.ensure_future(self._pump())

    def reset(self):
        while not self.queue.empty():
            self.queue.get_nowait()
        self.queued_video = 0
        self.need_keyframe = True

    def offer(self, packet, keyframe):
        if self.need_keyframe and not keyframe:
            return
        if self.queued_video >= 2 or self.queue.full():
            self.reset()
            self.video.request_keyframe()
            if not keyframe:
                return
        self.need_keyframe = False
        self.queued_video += 1
        self.queue.put_nowait(packet)

    def offer_patch(self, packet):
        if self.video.mode != "rtc" and self.need_keyframe:
            return
        if self.queue.full():
            self.reset()
            self.video.request_keyframe()
            return
        self.queue.put_nowait(packet)

    async def _pump(self):
        while True:
            packet = await self.queue.get()
            if packet[0] == 1 and self.queued_video > 0:
                self.queued_video -= 1
            await self.ws.send_bytes(packet)

    def close(self):
        self.task.cancel()


# --------------------------------------------------------------------------- input

# Browser KeyboardEvent.code -> X keysym name (physical keys, so shortcuts work).
KEYS = {
    "Enter": "Return", "NumpadEnter": "KP_Enter", "Backspace": "BackSpace", "Tab": "Tab",
    "Escape": "Escape", "Space": "space", "Delete": "Delete", "Insert": "Insert",
    "Home": "Home", "End": "End", "PageUp": "Prior", "PageDown": "Next",
    "ArrowLeft": "Left", "ArrowRight": "Right", "ArrowUp": "Up", "ArrowDown": "Down",
    "ShiftLeft": "Shift_L", "ShiftRight": "Shift_R", "ControlLeft": "Control_L",
    "ControlRight": "Control_R", "AltLeft": "Alt_L", "AltRight": "Alt_R",
    "MetaLeft": "Super_L", "MetaRight": "Super_R", "CapsLock": "Caps_Lock",
    "Minus": "minus", "Equal": "equal", "BracketLeft": "bracketleft",
    "BracketRight": "bracketright", "Backslash": "backslash", "Semicolon": "semicolon",
    "Quote": "apostrophe", "Backquote": "grave", "Comma": "comma", "Period": "period",
    "Slash": "slash", "IntlBackslash": "less", "ContextMenu": "Menu",
    "NumpadAdd": "KP_Add", "NumpadSubtract": "KP_Subtract", "NumpadMultiply": "KP_Multiply",
    "NumpadDivide": "KP_Divide", "NumpadDecimal": "KP_Decimal",
}
KEYS.update({f"Key{c.upper()}": c for c in "abcdefghijklmnopqrstuvwxyz"})
KEYS.update({f"Digit{d}": d for d in "0123456789"})
KEYS.update({f"Numpad{d}": f"KP_{d}" for d in "0123456789"})
KEYS.update({f"F{i}": f"F{i}" for i in range(1, 13)})


class Input:
    def __init__(self):
        self.display = xdisplay.Display(DISPLAY)
        self.keys = set()
        self.buttons = set()
        self.keymap_time = 0.0

    def move(self, x, y):
        x = max(0, min(WIDTH - 1, int(x)))
        y = max(0, min(HEIGHT - 1, int(y)))
        xtest.fake_input(self.display, X.MotionNotify, x=x, y=y)
        self.display.sync()

    def button(self, number, down):
        if number not in (1, 2, 3):
            return
        xtest.fake_input(self.display, X.ButtonPress if down else X.ButtonRelease, number)
        (self.buttons.add if down else self.buttons.discard)(number)
        self.display.sync()

    def wheel(self, dy, dx=0):
        for amount, negative, positive in ((dy, 4, 5), (dx, 6, 7)):
            button = positive if amount > 0 else negative
            for _ in range(min(abs(int(amount)), 20)):
                xtest.fake_input(self.display, X.ButtonPress, button)
                xtest.fake_input(self.display, X.ButtonRelease, button)
        self.display.sync()

    def _keycode(self, name):
        self.refresh_keymap()
        keysym = XK.string_to_keysym(name)
        if not keysym and len(name) == 1:
            keysym = ord(name) if ord(name) < 256 else 0x01000000 + ord(name)
        return self.display.keysym_to_keycode(keysym) if keysym else 0

    def key(self, name, down):
        code = self._keycode(name)
        if not code:
            return
        xtest.fake_input(self.display, X.KeyPress if down else X.KeyRelease, code)
        (self.keys.add if down else self.keys.discard)(code)
        self.display.sync()

    def refresh_keymap(self):
        """Re-read the X key map (at most once a second). The desktop can reload the
        keyboard layout after we connected; a stale map types the wrong characters."""
        now = time.monotonic()
        if now - self.keymap_time < 1.0:
            return
        self.keymap_time = now
        info = self.display.display.info
        self.display._update_keymap(info.min_keycode, info.max_keycode - info.min_keycode + 1)

    async def type_text(self, text):
        """Type text exactly as given (phone keyboards send words, not key presses).
        Characters on the keyboard layout are typed directly with XTest, using Shift where
        the layout needs it (so '@' and '$' come out right). Anything else (emoji, other
        scripts) goes through xdotool, which can remap a spare key for it."""
        self.refresh_keymap()
        shift = self.display.keysym_to_keycode(XK.string_to_keysym("Shift_L"))
        pending = []
        for char in text:
            if char in "\r\n":
                keysym = XK.string_to_keysym("Return")
            elif char == "\t":
                keysym = XK.string_to_keysym("Tab")
            elif ord(char) < 256:
                keysym = ord(char)
            else:
                keysym = 0x01000000 + ord(char)
            code, level = next(iter(self.display.keysym_to_keycodes(keysym)), (0, 0))
            if not code or level > 1:
                pending.append(char)
                continue
            if pending:
                await run("xdotool", "type", "--delay", "5", "--", "".join(pending))
                pending.clear()
            if level == 1:
                xtest.fake_input(self.display, X.KeyPress, shift)
            xtest.fake_input(self.display, X.KeyPress, code)
            xtest.fake_input(self.display, X.KeyRelease, code)
            if level == 1:
                xtest.fake_input(self.display, X.KeyRelease, shift)
            self.display.sync()
        if pending:
            await run("xdotool", "type", "--delay", "5", "--", "".join(pending))

    def release_all(self):
        """Prevents stuck keys/buttons when a client disconnects or loses focus."""
        for code in list(self.keys):
            xtest.fake_input(self.display, X.KeyRelease, code)
        for number in list(self.buttons):
            xtest.fake_input(self.display, X.ButtonRelease, number)
        self.keys.clear()
        self.buttons.clear()
        self.display.sync()


async def run(*args, stdin=None):
    process = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    out, _ = await process.communicate(stdin)
    return out


async def type_text(text):
    await run("xdotool", "type", "--delay", "0", "--", text)


async def set_clipboard(text):
    # xclip keeps a background process to serve the clipboard, so don't wait on its output.
    process = await asyncio.create_subprocess_exec(
        "xclip", "-selection", "clipboard", "-i",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    process.stdin.write(text.encode())
    process.stdin.close()
    await process.wait()


async def get_clipboard():
    try:
        out = await asyncio.wait_for(run("xclip", "-selection", "clipboard", "-o"), 2)
        return out.decode(errors="replace")
    except asyncio.TimeoutError:
        return ""


# --------------------------------------------------------------------------- files and jobs

def safe_name(name):
    name = os.path.basename((name or "").replace("\\", "/")).strip().lstrip(".")
    name = "".join(c for c in name if c.isprintable() and c not in '<>:"/\\|?*')
    return name[:150] or "file"


def unique_path(name):
    path = INBOX / name
    stem, suffix = path.stem, path.suffix
    counter = 1
    while path.exists():
        path = INBOX / f"{stem} ({counter}){suffix}"
        counter += 1
    return path


def ensure_space(incoming=0):
    free = shutil.disk_usage(INBOX).free
    if free - incoming < MIN_FREE:
        raise ValueError("Not enough free disk space on the server")


async def check_public_url(url):
    """Only allow downloads from the public internet (blocks localhost, LAN and cloud
    metadata addresses so a link can't be used to reach inside the server)."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only http:// or https:// links are supported")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    infos = await asyncio.get_running_loop().getaddrinfo(parsed.hostname, port)
    for info in infos:
        address = ipaddress.ip_address(info[4][0].split("%")[0])
        if not address.is_global:
            raise ValueError("Links to private or local network addresses are blocked")


def name_from_response(response, url):
    disposition = response.content_disposition
    if disposition and disposition.filename:
        return safe_name(disposition.filename)
    return safe_name(unquote(os.path.basename(urlparse(url).path)) or "download")


class Jobs:
    """Durable receipts: a job is written to disk before we tell the phone 'accepted'."""

    def __init__(self):
        INBOX.mkdir(parents=True, exist_ok=True)
        self.file = INBOX / ".jobs.json"
        self.jobs = {}
        if self.file.exists():
            try:
                self.jobs = json.loads(self.file.read_text())
            except (OSError, ValueError):
                self.jobs = {}
        for job in self.jobs.values():
            if job["status"] in ("queued", "downloading"):
                job["status"] = "failed"
                job["error"] = "The server restarted during the download"
        self.session = None

    def save(self):
        temp = self.file.with_suffix(".tmp")
        temp.write_text(json.dumps(self.jobs))
        temp.replace(self.file)

    def recent(self):
        return sorted(self.jobs.values(), key=lambda job: job["created"], reverse=True)[:50]

    def new(self, kind, **fields):
        job = {
            "id": uuid.uuid4().hex[:12], "kind": kind, "status": "queued", "name": None,
            "url": None, "bytes": 0, "total": None, "error": None,
            "created": time.time(), "finished": None,
        }
        job.update(fields)
        self.jobs[job["id"]] = job
        self.save()
        return job

    def add_link(self, url):
        job = self.new("link", url=url)
        asyncio.ensure_future(self._download(job))
        return job

    async def _download(self, job):
        job["status"] = "downloading"
        self.save()
        part = None
        try:
            if self.session is None:
                self.session = ClientSession(
                    timeout=ClientTimeout(total=None, sock_connect=20, sock_read=60))
            url = job["url"]
            for _ in range(6):
                await check_public_url(url)
                async with self.session.get(url, allow_redirects=False) as response:
                    if response.status in (301, 302, 303, 307, 308) and "Location" in response.headers:
                        url = urljoin(url, response.headers["Location"])
                        continue
                    if response.status != 200:
                        raise ValueError(f"The link answered with HTTP {response.status}")
                    total = response.content_length
                    if total and total > MAX_FILE:
                        raise ValueError("The file is larger than the size limit")
                    ensure_space(total or 0)
                    target = unique_path(name_from_response(response, url))
                    job["name"], job["total"] = target.name, total
                    part = INBOX / f".{target.name}.part"
                    last_check = time.monotonic()
                    with open(part, "wb") as handle:
                        async for chunk in response.content.iter_chunked(256 * 1024):
                            handle.write(chunk)
                            job["bytes"] += len(chunk)
                            if job["bytes"] > MAX_FILE:
                                raise ValueError("The file is larger than the size limit")
                            if time.monotonic() - last_check > 2:
                                ensure_space()
                                last_check = time.monotonic()
                    part.replace(target)
                    part = None
                    job["status"], job["finished"] = "done", time.time()
                    self.save()
                    print(f"job {job['id']}: saved {target.name}", flush=True)
                    return
            raise ValueError("Too many redirects")
        except Exception as error:  # noqa: BLE001 - every failure becomes a readable receipt
            job["status"], job["finished"] = "failed", time.time()
            job["error"] = str(error) or error.__class__.__name__
            self.save()
            print(f"job {job['id']}: failed {job['error']}", flush=True)
        finally:
            if part is not None and part.exists():
                part.unlink()


# --------------------------------------------------------------------------- web

# The page shell is public (it contains no data); everything else needs the access cookie.
PUBLIC_PATHS = {"/", "/client.js", "/auth"}
_failed_logins = collections.defaultdict(collections.deque)  # client IP -> failure times


def _prefix(request):
    """Path the app is mounted at: "/workspace/" behind nginx, "/" through the SSH tunnel."""
    prefix = request.headers.get("X-Forwarded-Prefix", "/")
    return prefix if prefix.startswith("/") and prefix.endswith("/") else "/"


def _set_login_cookie(response, request):
    secure = request.headers.get("X-Forwarded-Proto") == "https" or request.secure
    response.set_cookie(COOKIE, TOKEN, httponly=True, samesite="Strict", path=_prefix(request),
                        max_age=30 * 86400, secure=secure)


def _client_ip(request):
    return request.headers.get("X-Real-IP") or request.remote or "?"


@web.middleware
async def auth(request, handler):
    if request.path not in PUBLIC_PATHS or "t" in request.query:
        supplied = request.cookies.get(COOKIE) or request.query.get("t") or ""
        if not secrets.compare_digest(supplied.encode(), TOKEN.encode()):
            return web.Response(status=401, text="Not signed in. Open your workspace link.")
    if request.path == "/" and "t" in request.query:
        # Local tunnel links carry ?t=: move the key into a cookie and out of the URL.
        redirect = web.HTTPFound(_prefix(request))
        _set_login_cookie(redirect, request)
        raise redirect
    try:
        return await handler(request)
    except (ValueError, OSError) as error:  # readable message instead of a 500
        return web.json_response({"error": str(error)}, status=400)


async def login(request):
    """Exchange the access key (kept after '#' in the link, so it never appears in server
    or proxy logs) for a secure cookie. Repeated wrong keys from one address are refused."""
    ip, now = _client_ip(request), time.monotonic()
    failures = _failed_logins[ip]
    while failures and now - failures[0] > 600:
        failures.popleft()
    if len(failures) >= 10:
        return web.json_response({"error": "Too many wrong keys. Try again in 10 minutes."},
                                 status=429)
    try:
        key = str((await request.json()).get("key", ""))
    except ValueError:
        key = ""
    if not secrets.compare_digest(key.encode(), TOKEN.encode()):
        failures.append(now)
        print(f"auth: wrong key from {ip}", flush=True)
        return web.json_response({"error": "Wrong access key."}, status=401)
    response = web.json_response({"ok": True})
    _set_login_cookie(response, request)
    return response


async def index(request):
    return web.FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})


async def client_js(request):
    return web.FileResponse(STATIC / "client.js", headers={"Cache-Control": "no-store"})


async def websocket(request):
    origin = request.headers.get("Origin", "")
    if origin and urlparse(origin).netloc != request.host:
        return web.Response(status=403, text="Bad origin")

    video, inp = request.app["video"], request.app["input"]
    ws = web.WebSocketResponse(heartbeat=20, max_msg_size=4 * 1024 * 1024)
    await ws.prepare(request)
    await ws.send_str(json.dumps({"t": "hello", "w": WIDTH, "h": HEIGHT, "fps": FPS}))
    viewer = Viewer(ws, video)
    gate = InputGate()

    async def dispatch(msg):
        if msg.get("t") == "hello":
            viewer.supports_patches = bool(msg.get("patches"))
            video.update_patch_capability()
            if not viewer.supports_patches:
                video.request_keyframe(force=True)
            return
        verdict = gate.accept(msg) if msg.get("t") in INPUT_TYPES else "apply"
        if verdict == "drop":
            return  # a repeat of an event we already applied, or a stale release/move
        try:
            await handle_message(msg, ws, inp, video)
            if verdict == "tap":
                # The press arrived after its own release: complete it as a quick tap.
                await handle_message({**msg, "d": 0, "s": 0}, ws, inp, video)
        except Exception as error:  # noqa: BLE001 - one bad message must not drop the session
            print(f"client: bad message {error!r}", flush=True)

    def on_channel(text, received):  # input arriving over the UDP data channel
        try:
            msg = json.loads(text)
        except ValueError:
            return
        if msg.get("t") in INPUT_TYPES:
            msg["_recv"] = received
            asyncio.ensure_future(dispatch(msg))

    video.channel_handlers[ws] = on_channel
    video.add(viewer)
    print("client: connected", flush=True)
    try:
        async for message in ws:
            if message.type == WSMsgType.TEXT:
                await dispatch(json.loads(message.data))
    finally:
        video.channel_handlers.pop(ws, None)
        viewer.close()
        video.remove(viewer)
        inp.release_all()
        print("client: disconnected", flush=True)
    return ws


INPUT_TYPES = {"m", "b", "k", "w", "text", "release"}


class InputGate:
    """Input over UDP is sent redundantly and may arrive out of order. Each event carries an
    increasing id "i". Returns "apply", "drop" or "tap":
    - every id is applied once (repeats are dropped);
    - only the newest pointer position counts;
    - an older release of a key/button is dropped (a newer event already decided its state);
    - an older press (its release overtook it) becomes a quick "tap", so the key press is
      never lost."""

    def __init__(self):
        self.seen = collections.OrderedDict()
        self.last_move = 0
        self.latest = {}

    def accept(self, msg):
        event_id = msg.get("i")
        if event_id is None:
            return "apply"
        if event_id in self.seen:
            return "drop"
        self.seen[event_id] = True
        if len(self.seen) > 1024:
            self.seen.popitem(last=False)
        kind = msg.get("t")
        if kind == "m":
            if event_id < self.last_move:
                return "drop"
            self.last_move = event_id
        elif kind in ("k", "b"):
            target = (kind, msg.get("c") or msg.get("sym") or msg.get("b"))
            if event_id < self.latest.get(target, 0):
                return "tap" if msg.get("d") else "drop"
            self.latest[target] = event_id
        return "apply"


async def handle_message(msg, ws, inp, video):
    kind = msg.get("t")
    seq = 0
    if kind in ("b", "k", "w", "text"):
        # Mark the input before applying it, so the first repaint it causes is tagged.
        seq = int(msg.get("s", 0)) if msg.get("d", 1) else 0
        now = time.monotonic()
        video.mark(seq, recv=msg.get("_recv", now), handle=now)
        video.on_input(seq)
    elif kind == "m":
        video.on_activity()
    if kind in INPUT_TYPES and kind != "release":
        video.set_hidden(ws, False)  # someone is using it, so the page is visible
    try:
        await apply_input(msg, kind, ws, inp, video)
    finally:
        if seq:
            video.mark(seq, injected=time.monotonic())


MAX_PIXELS = int(os.environ.get("MAX_PIXELS", "1000000"))  # caps phone resolutions (CPU)
_screen_dpi = 96


async def resize_screen(msg, ws, video):
    """A viewer asks for a screen of its own shape (phone portrait, rotation, PC landscape).
    Sizes are rounded to multiples of 16 (video blocks) and capped at MAX_PIXELS so a
    high-resolution phone never costs more CPU than the 720p desktop."""
    global _screen_dpi
    try:
        width, height = int(msg["w"]), int(msg["h"])
        dpi = int(msg.get("dpi", 96))
    except (KeyError, TypeError, ValueError):
        return
    scale = min(1.0, (MAX_PIXELS / max(1, width * height)) ** 0.5)
    width = max(320, min(2048, int(width * scale) // 16 * 16))
    height = max(320, min(2048, int(height * scale) // 16 * 16))
    dpi = max(72, min(192, dpi))
    if (width, height, dpi) != (WIDTH, HEIGHT, _screen_dpi):
        loop = asyncio.get_running_loop()
        if not await loop.run_in_executor(None, video.switch_screen, width, height, dpi):
            return
        _screen_dpi = dpi
    await ws.send_str(json.dumps({"t": "hello", "w": WIDTH, "h": HEIGHT, "fps": FPS}))


async def apply_input(msg, kind, ws, inp, video):
    if kind == "m":
        inp.move(msg["x"], msg["y"])
    elif kind == "b":
        if "x" in msg:
            inp.move(msg["x"], msg["y"])  # apply the final position before the click
        inp.button(int(msg["b"]), bool(msg["d"]))
    elif kind == "w":
        inp.wheel(int(msg.get("dy", 0)), int(msg.get("dx", 0)))
    elif kind == "k":
        name = KEYS.get(msg.get("c", "")) or msg.get("sym")
        if name:
            inp.key(name, bool(msg["d"]))
    elif kind == "text":
        # The text is in "text" ("s" is the latency-tracking sequence number).
        await inp.type_text(str(msg.get("text", ""))[:2000])
    elif kind == "release":
        inp.release_all()
    elif kind == "kf":
        video.request_keyframe()
    elif kind == "rtc-start":
        if PUBLIC_IPS:
            video.rtc_start(ws)
        else:
            await ws.send_str(json.dumps({"t": "rtc-unavailable"}))
    elif kind == "rtc-answer":
        video.rtc_answer(str(msg["sdp"]))
    elif kind == "rtc-ice":
        video.rtc_ice(msg.get("candidate"), msg.get("sdpMLineIndex"))
    elif kind == "rtc-stop":
        if ws is video.rtc_ws:  # another (older) tab must not stop this viewer's session
            video.rtc_stop()
    elif kind == "resize":
        await resize_screen(msg, ws, video)
    elif kind == "pause":   # page hidden / phone locked: send nothing at all
        video.set_hidden(ws, True)
    elif kind == "resume":
        video.set_hidden(ws, False)
    elif kind == "ping":
        await ws.send_str(json.dumps({"t": "pong", "c": msg.get("c")}))
    elif kind == "clip-set":
        await set_clipboard(str(msg["s"])[:100000])
    elif kind == "clip-get":
        await ws.send_str(json.dumps({"t": "clip", "s": await get_clipboard()}))


async def add_job(request):
    body = await request.json()
    url = str(body.get("url", "")).strip()
    if not url:
        raise web.HTTPBadRequest(text="Missing link")
    job = request.app["jobs"].add_link(url)
    return web.json_response(job)


async def upload(request):
    jobs = request.app["jobs"]
    if request.content_length:
        ensure_space(request.content_length)
    reader = await request.multipart()
    saved = []
    while True:
        field = await reader.next()
        if field is None:
            break
        if field.name != "file" or not field.filename:
            continue
        target = unique_path(safe_name(field.filename))
        part = INBOX / f".{target.name}.part"
        size = 0
        try:
            with open(part, "wb") as handle:
                while True:
                    chunk = await field.read_chunk(256 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > MAX_FILE:
                        raise web.HTTPBadRequest(text="The file is larger than the size limit")
                    handle.write(chunk)
            part.replace(target)
        finally:
            if part.exists():
                part.unlink()
        jobs.new("upload", status="done", name=target.name, bytes=size, total=size,
                 finished=time.time())
        saved.append(target.name)
        print(f"upload: saved {target.name}", flush=True)
    return web.json_response({"saved": saved})


async def list_files(request):
    files = []
    for path in INBOX.iterdir():
        if path.name.startswith(".") or not path.is_file():
            continue
        stat = path.stat()
        files.append({"name": path.name, "size": stat.st_size, "mtime": stat.st_mtime})
    files.sort(key=lambda item: item["mtime"], reverse=True)
    return web.json_response({
        "files": files,
        "jobs": request.app["jobs"].recent(),
        "free": shutil.disk_usage(INBOX).free,
    })


async def get_file(request):
    name = request.match_info["name"]
    path = (INBOX / name).resolve()
    if name.startswith(".") or path.parent != INBOX.resolve() or not path.is_file():
        raise web.HTTPNotFound()
    return web.FileResponse(path, headers={
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(name)}"})



# --------------------------------------------------------------------------- AI tools
# Called by the hub's AI connector (through the same authenticated link as the app). The
# hub decides who may call what and asks the owner for approval; these just do the work.

AI_OUTPUT_LIMIT = 60_000  # characters of command output returned to the AI
AI_MODIFIERS = {"ctrl": "Control_L", "control": "Control_L", "shift": "Shift_L",
                "alt": "Alt_L", "super": "Super_L", "win": "Super_L", "meta": "Super_L"}
AI_KEY_NAMES = {"enter": "Return", "return": "Return", "esc": "Escape", "escape": "Escape",
                "tab": "Tab", "backspace": "BackSpace", "delete": "Delete", "del": "Delete",
                "space": "space", "up": "Up", "down": "Down", "left": "Left", "right": "Right",
                "home": "Home", "end": "End", "pageup": "Prior", "pagedown": "Next",
                "insert": "Insert", "menu": "Menu"}


def _clip_output(text):
    if len(text) <= AI_OUTPUT_LIMIT:
        return text
    half = AI_OUTPUT_LIMIT // 2
    cut = len(text) - AI_OUTPUT_LIMIT
    return f"{text[:half]}\n\n... [{cut} characters cut] ...\n\n{text[-half:]}"


def _ai_path(raw):
    path = Path(os.path.expanduser(str(raw or "~")))
    return path if path.is_absolute() else Path.home() / path


async def ai_exec(request):
    data = await request.json()
    command = str(data.get("command", ""))
    if not command.strip():
        raise ValueError("Empty command.")
    timeout = max(1, min(int(data.get("timeout", 60)), 600))
    started = time.monotonic()
    process = await asyncio.create_subprocess_exec(
        "bash", "-lc", command, cwd=str(Path.home()), stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, start_new_session=True)
    timed_out = False
    try:
        out, err = await asyncio.wait_for(process.communicate(), timeout)
    except asyncio.TimeoutError:
        timed_out = True
        try:
            os.killpg(process.pid, 9)
        except ProcessLookupError:
            pass
        out, err = await process.communicate()
    return web.json_response({
        "exit_code": process.returncode, "timed_out": timed_out,
        "seconds": round(time.monotonic() - started, 2),
        "stdout": _clip_output(out.decode(errors="replace")),
        "stderr": _clip_output(err.decode(errors="replace")),
    })


async def ai_read(request):
    data = await request.json()
    path = _ai_path(data.get("path"))
    limit = max(1, min(int(data.get("max_bytes", 200_000)), 2_000_000))
    with open(path, "rb") as handle:
        raw = handle.read(limit + 1)
    return web.json_response({"path": str(path), "size": path.stat().st_size,
                              "truncated": len(raw) > limit,
                              "content": raw[:limit].decode(errors="replace")})


async def ai_write(request):
    data = await request.json()
    path = _ai_path(data.get("path"))
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a" if data.get("append") else "w", encoding="utf-8") as handle:
        handle.write(str(data.get("content", "")))
    return web.json_response({"path": str(path), "size": path.stat().st_size})


async def ai_list(request):
    data = await request.json()
    path = _ai_path(data.get("path"))
    entries = []
    for entry in sorted(path.iterdir(), key=lambda p: p.name)[:500]:
        try:
            stat = entry.lstat()
        except OSError:
            continue
        entries.append({"name": entry.name, "dir": entry.is_dir(), "size": stat.st_size,
                        "modified": int(stat.st_mtime)})
    return web.json_response({"path": str(path), "entries": entries})


def _read_int(path):
    try:
        return int(Path(path).read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return None


async def ai_health(request):
    memory_used = _read_int("/sys/fs/cgroup/memory.current")
    memory_max = _read_int("/sys/fs/cgroup/memory.max")
    disk = shutil.disk_usage(str(Path.home()))
    with open("/proc/uptime") as handle:
        uptime = float(handle.read().split()[0])
    process = await asyncio.create_subprocess_exec(
        "ps", "-eo", "pid,pcpu,pmem,rss,comm", "--sort=-pcpu",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    out, _ = await process.communicate()
    return web.json_response({
        "load_1_5_15_min": [round(x, 2) for x in os.getloadavg()],
        "cpu_count": os.cpu_count(),
        "memory_used_mb": memory_used and memory_used // 1048576,
        "memory_limit_mb": memory_max and memory_max // 1048576,
        "disk_used_gb": round(disk.used / 1e9, 1), "disk_total_gb": round(disk.total / 1e9, 1),
        "disk_free_gb": round(disk.free / 1e9, 1), "uptime_hours": round(uptime / 3600, 1),
        "screen": f"{WIDTH}x{HEIGHT}",
        "top_processes": out.decode(errors="replace").splitlines()[:12],
    })


def _png(width, height, bgrx):
    """Encodes a BGRx screen grab as PNG with the standard library only."""
    rgb = bytearray(width * height * 3)
    rgb[0::3], rgb[1::3], rgb[2::3] = bgrx[2::4], bgrx[1::4], bgrx[0::4]
    row = width * 3
    raw = b"".join(b"\x00" + rgb[y * row:(y + 1) * row] for y in range(height))

    def chunk(kind, payload):
        body = kind + payload
        return struct.pack("!I", len(payload)) + body + struct.pack("!I", zlib.crc32(body))

    header = struct.pack("!IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(raw, 3)) + chunk(b"IEND", b""))


def _screenshot():
    grabber = ShmGrabber()
    try:
        width, height = WIDTH, HEIGHT
        return width, height, _png(width, height, grabber.grab())
    finally:
        grabber.close()


async def ai_screenshot(request):
    width, height, png = await asyncio.get_running_loop().run_in_executor(None, _screenshot)
    return web.Response(body=png, content_type="image/png",
                        headers={"X-Width": str(width), "X-Height": str(height)})


def _key_combo(inp, combo):
    """Presses a combination such as "ctrl+l", "Enter" or "alt+F4"."""
    parts = [p.strip() for p in str(combo).split("+") if p.strip()]
    if not parts:
        raise ValueError("Empty key.")
    modifiers = [AI_MODIFIERS[p.lower()] for p in parts[:-1] if p.lower() in AI_MODIFIERS]
    last = parts[-1]
    name = AI_MODIFIERS.get(last.lower()) or AI_KEY_NAMES.get(last.lower()) or last
    if len(name) > 1 and name[0] in "fF" and name[1:].isdigit():
        name = name.upper()
    for modifier in modifiers:
        inp.key(modifier, True)
    inp.key(name, True)
    inp.key(name, False)
    for modifier in reversed(modifiers):
        inp.key(modifier, False)


async def ai_input(request):
    """Mouse and keyboard on the server's screen, in screen pixels (see the screenshot)."""
    inp, video = request.app["input"], request.app["video"]
    actions = (await request.json()).get("actions", [])
    for action in actions[:50]:
        kind = action.get("type")
        if "x" in action and "y" in action:
            inp.move(action["x"], action["y"])
        if kind == "click":
            button = {"left": 1, "middle": 2, "right": 3}.get(str(action.get("button", "left")), 1)
            for _ in range(2 if action.get("double") else 1):
                inp.button(button, True)
                inp.button(button, False)
                await asyncio.sleep(0.05)
        elif kind == "type":
            await inp.type_text(str(action.get("text", ""))[:5000])
        elif kind == "key":
            _key_combo(inp, action.get("keys", ""))
        elif kind == "scroll":
            inp.wheel(int(action.get("dy", 0)), int(action.get("dx", 0)))
        elif kind == "wait":
            await asyncio.sleep(max(0, min(float(action.get("seconds", 1)), 10)))
        elif kind != "move":
            raise ValueError(f"Unknown action type: {kind}")
        await asyncio.sleep(0.03)
    video.on_activity()  # someone is using the screen: stream it at full rate
    await asyncio.sleep(0.3)  # let apps redraw before a follow-up screenshot
    return web.json_response({"ok": True, "screen": f"{WIDTH}x{HEIGHT}"})


async def on_startup(app):
    app["error_watch"] = asyncio.ensure_future(app["video"].watch_errors())


def main():
    Gst.init(None)
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    app = web.Application(middlewares=[auth], client_max_size=1024 * 1024)
    app["video"] = Video(loop)
    app["input"] = Input()
    app["jobs"] = Jobs()
    app.on_startup.append(on_startup)
    app.add_routes([
        web.get("/", index),
        web.get("/client.js", client_js),
        web.post("/auth", login),
        web.get("/ws", websocket),
        web.post("/api/jobs", add_job),
        web.post("/api/upload", upload),
        web.get("/api/files", list_files),
        web.get("/files/{name}", get_file),
        web.post("/api/ai/exec", ai_exec),
        web.post("/api/ai/read", ai_read),
        web.post("/api/ai/write", ai_write),
        web.post("/api/ai/list", ai_list),
        web.get("/api/ai/health", ai_health),
        web.get("/api/ai/screenshot", ai_screenshot),
        web.post("/api/ai/input", ai_input),
    ])
    print(f"Workspace agent ready on port {PORT} ({WIDTH}x{HEIGHT} @ {FPS} fps)", flush=True)
    web.run_app(app, host="0.0.0.0", port=PORT, loop=loop, print=None)


if __name__ == "__main__":
    main()
