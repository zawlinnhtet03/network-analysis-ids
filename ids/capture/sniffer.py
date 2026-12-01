"""Live capture thread management.

Two capture backends are supported:

* ``l2`` — libpcap/Npcap (full Ethernet capture, BPF filters). Preferred.
* ``l3`` — scapy's native raw IPv4 socket (``conf.L3socket`` / ``L3WinSocket``).
  Works without Npcap, but scapy itself documents the limits: incoming TCP
  payloads are not delivered (outbound only), there is no BPF filter support,
  and it still requires Administrator because Windows raw sockets are privileged.

Selection order is ``IDS_SOCKET_LAYER`` (``auto`` | ``l2`` | ``l3``) and is
recorded on the processor so the UI can say which backend is active and what it
cannot see.

Other design notes:
* sniff() runs in short slices so stop requests take effect even on an idle link.
* Failures (missing driver, no admin rights, bad interface) are stored on the
  processor so the UI can show a real error instead of failing silently.
"""

from __future__ import annotations

import sys
import threading
from datetime import datetime

from ..config import CAPTURE_SETTINGS
from ..logging_setup import get_logger
from .processor import SCAPY_AVAILABLE, EnhancedPacketProcessor

log = get_logger(__name__)

WINDOWS = sys.platform.startswith("win")
LAYER_MODES = ("auto", "l2", "l3")
BACKEND_LABELS = {
    "l2": "libpcap/Npcap (layer 2)",
    "l3": "scapy native raw socket (layer 3)",
}
L3_LIMITATION = (
    "Layer-3 mode: scapy's raw socket cannot see inbound TCP payloads, so "
    "backward-direction features (Bwd Packets/s, Bwd Header Length, Total "
    "Backward Packets) will be under-counted. BPF filters are ignored. "
    "Install Npcap for full capture."
)

ADMIN_REQUIRED = (
    "Administrator rights are required to open a raw capture socket. Close this "
    "terminal, reopen it with 'Run as administrator', and press Start Capture "
    "again. (Installing Npcap in WinPcap-compatible mode removes this "
    "requirement for layer-2 capture.)"
)


def is_elevated() -> bool:
    """True when the current process can open raw sockets."""
    try:
        if WINDOWS:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        import os

        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception:  # pragma: no cover - platform specific
        return False


def list_interfaces() -> list[str]:
    """Available capture interfaces; empty list when scapy is unavailable."""
    if not SCAPY_AVAILABLE:
        return []
    try:
        from scapy.all import get_if_list

        return list(get_if_list())
    except Exception:
        log.warning("Could not enumerate capture interfaces", exc_info=True)
        return []


def _l2_available() -> bool:
    """True when scapy has a libpcap/Npcap-backed layer-2 listen socket."""
    if not SCAPY_AVAILABLE:
        return False
    try:
        from scapy.config import conf

        listen = getattr(conf, "L2listen", None)
        if not getattr(conf, "use_pcap", False) or listen is None:
            return False
        return getattr(listen, "__name__", "") != "_NotAvailableSocket"
    except Exception:
        log.debug("L2 availability probe failed", exc_info=True)
        return False


def _l3_socket_class():
    """Return scapy's raw-IPv4 socket class, creating it if scapy left it None.

    scapy 2.8 leaves ``conf.L3socket`` as None on Windows when the libpcap probe
    fails, even though the native implementation is available.
    """
    from scapy.config import conf

    if conf.L3socket is not None:
        return conf.L3socket
    if WINDOWS:
        from scapy.arch.windows.native import L3WinSocket

        conf.L3socket = L3WinSocket
        return L3WinSocket
    from scapy.supersocket import L3RawSocket

    conf.L3socket = L3RawSocket
    return L3RawSocket


def resolve_backend(preferred: str | None = None) -> tuple[str, str | None]:
    """Pick a capture backend.

    Returns ``(backend, note)`` where backend is ``l2`` or ``l3``. Raises
    RuntimeError with an actionable message when nothing can work.
    """
    mode = (preferred or CAPTURE_SETTINGS.get("socket_layer") or "auto").lower()
    if mode not in LAYER_MODES:
        log.warning("Unknown IDS_SOCKET_LAYER=%r; falling back to auto", mode)
        mode = "auto"

    l2 = _l2_available()
    if mode == "l2" or (mode == "auto" and l2):
        if not l2:
            raise RuntimeError(
                "Capture driver unavailable (no libpcap/Npcap). Install Npcap in "
                "WinPcap-compatible mode, or set IDS_SOCKET_LAYER=l3 to use "
                "scapy's raw socket."
            )
        return "l2", None

    try:
        _l3_socket_class()
    except Exception as exc:  # pragma: no cover - platform specific
        raise RuntimeError(
            "No usable packet capture backend. Install Npcap in WinPcap-compatible "
            f"mode, then restart the terminal as Administrator ({exc})."
        ) from exc
    return "l3", L3_LIMITATION


def _open_l3_socket(interface: str | None):
    """Create the raw socket once so subsequent sniff() slices reuse it."""
    socket_class = _l3_socket_class()
    iface = interface
    if iface and iface.startswith("\\Device\\NPF"):
        # Npcap device names are meaningless to a raw socket; use the default NIC.
        log.info("Ignoring Npcap device name %s for layer-3 capture", iface)
        iface = None
    return socket_class(iface=iface)


def _error_message(exc: BaseException, backend: str) -> str:
    """Turn a driver/socket exception into something a user can act on."""
    text = str(exc)
    lowered = text.lower()
    winerror = getattr(exc, "winerror", None)
    privileges = (
        isinstance(exc, PermissionError)
        or winerror == 10013
        or "administrator" in lowered
        or "access is denied" in lowered
    )
    if privileges:
        return f"Access denied while opening a {backend} capture socket ({text}). {ADMIN_REQUIRED}"
    if "winpcap is not installed" in lowered or "layer 2" in lowered:
        return (
            f"Layer-2 capture unavailable ({text}). Set IDS_SOCKET_LAYER=l3 to fall "
            "back to scapy's raw socket, or install Npcap in WinPcap-compatible mode."
        )
    if isinstance(exc, OSError):
        return (
            f"Capture failed on the {backend} backend ({text}). Check that the "
            "selected interface is valid and Npcap is installed."
        )
    return f"Unexpected capture error on the {backend} backend: {text}"


def _sniff_loop(
    processor: EnhancedPacketProcessor,
    stop_event: threading.Event,
    interface: str | None,
    bpf_filter: str | None,
    slice_seconds: float,
    backend: str,
) -> None:
    from scapy.all import sniff

    kwargs: dict = {"prn": processor.process_packet, "store": False, "timeout": slice_seconds}
    socket = None

    try:
        if backend == "l3":
            if not is_elevated():
                processor.record_capture_error(ADMIN_REQUIRED)
                return
            socket = _open_l3_socket(interface)
            kwargs["opened_socket"] = socket
            if bpf_filter:
                log.warning("BPF filter %r ignored: unsupported in layer-3 mode", bpf_filter)
        else:
            if interface:
                kwargs["iface"] = interface
            if bpf_filter:
                kwargs["filter"] = bpf_filter
    except Exception as exc:
        processor.record_capture_error(_error_message(exc, backend))
        return

    try:
        while not stop_event.is_set():
            try:
                sniff(**kwargs)
            except Exception as exc:
                processor.record_capture_error(_error_message(exc, backend))
                log.warning("Sniff loop stopped: %s", exc)
                return
    finally:
        if socket is not None:
            try:
                socket.close()
            except Exception:  # pragma: no cover - close during teardown
                log.debug("Error closing capture socket", exc_info=True)


def start_sniffing(
    processor: EnhancedPacketProcessor,
    stop_event: threading.Event,
    interface: str | None = None,
    bpf_filter: str | None = None,
    timeout: float | None = None,
    backend: str | None = None,
) -> threading.Thread:
    """Start capture on a daemon thread and return it."""
    if not SCAPY_AVAILABLE:
        raise RuntimeError("scapy is not installed; cannot capture packets")

    resolved, note = resolve_backend(backend)
    processor.capture_backend = resolved
    processor.capture_note = note

    thread = threading.Thread(
        target=_sniff_loop,
        args=(
            processor,
            stop_event,
            interface if interface is not None else CAPTURE_SETTINGS["interface"],
            bpf_filter if bpf_filter is not None else CAPTURE_SETTINGS["bpf_filter"],
            float(timeout or CAPTURE_SETTINGS["sniff_timeout"]),
            resolved,
        ),
        name="ids-sniffer",
        daemon=True,
    )
    thread.start()
    log.info(
        "Capture thread started (backend=%s, interface=%s, filter=%s)",
        resolved, interface, bpf_filter if resolved == "l2" else None,
    )
    return thread


class CaptureState:
    """App-wide capture singleton: one processor, one sniffer, one stop flag."""

    def __init__(self) -> None:
        self.processor = EnhancedPacketProcessor()
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.started_at: datetime | None = None

    @property
    def failed(self) -> bool:
        return self.processor.capture_error is not None

    @property
    def running(self) -> bool:
        """A capture that errored out is not running any more."""
        return self.thread is not None and self.thread.is_alive() and not self.failed

    @property
    def backend(self) -> str | None:
        return getattr(self.processor, "capture_backend", None)

    @property
    def backend_label(self) -> str:
        return BACKEND_LABELS.get(self.backend or "", "not started")

    @property
    def note(self) -> str | None:
        return getattr(self.processor, "capture_note", None)

    def start(self, interface: str | None = None, bpf_filter: str | None = None) -> None:
        if self.thread is not None and self.thread.is_alive():
            log.info("Capture already running; ignoring start request")
            return
        self.processor.capture_error = None
        self.stop_event.clear()
        try:
            self.thread = start_sniffing(self.processor, self.stop_event, interface, bpf_filter)
        except Exception as exc:
            self.processor.record_capture_error(exc)
            self.thread = None
            return
        self.started_at = datetime.now()

    def stop(self, join_timeout: float = 3.0) -> None:
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=join_timeout)
            if self.thread.is_alive():
                log.warning("Sniffer thread did not stop within %.1fs", join_timeout)
        self.thread = None
        # Publish flows still open so the final traffic can be scored.
        closed = self.processor.close_stale_flows(force=True)
        log.info("Capture stopped; published %d open flows", closed)

    def reset(self) -> None:
        self.stop()
        self.processor.reset()
        self.processor.capture_backend = None
        self.processor.capture_note = None
        self.started_at = None

    def duration_seconds(self) -> float:
        if self.started_at is None:
            return 0.0
        return (datetime.now() - self.started_at).total_seconds()
