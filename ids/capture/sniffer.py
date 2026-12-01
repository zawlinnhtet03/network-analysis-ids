"""Live capture thread management.

Design notes:
* sniff() is called in short slices so stop requests take effect even when the
  interface is idle (the old stop_filter only fired when a packet arrived).
* Failures (missing Npcap, no admin rights, bad interface) are stored on the
  processor so the UI can show a real error instead of failing silently.
"""

from __future__ import annotations

import threading
from datetime import datetime

from ..config import CAPTURE_SETTINGS
from ..logging_setup import get_logger
from .processor import SCAPY_AVAILABLE, EnhancedPacketProcessor

log = get_logger(__name__)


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


def _sniff_loop(
    processor: EnhancedPacketProcessor,
    stop_event: threading.Event,
    interface: str | None,
    bpf_filter: str | None,
    slice_seconds: float,
) -> None:
    from scapy.all import sniff

    kwargs = {"prn": processor.process_packet, "store": False, "timeout": slice_seconds}
    if interface:
        kwargs["iface"] = interface
    if bpf_filter:
        kwargs["filter"] = bpf_filter

    while not stop_event.is_set():
        try:
            sniff(**kwargs)
        except PermissionError as exc:
            processor.record_capture_error(
                f"Permission denied ({exc}). Restart the terminal as Administrator."
            )
            return
        except RuntimeError as exc:
            # scapy raises RuntimeError when no capture driver is installed.
            processor.record_capture_error(
                f"Capture unavailable ({exc}). Install Npcap in WinPcap-compatible "
                "mode, then restart the terminal as Administrator."
            )
            return
        except OSError as exc:
            processor.record_capture_error(
                f"Capture failed ({exc}). Check that Npcap is installed and the "
                "selected interface is valid."
            )
            return
        except Exception as exc:  # pragma: no cover - driver specific
            processor.record_capture_error(f"Unexpected capture error: {exc}")
            log.exception("Sniff loop failed")
            return


def start_sniffing(
    processor: EnhancedPacketProcessor,
    stop_event: threading.Event,
    interface: str | None = None,
    bpf_filter: str | None = None,
    timeout: float | None = None,
) -> threading.Thread:
    """Start capture on a daemon thread and return it."""
    if not SCAPY_AVAILABLE:
        raise RuntimeError("scapy is not installed; cannot capture packets")
    thread = threading.Thread(
        target=_sniff_loop,
        args=(
            processor,
            stop_event,
            interface if interface is not None else CAPTURE_SETTINGS["interface"],
            bpf_filter if bpf_filter is not None else CAPTURE_SETTINGS["bpf_filter"],
            float(timeout or CAPTURE_SETTINGS["sniff_timeout"]),
        ),
        name="ids-sniffer",
        daemon=True,
    )
    thread.start()
    log.info("Capture thread started (interface=%s, filter=%s)", interface, bpf_filter)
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
        self.started_at = None

    def duration_seconds(self) -> float:
        if self.started_at is None:
            return 0.0
        return (datetime.now() - self.started_at).total_seconds()
