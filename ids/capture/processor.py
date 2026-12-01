"""Flow-based feature extraction from live packets.

Implements a CICFlowMeter-compatible subset of the bidirectional flow features
the model was trained on. Durations and inter-arrival times are exported in the
unit the model expects (microseconds by default) — see FLOW_SETTINGS.
"""

from __future__ import annotations

import math
import threading
from collections import deque
from datetime import datetime
from typing import Any

import numpy as np
import pandas as pd

try:  # keep the dashboard importable when scapy is not installed
    from scapy.layers.inet import IP, TCP, UDP

    SCAPY_AVAILABLE = True
except ImportError:  # pragma: no cover - dependency error path
    IP = TCP = UDP = None
    SCAPY_AVAILABLE = False

from ..config import FLOW_SETTINGS, IDS_FEATURES
from ..logging_setup import get_logger

log = get_logger(__name__)

PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}
MAX_PACKET_RECORDS = 10000


def _finite(value: Any, default: float = 0.0) -> float:
    """Coerce to a finite float; NaN/inf become `default` (the scaler rejects them)."""
    try:
        out = float(value)
    except (TypeError, ValueError):
        return default
    return out if math.isfinite(out) else default


def _mean(values) -> float:
    return _finite(np.mean(values)) if len(values) else 0.0


class EnhancedPacketProcessor:
    """Thread-safe packet/flow accumulator.

    `process_packet` runs on the sniff thread; every reader takes the same lock,
    so the UI never observes a half-updated flow.
    """

    def __init__(self, settings: dict | None = None):
        self.settings = {**FLOW_SETTINGS, **(settings or {})}
        self.lock = threading.RLock()
        self.packet_data: deque[dict] = deque(maxlen=int(self.settings["max_packets"]))
        self.flow_features: deque[dict] = deque(maxlen=int(self.settings["max_flows"]))
        self.flow_cache: dict[tuple, dict] = {}
        self.start_time = datetime.now()
        self.total_packets = 0
        self.capture_error: str | None = None
        self.capture_backend: str | None = None
        self.capture_note: str | None = None
        self._packets_since_sweep = 0

    # ------------------------------------------------------------------ capture
    def record_capture_error(self, error: object) -> None:
        with self.lock:
            self.capture_error = str(error)
        log.error("Capture error: %s", error)

    def process_packet(self, packet) -> None:
        if IP is None:
            raise RuntimeError("scapy is not available; cannot process packets")
        try:
            if IP not in packet:
                return
            now = datetime.now()
            with self.lock:
                self.total_packets += 1
                self.packet_data.append(self._packet_record(packet, now))
                self._update_flow(packet, now)
                self._packets_since_sweep += 1
                if self._packets_since_sweep >= int(self.settings["sweep_interval"]):
                    self._packets_since_sweep = 0
                    self._close_idle_flows(now)
        except Exception:  # never let one bad packet kill the sniffer thread
            log.exception("Error processing packet")

    def _packet_record(self, packet, now: datetime) -> dict:
        ip = packet[IP]
        record = {
            "timestamp": now,
            "source": ip.src,
            "destination": ip.dst,
            "protocol": PROTOCOL_NAMES.get(ip.proto, f"OTHER({ip.proto})"),
            "size": len(packet),
            "time_relative": (now - self.start_time).total_seconds(),
        }
        if TCP in packet:
            record.update(
                src_port=packet[TCP].sport,
                dst_port=packet[TCP].dport,
                tcp_flags=str(packet[TCP].flags),
            )
        elif UDP in packet:
            record.update(src_port=packet[UDP].sport, dst_port=packet[UDP].dport)
        return record

    # -------------------------------------------------------------------- flows
    @staticmethod
    def _endpoints(packet):
        sport = packet[TCP].sport if TCP in packet else packet[UDP].sport if UDP in packet else 0
        dport = packet[TCP].dport if TCP in packet else packet[UDP].dport if UDP in packet else 0
        return sport, dport

    def get_flow_key(self, packet) -> tuple | None:
        """Direction-independent 5-tuple so both directions share one flow."""
        try:
            ip = packet[IP]
            sport, dport = self._endpoints(packet)
            proto = "TCP" if TCP in packet else "UDP" if UDP in packet else "OTHER"
            first, second = (ip.src, sport), (ip.dst, dport)
            a, b = (first, second) if first <= second else (second, first)
            return (a[0], a[1], b[0], b[1], proto)
        except Exception:
            log.debug("Unable to derive flow key", exc_info=True)
            return None

    @staticmethod
    def _header_and_payload(packet) -> tuple[int, int]:
        """Return (transport header bytes, payload bytes)."""
        if TCP in packet:
            return (packet[TCP].dataofs or 5) * 4, max(len(packet[TCP].payload), 0)
        if UDP in packet:
            return 8, max(len(packet[UDP].payload), 0)
        ip_header = (packet[IP].ihl or 5) * 4
        return 0, max(len(packet) - ip_header, 0)

    def _update_flow(self, packet, now: datetime) -> None:
        key = self.get_flow_key(packet)
        if key is None:
            return
        sport, _ = self._endpoints(packet)
        source = (packet[IP].src, sport)
        flow = self.flow_cache.get(key)
        if flow is None:
            flow = {
                "fwd_addr": source,  # fwd = direction of the first packet seen
                "start": now,
                "last": now,
                "init_win": 0.0,
                "packets": [],
            }
            self.flow_cache[key] = flow
            if len(self.flow_cache) > int(self.settings["max_active_flows"]):
                self._evict_flows()

        header_len, payload_len = self._header_and_payload(packet)
        flow["packets"].append(
            {
                "ts": now,
                "direction": "fwd" if source == flow["fwd_addr"] else "bwd",
                "header_len": header_len,
                "payload_len": payload_len,
            }
        )
        flow["last"] = now
        if not flow["init_win"] and TCP in packet and flow["packets"][-1]["direction"] == "fwd":
            flow["init_win"] = _finite(packet[TCP].window)

    def _evict_flows(self) -> None:
        """Force-close the oldest half of the active flows to bound memory."""
        keys = sorted(self.flow_cache, key=lambda k: self.flow_cache[k]["start"])
        for key in keys[: max(len(keys) // 2, 1)]:
            self._close_flow(key)

    def _close_idle_flows(self, now: datetime) -> None:
        timeout = float(self.settings["flow_timeout"])
        stale = [
            key for key, flow in self.flow_cache.items()
            if (now - flow["last"]).total_seconds() >= timeout
        ]
        for key in stale:
            self._close_flow(key)

    def close_stale_flows(self, force: bool = False) -> int:
        """Publish finished flows; `force` closes active ones too (e.g. on stop).

        Returns the number of flows closed.
        """
        with self.lock:
            if force:
                keys = list(self.flow_cache)
            else:
                timeout = float(self.settings["flow_timeout"])
                now = datetime.now()
                keys = [
                    key for key, flow in self.flow_cache.items()
                    if (now - flow["last"]).total_seconds() >= timeout
                ]
            for key in keys:
                self._close_flow(key)
            return len(keys)

    def _close_flow(self, key: tuple) -> dict | None:
        flow = self.flow_cache.pop(key, None)
        if flow is None:
            return None
        features = self._build_features(flow)
        if features is not None:
            self.flow_features.append(features)
        return features

    def _build_features(self, flow: dict) -> dict | None:
        packets = flow["packets"]
        if not packets:
            return None
        try:
            scale = float(self.settings["duration_scale"])
            times = [p["ts"] for p in packets]
            duration_s = (times[-1] - times[0]).total_seconds()
            duration_s = duration_s if duration_s > 0 else 0.0
            iat_us = [d.total_seconds() * scale for d in np.diff(times)] if len(times) > 1 else []

            fwd = [p for p in packets if p["direction"] == "fwd"]
            bwd = [p for p in packets if p["direction"] == "bwd"]
            fwd_len = [p["payload_len"] for p in fwd]
            bwd_len = [p["payload_len"] for p in bwd]
            total_bytes = sum(fwd_len) + sum(bwd_len)
            per_second = duration_s if duration_s > 0 else None

            values = {
                "Fwd Seg Size Min": min(fwd_len) if fwd_len else 0.0,
                "Init Fwd Win Bytes": flow["init_win"],
                "Bwd Packets/s": len(bwd) / per_second if per_second else 0.0,
                "Fwd Packet Length Max": max(fwd_len) if fwd_len else 0.0,
                "Bwd Header Length": float(sum(p["header_len"] for p in bwd)),
                "Fwd Header Length": float(sum(p["header_len"] for p in fwd)),
                "Subflow Fwd Bytes": float(sum(fwd_len)),
                "Fwd Packets Length Total": float(sum(fwd_len)),
                "Fwd Packet Length Std": _finite(np.std(fwd_len)) if fwd_len else 0.0,
                "Total Backward Packets": float(len(bwd)),
                "Fwd Packet Length Mean": _mean(fwd_len),
                "Flow IAT Mean": _mean(iat_us),
                "Subflow Bwd Packets": float(len(bwd)),
                "Avg Fwd Segment Size": _mean(fwd_len),
                "Flow Bytes/s": total_bytes / per_second if per_second else 0.0,
                "Packet Length Mean": _mean(fwd_len + bwd_len),
                "Fwd Act Data Packets": float(sum(1 for p in fwd if p["payload_len"] > 0)),
                "Flow IAT Max": max(iat_us) if iat_us else 0.0,
                "Flow Packets/s": len(packets) / per_second if per_second else 0.0,
                "Flow Duration": duration_s * scale,
            }
            return {name: _finite(values.get(name, 0.0)) for name in IDS_FEATURES}
        except Exception:
            log.exception("Error computing flow features")
            return None

    # ------------------------------------------------------------------ readers
    def get_dataframe(self) -> pd.DataFrame:
        with self.lock:
            records = list(self.packet_data)
        return pd.DataFrame(records)

    def get_flow_feature_dataframe(self) -> pd.DataFrame:
        with self.lock:
            features = list(self.flow_features)
        return pd.DataFrame(features, columns=IDS_FEATURES)

    @property
    def flow_count(self) -> int:
        """Cheap count without materialising the whole DataFrame."""
        with self.lock:
            return len(self.flow_features)

    def get_statistics(self) -> dict:
        df = self.get_dataframe()
        with self.lock:
            flow_count = len(self.flow_features)
            active_flows = len(self.flow_cache)
        return {
            "total_packets": len(df),
            "total_flows": flow_count,
            "active_flows": active_flows,
            "unique_sources": df["source"].nunique() if not df.empty else 0,
            "unique_destinations": df["destination"].nunique() if not df.empty else 0,
            "protocols": df["protocol"].value_counts().to_dict() if not df.empty else {},
            "avg_packet_size": float(df["size"].mean()) if not df.empty else 0.0,
            "total_bytes": int(df["size"].sum()) if not df.empty else 0,
            "capture_error": self.capture_error,
            "capture_backend": self.capture_backend,
        }

    def reset(self) -> None:
        with self.lock:
            self.packet_data.clear()
            self.flow_features.clear()
            self.flow_cache.clear()
            self.total_packets = 0
            self.capture_error = None
            self.capture_backend = None
            self.capture_note = None
            self.start_time = datetime.now()
            self._packets_since_sweep = 0
