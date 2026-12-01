"""Feature-extraction tests: units, robustness and memory bounds."""

from __future__ import annotations

import math
from datetime import datetime, timedelta

import pytest

pytest.importorskip("scapy")

from scapy.layers.inet import IP, TCP, UDP  # noqa: E402

from ids.capture.processor import EnhancedPacketProcessor  # noqa: E402
from ids.config import IDS_FEATURES  # noqa: E402

T0 = datetime(2024, 1, 1, 12, 0, 0)


def tcp_packet(src, dst, sport, dport, payload=b"x", window=64240):
    return IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, window=window) / payload


def udp_packet(src, dst, sport, dport, payload=b"y"):
    return IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / payload


def quiet_processor(**overrides):
    """Processor with the periodic sweep disabled so tests control flow closing."""
    settings = {"sweep_interval": 1_000_000, "flow_timeout": 10.0}
    settings.update(overrides)
    return EnhancedPacketProcessor(settings)


def build_flow(times, payloads, directions, init_win=64240.0, header_len=20):
    packets = [
        {"ts": t, "direction": d, "header_len": header_len, "payload_len": p}
        for t, p, d in zip(times, payloads, directions, strict=True)
    ]
    return {
        "fwd_addr": ("10.0.0.1", 1111),
        "start": times[0],
        "last": times[-1],
        "init_win": init_win,
        "packets": packets,
    }


def test_durations_and_iats_are_microseconds():
    """Training data is CICFlowMeter output: seconds would be 1e6x wrong."""
    processor = EnhancedPacketProcessor()
    flow = build_flow(
        [T0, T0 + timedelta(seconds=1), T0 + timedelta(seconds=2)],
        [100, 200, 300],
        ["fwd", "bwd", "fwd"],
    )
    features = processor._build_features(flow)

    assert features["Flow Duration"] == pytest.approx(2e6)
    assert features["Flow IAT Mean"] == pytest.approx(1e6)
    assert features["Flow IAT Max"] == pytest.approx(1e6)


def test_rates_are_per_second():
    processor = EnhancedPacketProcessor()
    flow = build_flow(
        [T0, T0 + timedelta(seconds=2)],
        [100, 300],
        ["fwd", "bwd"],
    )
    features = processor._build_features(flow)

    assert features["Flow Bytes/s"] == pytest.approx((100 + 300) / 2)
    assert features["Flow Packets/s"] == pytest.approx(1.0)
    assert features["Bwd Packets/s"] == pytest.approx(0.5)
    assert features["Total Backward Packets"] == 1
    assert features["Fwd Packets Length Total"] == pytest.approx(100)
    assert features["Subflow Fwd Bytes"] == pytest.approx(100)
    assert features["Fwd Act Data Packets"] == 1


def test_zero_duration_does_not_raise():
    """Two packets in the same microsecond used to divide by zero."""
    processor = EnhancedPacketProcessor()
    flow = build_flow([T0, T0], [100, 200], ["fwd", "bwd"])
    features = processor._build_features(flow)

    assert features["Flow Duration"] == 0.0
    assert features["Flow Bytes/s"] == 0.0
    assert features["Flow Packets/s"] == 0.0
    assert features["Bwd Packets/s"] == 0.0
    assert all(math.isfinite(v) for v in features.values())


def test_empty_payloads_produce_finite_values():
    processor = EnhancedPacketProcessor()
    flow = build_flow([T0, T0 + timedelta(seconds=1)], [0, 0], ["fwd", "bwd"])
    features = processor._build_features(flow)

    assert features["Packet Length Mean"] == 0.0
    assert features["Fwd Packet Length Std"] == 0.0
    assert features["Fwd Seg Size Min"] == 0.0
    assert features["Fwd Act Data Packets"] == 0.0
    assert all(math.isfinite(v) for v in features.values())


def test_feature_order_and_names_match_config():
    processor = EnhancedPacketProcessor()
    features = processor._build_features(
        build_flow([T0, T0 + timedelta(seconds=1)], [10, 20], ["fwd", "bwd"])
    )
    assert list(features) == IDS_FEATURES


def test_flow_key_is_direction_independent():
    processor = EnhancedPacketProcessor()
    forward = processor.get_flow_key(tcp_packet("10.0.0.1", "10.0.0.2", 1111, 80))
    backward = processor.get_flow_key(tcp_packet("10.0.0.2", "10.0.0.1", 80, 1111))
    assert forward == backward


def test_bidirectional_packets_form_one_flow():
    processor = quiet_processor()
    processor.process_packet(tcp_packet("10.0.0.1", "10.0.0.2", 1111, 80, b"a" * 10))
    processor.process_packet(tcp_packet("10.0.0.2", "10.0.0.1", 80, 1111, b"b" * 20))
    processor.close_stale_flows(force=True)

    frame = processor.get_flow_feature_dataframe()
    assert len(frame) == 1
    row = frame.iloc[0]
    assert row["Total Backward Packets"] == 1
    assert row["Fwd Packet Length Mean"] == pytest.approx(10)
    assert row["Init Fwd Win Bytes"] == pytest.approx(64240)


def test_udp_and_icmp_packets_are_handled():
    processor = quiet_processor()
    processor.process_packet(udp_packet("10.0.0.3", "10.0.0.4", 5353, 53))
    processor.process_packet(udp_packet("10.0.0.4", "10.0.0.3", 53, 5353))
    processor.process_packet(IP(src="10.0.0.5", dst="10.0.0.6") / UDP(sport=0, dport=0))
    processor.close_stale_flows(force=True)

    frame = processor.get_flow_feature_dataframe()
    assert not frame.empty
    assert all(math.isfinite(v) for v in frame.to_numpy().ravel())


def test_flow_history_is_bounded():
    processor = quiet_processor(max_flows=3)
    for port in range(10):
        processor.process_packet(tcp_packet("10.1.0.1", "10.1.0.2", 2000 + port, 80))
        processor.process_packet(tcp_packet("10.1.0.2", "10.1.0.1", 80, 2000 + port))
    processor.close_stale_flows(force=True)

    assert len(processor.get_flow_feature_dataframe()) == 3
    assert processor.flow_count == 3


def test_active_flow_cache_is_evicted():
    processor = EnhancedPacketProcessor({"max_active_flows": 5, "sweep_interval": 10_000})
    for port in range(20):
        processor.process_packet(tcp_packet("10.2.0.1", "10.2.0.2", 3000 + port, 443))

    assert len(processor.flow_cache) <= 5


def test_empty_dataframes_have_expected_columns():
    processor = EnhancedPacketProcessor()
    assert list(processor.get_flow_feature_dataframe().columns) == IDS_FEATURES
    assert processor.get_dataframe().empty

    stats = processor.get_statistics()
    assert stats["total_packets"] == 0
    assert stats["avg_packet_size"] == 0.0
    assert stats["capture_error"] is None


def test_reset_clears_state():
    processor = quiet_processor()
    processor.process_packet(tcp_packet("10.0.0.1", "10.0.0.2", 1111, 80))
    processor.process_packet(tcp_packet("10.0.0.2", "10.0.0.1", 80, 1111))
    processor.close_stale_flows(force=True)
    assert not processor.get_flow_feature_dataframe().empty

    processor.reset()
    assert processor.get_flow_feature_dataframe().empty
    assert processor.get_dataframe().empty
    assert processor.flow_cache == {}
