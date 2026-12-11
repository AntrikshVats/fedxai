"""Unit tests of the agent's flow feature extractor (pure Python, no capture needed)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "network_agent"))
from flow_features import FEATURE_NAMES, Flow  # noqa: E402


def test_feature_order_matches_models(bundle):
    assert FEATURE_NAMES == bundle.features


def test_extracted_values():
    f = Flow("10.0.0.1", "10.0.0.2", 1234, 80, 6, start_time=0.0, activity_timeout=5.0)
    f.add_packet(0.0, 0, True, 40, False, 64240)      # SYN
    f.add_packet(0.1, 0, False, 40, False, 65160)     # SYN-ACK
    f.add_packet(0.2, 100, True, 32, True, 502)
    f.add_packet(10.2, 300, False, 32, True, 509)     # after 10 s idle gap -> new active period
    v = dict(zip(FEATURE_NAMES, f.extract_features()))
    assert v["Total_Fwd_Packets"] == 2
    assert v["Init_Win_bytes_backward"] == 65160
    assert v["Bwd_Packet_Length_Min"] == 0
    assert v["Max_Packet_Length"] == 300 and v["Min_Packet_Length"] == 0
    assert v["Packet_Length_Mean"] == 100
    assert abs(v["Flow_IAT_Max"] - 10.0e6) < 1
    assert abs(v["Fwd_IAT_Min"] - 0.2e6) < 1
    assert abs(v["Bwd_IAT_Total"] - 10.1e6) < 1
    assert v["Active_Min"] == 0.0                     # second period has a single packet
    assert v["PSH_Flag_Count"] == 2
    assert v["Fwd_Header_Length"] == 72
    assert abs(v["Flow_Packets_s"] - 4 / 10.2) < 1e-9


def test_no_backward_packets_gives_minus_one_window():
    f = Flow("a", "b", 1, 2, 6, 0.0)
    f.add_packet(0.0, 10, True, 40, False, 100)
    assert dict(zip(FEATURE_NAMES, f.extract_features()))["Init_Win_bytes_backward"] == -1
