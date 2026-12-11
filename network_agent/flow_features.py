"""
Bidirectional flow statistics -> the 15 features used by the federated models.

The models were trained on CICIDS2017 features produced by CICFlowMeter. This
module approximates those definitions; it is NOT a validated re-implementation
(no reference pcap/CICFlowMeter output is available in this repository to
verify against). Known alignment choices:

* packet lengths are transport PAYLOAD lengths (CICFlowMeter convention),
  header lengths are counted separately
* IAT / duration features are in microseconds
* Init_Win_bytes_backward is -1 when no backward TCP packet was seen
* Active_Min is the shortest active period, where a new period starts after an
  idle gap longer than the activity timeout (default 5 s)
"""

FEATURE_NAMES = [
    "Flow_IAT_Max", "Bwd_Packet_Length_Min", "Active_Min", "Init_Win_bytes_backward", "Bwd_Packets_s",
    "Packet_Length_Mean", "Fwd_Header_Length", "Fwd_IAT_Min", "Flow_Bytes_s", "Bwd_IAT_Total",
    "Max_Packet_Length", "Min_Packet_Length", "Flow_Packets_s", "Total_Fwd_Packets", "PSH_Flag_Count",
]


class Flow:
    def __init__(self, src_ip, dst_ip, src_port, dst_port, protocol, start_time, activity_timeout=5.0):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol
        self.start_time = start_time
        self.last_time = start_time
        self.activity_timeout = activity_timeout

        self.fwd_timestamps, self.bwd_timestamps, self.all_timestamps = [], [], []
        self.fwd_pkt_lengths, self.bwd_pkt_lengths, self.all_pkt_lengths = [], [], []
        self.fwd_header_len = 0
        self.bwd_header_len = 0
        self.init_win_bytes_bwd = -1
        self.psh_flag_count = 0
        self.bwd_win_set = False

    @property
    def n_packets(self):
        return len(self.all_timestamps)

    def add_packet(self, pkt_time, length, is_forward, header_len, psh_flag, tcp_window):
        """length = transport payload length in bytes."""
        self.all_timestamps.append(pkt_time)
        self.all_pkt_lengths.append(length)
        if psh_flag:
            self.psh_flag_count += 1
        if is_forward:
            self.fwd_timestamps.append(pkt_time)
            self.fwd_pkt_lengths.append(length)
            self.fwd_header_len += header_len
        else:
            self.bwd_timestamps.append(pkt_time)
            self.bwd_pkt_lengths.append(length)
            self.bwd_header_len += header_len
            if not self.bwd_win_set and tcp_window is not None:
                self.init_win_bytes_bwd = tcp_window
                self.bwd_win_set = True
        self.last_time = max(self.last_time, pkt_time)

    @staticmethod
    def _iats(ts):
        ts = sorted(ts)
        return [ts[i] - ts[i - 1] for i in range(1, len(ts))]

    def _active_periods(self):
        ts = sorted(self.all_timestamps)
        if not ts:
            return []
        periods, start, prev = [], ts[0], ts[0]
        for t in ts[1:]:
            if t - prev > self.activity_timeout:
                periods.append(prev - start)
                start = t
            prev = t
        periods.append(prev - start)
        return periods

    def extract_features(self):
        duration = self.last_time - self.start_time
        dur = max(duration, 1e-6)
        all_iats = self._iats(self.all_timestamps)
        fwd_iats = self._iats(self.fwd_timestamps)
        bwd_iats = self._iats(self.bwd_timestamps)
        lengths = self.all_pkt_lengths
        active = self._active_periods()
        return [
            float(max(all_iats)) * 1e6 if all_iats else 0.0,                        # Flow_IAT_Max
            float(min(self.bwd_pkt_lengths)) if self.bwd_pkt_lengths else 0.0,      # Bwd_Packet_Length_Min
            float(min(active)) * 1e6 if active else 0.0,                            # Active_Min
            float(self.init_win_bytes_bwd),                                         # Init_Win_bytes_backward
            len(self.bwd_pkt_lengths) / dur,                                        # Bwd_Packets_s
            float(sum(lengths)) / len(lengths) if lengths else 0.0,                 # Packet_Length_Mean
            float(self.fwd_header_len),                                             # Fwd_Header_Length
            float(min(fwd_iats)) * 1e6 if fwd_iats else 0.0,                        # Fwd_IAT_Min
            sum(lengths) / dur,                                                     # Flow_Bytes_s
            float(sum(bwd_iats)) * 1e6 if bwd_iats else 0.0,                        # Bwd_IAT_Total
            float(max(lengths)) if lengths else 0.0,                                # Max_Packet_Length
            float(min(lengths)) if lengths else 0.0,                                # Min_Packet_Length
            len(lengths) / dur,                                                     # Flow_Packets_s
            float(len(self.fwd_pkt_lengths)),                                       # Total_Fwd_Packets
            float(self.psh_flag_count),                                             # PSH_Flag_Count
        ]
