import time

class Flow:
    def __init__(self, src_ip, dst_ip, src_port, dst_port, protocol, start_time):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol
        
        self.start_time = start_time
        self.last_time = start_time
        
        # Packet sequences for IAT calculations
        self.fwd_timestamps = []
        self.bwd_timestamps = []
        self.all_timestamps = []
        
        # Packet lengths
        self.fwd_pkt_lengths = []
        self.bwd_pkt_lengths = []
        self.all_pkt_lengths = []
        
        self.fwd_header_len = 0
        self.bwd_header_len = 0
        
        self.init_win_bytes_bwd = 0
        self.psh_flag_count = 0
        
        self.bwd_win_set = False

    def add_packet(self, pkt_time, length, is_forward, header_len, psh_flag, tcp_window):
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

    def _get_iats(self, timestamps):
        if len(timestamps) < 2:
            return []
        return [timestamps[i] - timestamps[i-1] for i in range(1, len(timestamps))]

    def extract_features(self):
        """Extracts the exact 15 features needed by the XGBoost model"""
        
        # Duration calculations
        duration = self.last_time - self.start_time
        duration_sec = max(duration, 0.000001)  # avoid division by zero
        
        # 1. Flow IAT Max
        all_iats = self._get_iats(self.all_timestamps)
        if all_iats:
            flow_iat_max = float(max(all_iats)) * 1e6
        else:
            flow_iat_max = 0.0

        # 2. Bwd Packet Length Min
        if len(self.bwd_pkt_lengths) > 0:
            bwd_pkt_len_min = float(min(self.bwd_pkt_lengths))
        else:
            bwd_pkt_len_min = 0.0

        # 3. Active Min
        active_min = float(duration) * 1e6

        # 4. Init Win bytes backward
        init_win_bytes_bwd = float(self.init_win_bytes_bwd)

        # 5. Bwd Packets/s
        bwd_packets_s = len(self.bwd_pkt_lengths) / duration_sec

        # 6. Packet Length Mean
        if len(self.all_pkt_lengths) > 0:
            pkt_len_mean = float(sum(self.all_pkt_lengths)) / len(self.all_pkt_lengths)
        else:
            pkt_len_mean = 0.0

        # 7. Fwd Header Length
        fwd_header_len = float(self.fwd_header_len)

        # 8. Fwd IAT Min
        fwd_iats = self._get_iats(self.fwd_timestamps)
        if fwd_iats:
            fwd_iat_min = float(min(fwd_iats)) * 1e6
        else:
            fwd_iat_min = 0.0

        # 9. Flow Bytes/s
        total_bytes = sum(self.all_pkt_lengths)
        flow_bytes_s = total_bytes / duration_sec

        # 10. Bwd IAT Total
        bwd_iats = self._get_iats(self.bwd_timestamps)
        if bwd_iats:
            bwd_iat_total = float(sum(bwd_iats)) * 1e6
        else:
            bwd_iat_total = 0.0

        # 11. Max Packet Length
        if len(self.all_pkt_lengths) > 0:
            max_pkt_length = float(max(self.all_pkt_lengths))
        else:
            max_pkt_length = 0.0

        # 12. Min Packet Length
        if len(self.all_pkt_lengths) > 0:
            min_pkt_length = float(min(self.all_pkt_lengths))
        else:
            min_pkt_length = 0.0

        # 13. Flow Packets/s
        flow_packets_s = len(self.all_pkt_lengths) / duration_sec

        # 14. Total Fwd Packets
        total_fwd_packets = float(len(self.fwd_pkt_lengths))

        # 15. PSH Flag Count
        psh_flag_count = float(self.psh_flag_count)

        return [
            flow_iat_max,
            bwd_pkt_len_min,
            active_min,
            init_win_bytes_bwd,
            bwd_packets_s,
            pkt_len_mean,
            fwd_header_len,
            fwd_iat_min,
            flow_bytes_s,
            bwd_iat_total,
            max_pkt_length,
            min_pkt_length,
            flow_packets_s,
            total_fwd_packets,
            psh_flag_count
        ]
