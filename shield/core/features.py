import pandas as pd
from datetime import datetime
from shield.data.schema import TelemetryEvent
from shield.core.config import settings

class FeatureStore:
    def __init__(self):
        self.events = []
    
    def add_events(self, events: list[TelemetryEvent]):
        for e in events:
            self.events.append(e.model_dump())

    def clean_old_events(self, current_time: datetime):
        cutoff_time = pd.to_datetime(current_time, utc=True) - pd.Timedelta(seconds=settings.WINDOW_SIZE_SECONDS)
        # Keep events strictly newer than cutoff
        self.events = [e for e in self.events if pd.to_datetime(e['timestamp'], utc=True) >= cutoff_time]

    def compute_features(self, current_time: datetime, source_ip: str) -> dict:
        """Computes sliding window features for a specific source_ip"""
        cutoff_time = pd.to_datetime(current_time, utc=True) - pd.Timedelta(seconds=settings.WINDOW_SIZE_SECONDS)
        
        # Filter events for this source_ip in the time window
        window_events = [
            e for e in self.events 
            if e['source_ip'] == source_ip and pd.to_datetime(e['timestamp'], utc=True) >= cutoff_time
        ]
        
        if not window_events:
            return self._default_features()

        df = pd.DataFrame(window_events)
        
        event_count = len(df)
        unique_destinations = df['dest_ip'].nunique()
        unique_ports = df['dest_port'].nunique()
        failed_logins = len(df[df['auth_status'] == 'Failure'])
        success_logins = len(df[df['auth_status'] == 'Success'])
        success_failure_ratio = success_logins / (failed_logins + 1)
        bytes_transferred = int(df['bytes_transferred'].sum())
        packets = int(df['packets'].sum())
        connection_rate = event_count / settings.WINDOW_SIZE_SECONDS
        
        tcp_pct = len(df[df['protocol'] == 'TCP']) / event_count
        udp_pct = len(df[df['protocol'] == 'UDP']) / event_count
        icmp_pct = len(df[df['protocol'] == 'ICMP']) / event_count

        behavioral_change = bytes_transferred / (event_count + 1)
        
        return {
            "event_count": float(event_count),
            "unique_destinations": float(unique_destinations),
            "unique_ports": float(unique_ports),
            "failed_logins": float(failed_logins),
            "success_failure_ratio": float(success_failure_ratio),
            "bytes_transferred": float(bytes_transferred),
            "packets": float(packets),
            "connection_rate": float(connection_rate),
            "tcp_pct": float(tcp_pct),
            "udp_pct": float(udp_pct),
            "icmp_pct": float(icmp_pct),
            "behavioral_change": float(behavioral_change)
        }
        
    def _default_features(self):
        return {
            "event_count": 0.0,
            "unique_destinations": 0.0,
            "unique_ports": 0.0,
            "failed_logins": 0.0,
            "success_failure_ratio": 0.0,
            "bytes_transferred": 0.0,
            "packets": 0.0,
            "connection_rate": 0.0,
            "tcp_pct": 0.0,
            "udp_pct": 0.0,
            "icmp_pct": 0.0,
            "behavioral_change": 0.0
        }

FEATURE_NAMES = [
    "event_count", "unique_destinations", "unique_ports", "failed_logins", 
    "success_failure_ratio", "bytes_transferred", "packets", 
    "connection_rate", "tcp_pct", "udp_pct", "icmp_pct", "behavioral_change"
]
