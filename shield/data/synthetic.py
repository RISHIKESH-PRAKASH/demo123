import csv
import random
from datetime import datetime, timedelta, timezone
from faker import Faker
from shield.core.features import FEATURE_NAMES
import os

fake = Faker()

def generate_synthetic_data(num_samples: int, output_file: str):
    Faker.seed(42)
    random.seed(42)
    
    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    records = []
    
    for _ in range(num_samples):
        threat = random.choices(
            ["Normal", "Port Scan", "Brute Force", "Lateral Movement", "Data Exfiltration"],
            weights=[0.6, 0.1, 0.1, 0.1, 0.1]
        )[0]
        
        record = {
            "threat_category": threat,
            "event_count": random.randint(1, 10),
            "unique_destinations": 1,
            "unique_ports": 1,
            "failed_logins": 0,
            "success_failure_ratio": 1.0,
            "bytes_transferred": random.randint(100, 5000),
            "packets": random.randint(1, 50),
            "connection_rate": random.uniform(0.1, 2.0),
            "tcp_pct": 1.0,
            "udp_pct": 0.0,
            "icmp_pct": 0.0,
            "behavioral_change": random.uniform(0, 1.0)
        }
        
        if threat == "Port Scan":
            record["unique_ports"] = random.randint(50, 200)
            record["event_count"] = record["unique_ports"]
            record["connection_rate"] = random.uniform(10.0, 50.0)
        elif threat == "Brute Force":
            record["failed_logins"] = random.randint(20, 100)
            record["event_count"] = record["failed_logins"] + 1
            record["success_failure_ratio"] = 0.0
        elif threat == "Lateral Movement":
            record["unique_destinations"] = random.randint(10, 50)
            record["event_count"] = random.randint(20, 100)
        elif threat == "Data Exfiltration":
            record["bytes_transferred"] = random.randint(1000000, 5000000)
            
        records.append(record)
        
    with open(output_file, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=["threat_category"] + FEATURE_NAMES)
        writer.writeheader()
        writer.writerows(records)

    print(f"Generated {num_samples} samples to {output_file}")

def generate_telemetry_stream(output_file: str, stream_type: str = "normal"):
    import json
    
    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    records = []
    base_time = datetime.now(timezone.utc)
    source_ip = fake.ipv4()
    
    if stream_type == "normal":
        for i in range(10):
            records.append({
                "timestamp": (base_time + timedelta(seconds=i)).isoformat(),
                "source_ip": source_ip,
                "dest_ip": fake.ipv4(),
                "dest_port": 443,
                "protocol": "TCP",
                "bytes_transferred": random.randint(500, 1500),
                "packets": random.randint(5, 15),
                "auth_status": "Success",
                "event_type": "Network"
            })
    elif stream_type == "bruteforce":
        for i in range(60):
            records.append({
                "timestamp": (base_time + timedelta(seconds=i*0.5)).isoformat(),
                "source_ip": source_ip,
                "dest_ip": "192.168.1.10",
                "dest_port": 22,
                "protocol": "TCP",
                "bytes_transferred": 100,
                "packets": 2,
                "auth_status": "Failure",
                "event_type": "Authentication"
            })
    elif stream_type == "exfiltration":
        for i in range(5):
            records.append({
                "timestamp": (base_time + timedelta(seconds=i)).isoformat(),
                "source_ip": source_ip,
                "dest_ip": "10.0.0.50",
                "dest_port": 53,
                "protocol": "UDP",
                "bytes_transferred": 2000000,
                "packets": 1500,
                "auth_status": "None",
                "event_type": "Network"
            })
    elif stream_type == "portscan":
        for i in range(100):
            records.append({
                "timestamp": (base_time + timedelta(seconds=i*0.01)).isoformat(),
                "source_ip": source_ip,
                "dest_ip": "192.168.1.100",
                "dest_port": i + 1,
                "protocol": "TCP",
                "bytes_transferred": 50,
                "packets": 1,
                "auth_status": "None",
                "event_type": "Network"
            })
    elif stream_type == "lateralmovement":
        for i in range(25):
            records.append({
                "timestamp": (base_time + timedelta(seconds=i)).isoformat(),
                "source_ip": source_ip,
                "dest_ip": f"10.0.1.{i+1}",
                "dest_port": 445,
                "protocol": "TCP",
                "bytes_transferred": 2000,
                "packets": 10,
                "auth_status": "None",
                "event_type": "Network"
            })
            
    with open(output_file, 'w') as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    print(f"Generated {stream_type} telemetry stream to {output_file}")

if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "stream":
        generate_telemetry_stream("data/normal.jsonl", "normal")
        generate_telemetry_stream("data/bruteforce.jsonl", "bruteforce")
        generate_telemetry_stream("data/exfiltration.jsonl", "exfiltration")
        generate_telemetry_stream("data/portscan.jsonl", "portscan")
        generate_telemetry_stream("data/lateralmovement.jsonl", "lateralmovement")
    else:
        generate_synthetic_data(1000, "data/training_data.csv")
        generate_synthetic_data(300, "data/test_data.csv")
