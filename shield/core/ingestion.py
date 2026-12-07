import json
import csv
import sys
from typing import Iterator, Dict, Any, List, Tuple, Optional
from pydantic import ValidationError
from shield.data.schema import TelemetryEvent
from shield.core.logger import logger

def parse_line(line: str) -> Tuple[Optional[TelemetryEvent], str]:
    """Returns (TelemetryEvent, status) where status is 'accepted' or 'rejected_...'"""
    try:
        data = json.loads(line)
        event = TelemetryEvent(**data)
        return event, "accepted"
    except json.JSONDecodeError:
        return None, "rejected_json_error"
    except ValidationError as e:
        return None, "rejected_validation_error"
    except Exception as e:
        return None, f"rejected_error_{e}"

def ingest_stdin() -> Iterator[Tuple[Optional[TelemetryEvent], str]]:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        yield parse_line(line)

def ingest_file(filepath: str) -> Iterator[Tuple[Optional[TelemetryEvent], str]]:
    if filepath.endswith('.jsonl') or filepath.endswith('.json'):
        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                yield parse_line(line)
    elif filepath.endswith('.csv'):
        with open(filepath, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                try:
                    row['dest_port'] = int(row['dest_port'])
                    row['bytes_transferred'] = int(row['bytes_transferred'])
                    row['packets'] = int(row['packets'])
                    event = TelemetryEvent(**row)
                    yield event, "accepted"
                except Exception as e:
                    yield None, f"rejected_csv_error"
