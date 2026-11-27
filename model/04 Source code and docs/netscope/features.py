"""Extract windowed node and directed IP-pair behavior from normalized records."""

import json
from collections import defaultdict, deque
from dataclasses import dataclass, field
from itertools import groupby
from math import sqrt

from .model import ICMP, utc_string

SEMANTICS = {
    "connection_frequency": "log observations per window and traffic class",
    "byte_features": "maximum reported snapshot and number of contributing observations",
    "cross_zone": "comparison of explicitly mapped zones; unmapped endpoints remain unknown",
    "historical_baseline": "prior observation-bearing windows within lookback; absent entity in an observed window counts as zero",
    "new_connection": "accepted directed IP pair not seen in the observed lookback; null without earlier observed windows or outside accepted traffic",
}


@dataclass
class Counts:
    count: int = 0
    icmp: int = 0
    cross_zone: int = 0
    same_zone: int = 0
    unknown_zone: int = 0
    sent_max: int | None = None
    received_max: int | None = None
    sent_samples: int = 0
    received_samples: int = 0

    def add(self, record, incoming=False):
        self.count += 1
        self.icmp += record["protocol"] in ICMP
        zone = record["cross_zone"]
        self.cross_zone += zone == 1
        self.same_zone += zone == 0
        self.unknown_zone += zone is None
        sent, received = record["net_sentbytes"], record["net_recvbytes"]
        if incoming:
            sent, received = received, sent
        if sent is not None:
            self.sent_samples += 1
            self.sent_max = sent if self.sent_max is None else max(self.sent_max, sent)
        if received is not None:
            self.received_samples += 1
            self.received_max = received if self.received_max is None else max(self.received_max, received)

    def values(self, window_seconds, connection_count):
        return {
            "event_count": self.count,
            "connection_frequency": connection_count,
            "connection_frequency_per_minute": connection_count * 60 / window_seconds,
            "icmp_frequency": self.icmp,
            "cross_zone_count": self.cross_zone,
            "same_zone_count": self.same_zone,
            "unknown_zone_count": self.unknown_zone,
            "reported_sent_bytes_max": self.sent_max,
            "reported_received_bytes_max": self.received_max,
            "reported_sent_bytes_samples": self.sent_samples,
            "reported_received_bytes_samples": self.received_samples,
        }


@dataclass
class Node:
    counts: Counts = field(default_factory=Counts)
    outgoing: set = field(default_factory=set)
    incoming: set = field(default_factory=set)
    outgoing_ports: set = field(default_factory=set)
    outgoing_count: int = 0
    incoming_count: int = 0


@dataclass
class Edge:
    counts: Counts = field(default_factory=Counts)
    destination_ports: set = field(default_factory=set)


class History:
    def __init__(self, lookback_seconds, min_windows):
        self.lookback_seconds = lookback_seconds
        self.min_windows = min_windows
        self.windows = deque()
        self.series = {}

    def expire(self, window):
        while self.windows and self.windows[0][0] < window - self.lookback_seconds:
            _, counts = self.windows.popleft()
            for key, count in counts.items():
                windows, total, squares = self.series[key]
                if windows == 1:
                    del self.series[key]
                else:
                    self.series[key] = (windows - 1, total - count, squares - count * count)

    def baseline(self, key, count):
        observed = len(self.windows)
        mean = deviation = z_score = None
        if observed >= self.min_windows:
            _, total, squares = self.series.get(key, (0, 0, 0))
            mean = total / observed
            deviation = count - mean
            # Absent in an observed window contributes zero. Keep the variance
            # numerator exact so constant histories yield no spurious z-score.
            variance_numerator = observed * squares - total * total
            if variance_numerator:
                z_score = deviation * observed / sqrt(variance_numerator)
        return {
            "historical_windows": observed,
            "historical_frequency_mean": mean,
            "historical_frequency_deviation": deviation,
            "historical_frequency_z_score": z_score,
        }

    def add_window(self, window, counts):
        for key, count in counts.items():
            windows, total, squares = self.series.get(key, (0, 0, 0))
            self.series[key] = (windows + 1, total + count, squares + count * count)
        self.windows.append((window, counts))


def aggregate(connection, node_file, edge_file, *, window_seconds, history_windows, min_history_windows):
    history = History(window_seconds * history_windows, min_history_windows)
    totals = {"node_rows": 0, "edge_rows": 0, "observed_windows": 0}
    events = connection.execute("""
        SELECT window_start_epoch, traffic_class, src_ip, dst_ip, dst_port, protocol,
               cross_zone, net_sentbytes, net_recvbytes
        FROM feature_evidence
        ORDER BY window_start_epoch, traffic_class, src_ip, dst_ip
    """)
    for window, records in groupby(events, key=lambda event: event["window_start_epoch"]):
        history.expire(window)
        edges = defaultdict(Edge)
        nodes = defaultdict(Node)
        for record in records:
            category, src, dst = (record[k] for k in ("traffic_class", "src_ip", "dst_ip"))
            edge = edges[category, src, dst]
            edge.counts.add(record)
            if record["dst_port"] is not None:
                edge.destination_ports.add(record["dst_port"])
            source, destination = nodes[category, src], nodes[category, dst]
            source.outgoing.add(dst)
            source.outgoing_count += 1
            source.counts.add(record)
            if record["dst_port"] is not None:
                source.outgoing_ports.add(record["dst_port"])
            destination.incoming.add(src)
            destination.incoming_count += 1
            if src != dst:
                destination.counts.add(record, incoming=True)

        metadata = {
            "window_start_epoch": window,
            "window_end_epoch": window + window_seconds,
            "window_start": utc_string(window),
            "window_end": utc_string(window + window_seconds),
        }
        current = {}
        new_outgoing = defaultdict(int)
        for (category, src, dst), edge in sorted(edges.items()):
            key = ("edge", category, src, dst)
            new = None
            if category == "accepted" and history.windows:
                new = key not in history.series
                new_outgoing[src] += int(new)
            count = edge.counts.count
            result = metadata | {
                "traffic_class": category, "src_ip": src, "dst_ip": dst,
                "unique_outgoing_ports": len(edge.destination_ports),
                "new_connection": new,
            } | edge.counts.values(window_seconds, count) | history.baseline(key, count)
            edge_file.write(json.dumps(result) + "\n")
            current[key] = count

        for (category, ip), node in sorted(nodes.items()):
            key = ("node", category, ip)
            count = node.outgoing_count
            result = metadata | {
                "traffic_class": category, "ip": ip,
                "unique_destination_ips": len(node.outgoing),
                "unique_outgoing_ports": len(node.outgoing_ports),
                "in_degree": len(node.incoming), "out_degree": len(node.outgoing),
                "incoming_connection_frequency": node.incoming_count,
                "new_outgoing_connections": new_outgoing[ip] if category == "accepted" and history.windows else None,
            } | node.counts.values(window_seconds, count) | history.baseline(key, count)
            node_file.write(json.dumps(result) + "\n")
            current[key] = count

        history.add_window(window, current)
        totals["observed_windows"] += 1
        totals["node_rows"] += len(nodes)
        totals["edge_rows"] += len(edges)
    return totals
