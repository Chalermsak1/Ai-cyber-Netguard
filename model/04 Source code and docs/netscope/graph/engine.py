"""Build read-only, time-windowed directed graphs from Phase 1 SQLite data."""

import json
import sqlite3
from collections import Counter
from contextlib import closing
from functools import lru_cache
from ipaddress import ip_address, ip_network
from itertools import groupby
from pathlib import Path

import networkx as nx

from ..classification import Classifier
from ..features import History
from ..model import utc_string
from ..pipeline import TRAFFIC_CLASSES
from .models import EdgeData, GraphQuery, GraphWindow, NodeData

EVENTS = """
SELECT e.event_id, e.event_epoch, e.event_at, e.src_ip, e.dst_ip, e.host_ip,
       e.src_port, e.dst_port, e.protocol, e.service, e.event_action, e.traffic_class,
       e.src_classification, e.dst_classification, e.net_sentbytes, e.net_recvbytes,
       e.has_threat_annotation, json_extract(r.source_fields, '$.host_name') AS hostname,
       json_extract(r.source_fields, '$.src_mac') AS src_mac,
       json_extract(r.source_fields, '$.dst_mac') AS dst_mac
FROM feature_evidence AS e
JOIN evidence AS r USING (source_sha256, record_number)
WHERE e.event_epoch >= ? AND e.event_epoch < ?
ORDER BY e.event_epoch, substr(e.event_at, 1, length(e.event_at) - 1), e.event_id
"""


def _select(source, destination, side):
    if side == "source":
        return (source,)
    if side == "destination":
        return (destination,)
    return (source, destination)


class RecordFilter:
    def __init__(self, query):
        self.query = query
        self.ips = set(query.ips)
        self.networks = tuple(map(ip_network, query.subnets))
        self.ports = set(query.ports)
        self.protocols = set(query.protocols)
        self.services = set(query.services)
        self.matches_endpoint = lru_cache(maxsize=65536)(self._matches_endpoint)

    def _matches_endpoint(self, ip):
        if not self.ips and not self.networks:
            return True
        if ip in self.ips:
            return True
        if self.networks:
            address = ip_address(ip)
            return any(address in network for network in self.networks)
        return False

    def matches(self, row):
        return (
            (not self.protocols or row["protocol"] in self.protocols)
            and (not self.services or (row["service"] or "").casefold() in self.services)
            and (
                not self.ports
                or any(port in self.ports for port in _select(
                    row["src_port"], row["dst_port"], self.query.port_side
                ))
            )
            and any(self.matches_endpoint(ip) for ip in _select(
                row["src_ip"], row["dst_ip"], self.query.endpoint
            ))
        )


@lru_cache(maxsize=8192)
def _parse_metadata(encoded):
    return json.loads(encoded)


def _inventory_metadata(asset):
    return {
        "asset_id": asset.get("id"),
        "asset_type": asset.get("type"),
        "asset_type_source": "graph_inventory" if asset.get("type") else None,
        "zone": asset.get("zone"),
        "zone_source": "graph_inventory" if asset.get("zone") else None,
    }


def _node(ip, inventory):
    node = NodeData(ip, inventory_listed=ip in inventory)
    if node.inventory_listed:
        node.observe_metadata(_inventory_metadata(inventory[ip]))
    return node


def _observe_endpoint(node, row, side, inventory):
    observed = _parse_metadata(row[f"{side}_classification"])
    node.observe_metadata(observed | {
        "hostname": row["hostname"] if row["host_ip"] == node.ip else None,
        "mac": row[f"{side}_mac"],
    })
    configured = inventory.get(node.ip, {})
    return configured.get("zone") or observed.get("zone")


def _history_counts(records, matcher):
    counts = Counter()
    for row in records:
        if row["traffic_class"] == "accepted" and matcher.matches(row):
            src, dst = row["src_ip"], row["dst_ip"]
            counts["edge", src, dst] += 1
            counts["node", src] += 1
    return counts


def _baseline(history, key, count, duration, window_seconds):
    # Prior buckets have the full configured width. Scale the mean to the
    # actual exposure of a clipped final bucket and compare rates for z-scores.
    ratio = duration / window_seconds
    result = history.baseline(key, count / ratio)
    mean = result["historical_frequency_mean"]
    if mean is not None:
        result["historical_frequency_mean"] = mean * ratio
        result["historical_frequency_deviation"] = count - mean * ratio
    return result


def _build_window(records, start, end, query, matcher, history, inventory):
    graph = nx.DiGraph(window_start_epoch=start, window_end_epoch=end,
                       window_start=utc_string(start), window_end=utc_string(end),
                       edge_policy="explicit_accepted_traffic")
    nodes = {}
    accepted = {}
    denied = {}
    observations = Counter({category: 0 for category in TRAFFIC_CLASSES})
    observed = False
    for ip in inventory:
        if matcher.matches_endpoint(ip):
            nodes[ip] = _node(ip, inventory)

    for row in records:
        observed = True
        if not matcher.matches(row):
            continue
        src, dst, category = row["src_ip"], row["dst_ip"], row["traffic_class"]
        observations[category] += 1
        if src not in nodes:
            nodes[src] = _node(src, inventory)
        if dst not in nodes:
            nodes[dst] = _node(dst, inventory)
        source, destination = nodes[src], nodes[dst]
        src_zone = _observe_endpoint(source, row, "src", inventory)
        dst_zone = _observe_endpoint(destination, row, "dst", inventory)
        source.observations[category] += 1
        if src != dst:
            destination.observations[category] += 1
        if category not in ("accepted", "denied"):
            continue
        links = accepted if category == "accepted" else denied
        if (src, dst) not in links:
            links[src, dst] = EdgeData(src, dst, category)
        values = links[src, dst].observe(row, src_zone, dst_zone)
        if category == "denied":
            continue
        source.accepted.outgoing.add(dst)
        source.accepted.outgoing_count += 1
        source.accepted.counts.add(values)
        if row["dst_port"] is not None:
            source.accepted.outgoing_ports.add(row["dst_port"])
        destination.accepted.incoming.add(src)
        destination.accepted.incoming_count += 1
        if src != dst:
            destination.accepted.counts.add(values, incoming=True)

    duration = end - start
    counts = {}
    new_outgoing = Counter()
    accepted_attributes = {}
    for (src, dst), link in sorted(accepted.items()):
        key = ("edge", src, dst)
        count = link.counts.count
        new = key not in history.series if history.windows else None
        if new:
            new_outgoing[src] += 1
        accepted_attributes[src, dst] = link.attributes(duration) | _baseline(
            history, key, count, duration, query.window_seconds
        ) | {"new_edge": new}
        counts[key] = count
    for ip, node in sorted(nodes.items()):
        key = ("node", ip)
        count = node.accepted.outgoing_count
        stats = _baseline(history, key, count, duration, query.window_seconds)
        stats["new_outgoing_edges"] = new_outgoing[ip] if history.windows else None
        attributes = node.attributes(duration, stats)
        configured_zone = inventory.get(ip, {}).get("zone")
        if configured_zone is not None:
            attributes["zone"] = configured_zone
            attributes["zone_status"] = "mapped"
        graph.add_node(ip, **attributes)
        if count:
            counts[key] = count
    for (src, dst), attributes in accepted_attributes.items():
        graph.add_edge(src, dst, **attributes)
    attempts = {pair: link.attributes(duration) for pair, link in sorted(denied.items())}
    window = GraphWindow(start, end, graph, attempts, dict(observations), observed, len(history.windows))
    if observed:
        history.add_window(start, counts)
    return window


def query_windows(database: str | Path, query: GraphQuery, *, inventory=None):
    """Yield a graph in each half-open window, including empty windows.

    Inventory maps IPs to optional id/type/zone fields. Graph edges contain
    accepted observations only. Other classes can still establish node presence.
    """
    database = Path(database).resolve()
    uri = database.as_uri() + "?mode=ro"
    inventory = Classifier({"assets": inventory if inventory is not None else {}}).assets
    matcher = RecordFilter(query)
    history = History(query.history_windows * query.window_seconds, query.min_history_windows)
    history_start = query.start_epoch - query.history_windows * query.window_seconds

    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(EVENTS, (history_start, query.end_epoch))
        groups = groupby(rows, key=lambda row: (
            (row["event_epoch"] - query.start_epoch) // query.window_seconds
        ))
        group = next(groups, None)
        while group is not None and group[0] < 0:
            index, records = group
            start = query.start_epoch + index * query.window_seconds
            history.add_window(start, _history_counts(records, matcher))
            group = next(groups, None)

        for index, start in enumerate(range(query.start_epoch, query.end_epoch, query.window_seconds)):
            history.expire(start)
            end = min(start + query.window_seconds, query.end_epoch)
            matching_group = group is not None and group[0] == index
            records = group[1] if matching_group else ()
            yield _build_window(records, start, end, query, matcher, history, inventory)
            if matching_group:
                group = next(groups, None)
