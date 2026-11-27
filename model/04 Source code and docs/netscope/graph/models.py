"""Window query, node, edge, and graph result models."""

from collections import Counter
from dataclasses import dataclass, field
from ipaddress import ip_network
from typing import Literal

import networkx as nx

from ..features import Counts, Node
from ..model import address_scope, bounded_integer, ip_address


@dataclass(frozen=True)
class GraphQuery:
    start_epoch: int
    end_epoch: int
    window_seconds: int = 300
    history_windows: int = 12
    min_history_windows: int = 3
    ips: tuple[str, ...] = ()
    subnets: tuple[str, ...] = ()
    endpoint: Literal["either", "source", "destination"] = "either"
    ports: tuple[int, ...] = ()
    port_side: Literal["either", "source", "destination"] = "destination"
    protocols: tuple[int, ...] = ()
    services: tuple[str, ...] = ()

    def __post_init__(self):
        integers = (self.start_epoch, self.end_epoch, self.window_seconds,
                    self.history_windows, self.min_history_windows)
        if any(type(value) is not int for value in integers):
            raise ValueError("time and window parameters must be integer seconds or counts")
        if self.end_epoch <= self.start_epoch or self.window_seconds < 1:
            raise ValueError("require start < end and a positive window size")
        if self.history_windows < 0 or self.min_history_windows < 1:
            raise ValueError("history windows must be nonnegative and minimum history positive")
        if self.history_windows and self.min_history_windows > self.history_windows:
            raise ValueError("minimum history must fit within the lookback")
        history_start = self.start_epoch - self.window_seconds * self.history_windows
        if history_start < -(1 << 63) or self.end_epoch >= 1 << 63 or self.window_seconds >= 1 << 63:
            raise ValueError("timestamps and window length must fit SQLite integer range")
        for side in (self.endpoint, self.port_side):
            if side not in ("either", "source", "destination"):
                raise ValueError("endpoint and port side must be either, source, or destination")
        object.__setattr__(self, "ips", tuple(ip_address(ip) for ip in self.ips))
        object.__setattr__(self, "subnets", tuple(str(ip_network(net)) for net in self.subnets))
        object.__setattr__(self, "ports", tuple(bounded_integer(port, 65535) for port in self.ports))
        object.__setattr__(self, "protocols", tuple(bounded_integer(number, 255) for number in self.protocols))
        if any(not isinstance(service, str) or not service.strip() for service in self.services):
            raise ValueError("service filters must contain nonempty text")
        object.__setattr__(self, "services", tuple(service.casefold() for service in self.services))


@dataclass
class NodeData:
    ip: str
    accepted: Node = field(default_factory=Node)
    asset_ids: set[str] = field(default_factory=set)
    asset_types: set[str] = field(default_factory=set)
    asset_type_sources: set[str] = field(default_factory=set)
    zones: set[str] = field(default_factory=set)
    zone_sources: set[str] = field(default_factory=set)
    interfaces: set[str] = field(default_factory=set)
    interface_roles: set[str] = field(default_factory=set)
    hostnames: set[str] = field(default_factory=set)
    mac_addresses: set[str] = field(default_factory=set)
    observations: Counter = field(default_factory=Counter)
    inventory_listed: bool = False

    def observe_metadata(self, metadata):
        for key, target in (
            ("asset_id", self.asset_ids), ("asset_type", self.asset_types),
            ("asset_type_source", self.asset_type_sources), ("zone", self.zones),
            ("zone_source", self.zone_sources), ("interface", self.interfaces),
            ("interface_role", self.interface_roles), ("hostname", self.hostnames),
            ("mac", self.mac_addresses),
        ):
            value = metadata.get(key)
            if isinstance(value, str) and value:
                target.add(value)

    def attributes(self, duration, history):
        node = self.accepted
        observed_zones = sorted(self.zones)
        return {
            "ip": self.ip,
            "address_scope": address_scope(self.ip),
            "asset_ids": sorted(self.asset_ids),
            "asset_types": sorted(self.asset_types),
            "asset_type_sources": sorted(self.asset_type_sources),
            "zone": observed_zones[0] if len(observed_zones) == 1 else None,
            "zone_status": ("mapped" if len(observed_zones) == 1 else "ambiguous" if observed_zones else "unknown"),
            "observed_zones": observed_zones,
            "zone_sources": sorted(self.zone_sources),
            "interfaces": sorted(self.interfaces),
            "interface_roles": sorted(self.interface_roles),
            "observed_hostnames": sorted(self.hostnames),
            "observed_mac_addresses": sorted(self.mac_addresses),
            "inventory_listed": self.inventory_listed,
            "incident_observations_by_class": dict(self.observations),
            "unique_destination_ips": len(node.outgoing),
            "unique_outgoing_ports": len(node.outgoing_ports),
            "in_degree": len(node.incoming),
            "out_degree": len(node.outgoing),
            "incoming_connection_frequency": node.incoming_count,
        } | node.counts.values(duration, node.outgoing_count) | history


@dataclass
class EdgeData:
    src_ip: str
    dst_ip: str
    traffic_class: Literal["accepted", "denied"]
    counts: Counts = field(default_factory=Counts)
    src_ports: set[int] = field(default_factory=set)
    dst_ports: set[int] = field(default_factory=set)
    protocols: Counter = field(default_factory=Counter)
    services: Counter = field(default_factory=Counter)
    actions: Counter = field(default_factory=Counter)
    zone_pairs: Counter = field(default_factory=Counter)
    event_ids: list[str] = field(default_factory=list)
    annotated_observations: int = 0
    first_seen_at: str | None = None
    last_seen_at: str | None = None

    def observe(self, row, src_zone, dst_zone):
        values = dict(row)
        values["cross_zone"] = int(src_zone != dst_zone) if src_zone and dst_zone else None
        self.counts.add(values)
        self.event_ids.append(row["event_id"])
        self.annotated_observations += row["has_threat_annotation"]
        self.protocols[row["protocol"]] += 1
        self.actions[row["event_action"]] += 1
        self.zone_pairs[src_zone, dst_zone] += 1
        if row["service"] is not None:
            self.services[row["service"]] += 1
        if row["src_port"] is not None:
            self.src_ports.add(row["src_port"])
        if row["dst_port"] is not None:
            self.dst_ports.add(row["dst_port"])
        if self.first_seen_at is None:
            self.first_seen_at = row["event_at"]
        self.last_seen_at = row["event_at"]
        return values

    def attributes(self, duration):
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "traffic_class": self.traffic_class,
            "event_ids": list(self.event_ids),
            "first_seen_at": self.first_seen_at,
            "last_seen_at": self.last_seen_at,
            "source_ports": sorted(self.src_ports),
            "destination_ports": sorted(self.dst_ports),
            "protocol_counts": dict(sorted(self.protocols.items())),
            "service_counts": dict(sorted(self.services.items())),
            "action_counts": dict(sorted(self.actions.items())),
            "annotated_observations": self.annotated_observations,
            "zone_pairs": [
                {"source_zone": src, "destination_zone": dst, "observations": count}
                for (src, dst), count in self.zone_pairs.items()
            ],
        } | self.counts.values(duration, self.counts.count)


@dataclass
class GraphWindow:
    start_epoch: int
    end_epoch: int
    graph: nx.DiGraph
    denied_attempts: dict[tuple[str, str], dict]
    observation_counts: dict[str, int]
    source_observed: bool
    historical_windows: int

    def zone_groups(self) -> dict[tuple[str, str | None], list[str]]:
        groups = {}
        for ip, attributes in self.graph.nodes(data=True):
            key = (attributes["zone_status"], attributes["zone"])
            groups.setdefault(key, []).append(ip)
        return groups

    def zone_communication(self) -> dict[tuple[str | None, str | None], int]:
        counts = Counter()
        for _, _, attributes in self.graph.edges(data=True):
            for pair in attributes["zone_pairs"]:
                counts[pair["source_zone"], pair["destination_zone"]] += pair["observations"]
        return dict(counts)
