"""Local, read-only HTTP API and production SPA server for Network Explorer."""

import argparse
import json
import mimetypes
import sqlite3
from collections import Counter, deque
from contextlib import closing
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import islice
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import networkx as nx

from .classification import Classifier
from .graph import GraphQuery, query_windows
from .model import ip_address, utc_string

WINDOW = 300
PAGE_SIZE = 16
PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
SCOPE_NAMES = {
    "rfc1918": "Private addresses", "global_unicast": "Public addresses",
    "unique_local": "Unique local addresses", "other_special": "Special addresses",
}


class RequestError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _number(value, name, minimum, maximum):
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise RequestError(f"{name} must be an integer") from exc
    if not minimum <= parsed <= maximum:
        raise RequestError(f"{name} must be between {minimum} and {maximum}")
    return parsed


def _ip(value, name):
    try:
        return ip_address(value)
    except ValueError as exc:
        raise RequestError(f"{name} must be an IP address") from exc


def _edge_id(source, target, kind):
    return f"{kind}|{source}|{target}"


class Explorer:
    def __init__(self, database, inventory=None):
        path = Path(database).resolve()
        self.uri = path.as_uri() + "?mode=ro"
        self.database = path
        inventory = inventory if inventory is not None else {}
        if not isinstance(inventory, dict):
            raise ValueError("inventory must be an object keyed by IP")
        self.critical = set()
        assets = {}
        for ip, asset in inventory.items():
            if not isinstance(asset, dict):
                raise ValueError("inventory entries must be objects")
            marked = asset.get("critical", False)
            if not isinstance(marked, bool):
                raise ValueError("inventory critical flag must be boolean")
            canonical = ip_address(ip)
            if canonical in assets:
                raise ValueError(f"duplicate inventory address: {canonical}")
            assets[canonical] = {key: value for key, value in asset.items() if key != "critical"}
            if marked:
                self.critical.add(canonical)
        self.inventory = Classifier({"assets": assets}).assets
        with closing(self._connect()) as db:
            windows = db.execute("""
                SELECT CAST(event_epoch / 300.0 AS INTEGER)
                         - (event_epoch < 0 AND event_epoch % 300 != 0) AS bucket,
                       COUNT(*) AS observations,
                       SUM(traffic_class='accepted') AS accepted
                FROM feature_evidence GROUP BY bucket ORDER BY bucket
            """).fetchall()
        if not windows:
            raise ValueError("database has no normalized firewall observations")
        self.windows = [{"start": row["bucket"] * WINDOW,
                         "observations": row["observations"], "accepted": row["accepted"]}
                        for row in windows]
        self.window_starts = {window["start"] for window in self.windows}
        self.default_window = max(self.windows, key=lambda window: window["accepted"])["start"]
        self._window = lru_cache(maxsize=6)(self._load_window)
        self._flags = lru_cache(maxsize=8)(self._load_flags)
        self._projection = lru_cache(maxsize=10)(self._filter_window)
        self.facets = self._load_facets()

    def _connect(self):
        db = sqlite3.connect(self.uri, uri=True)
        db.row_factory = sqlite3.Row
        return db

    def _load_facets(self):
        with closing(self._connect()) as db:
            services = [row[0] for row in db.execute(
                "SELECT DISTINCT service FROM feature_evidence WHERE service IS NOT NULL ORDER BY service COLLATE NOCASE"
            )]
            protocols = [row[0] for row in db.execute(
                "SELECT DISTINCT protocol FROM feature_evidence ORDER BY protocol"
            )]
            zones = {row[0] for row in db.execute("""
                SELECT json_extract(src_classification, '$.zone') FROM feature_evidence
                UNION
                SELECT json_extract(dst_classification, '$.zone') FROM feature_evidence
            """) if isinstance(row[0], str)}
        zones.update(item["zone"] for item in self.inventory.values() if item.get("zone"))
        return {"services": services,
                "protocols": [{"value": number, "label": PROTOCOL_NAMES.get(number, str(number))}
                              for number in protocols],
                "zones": sorted(zones)}

    def _load_window(self, start, port, protocol, service):
        query = GraphQuery(start, start + WINDOW, window_seconds=WINDOW,
                           ports=(port,) if port is not None else (),
                           protocols=(protocol,) if protocol is not None else (),
                           services=(service,) if service else ())
        windows = query_windows(self.database, query, inventory=self.inventory)
        with closing(windows):
            return next(windows)

    def _load_flags(self, start):
        result = {}
        with closing(self._connect()) as db:
            flagged = db.execute("""
                SELECT src_ip, json_extract(source_fields, '$.threat_name') AS name
                FROM source_findings WHERE event_epoch >= ? AND event_epoch < ?
            """, (start, start + WINDOW))
            for row in flagged:
                current = result.setdefault(row["src_ip"], {"count": 0, "names": set()})
                current["count"] += 1
                if isinstance(row["name"], str) and row["name"]:
                    current["names"].add(row["name"])
        return {ip: {"count": details["count"], "names": sorted(details["names"])}
                for ip, details in result.items()}

    def _scope(self, params):
        start = _number(params.get("start", self.default_window), "start", -(1 << 63), (1 << 63) - 1)
        if start not in self.window_starts:
            raise RequestError("Select an available observation window")
        port = _number(params["port"], "port", 0, 65535) if params.get("port") else None
        protocol = _number(params["protocol"], "protocol", 0, 255) if params.get("protocol") else None
        service = params.get("service", "")
        if len(service) > 200:
            raise RequestError("Service filter is too long")
        zone = params.get("zone", "")
        risk = params.get("risk", "")
        if risk not in ("", "flagged", "critical", "unflagged"):
            raise RequestError("Unknown risk filter")
        if zone and zone != "!unknown" and (not zone.startswith("zone:") or zone[5:] not in self.facets["zones"]):
            raise RequestError("Unknown zone filter")
        return self._projection(start, port, protocol, service.casefold(), zone, risk)

    def _filter_window(self, start, port, protocol, service, zone, risk):
        window = self._window(start, port, protocol, service)
        flags = self._flags(start)
        if not zone and not risk:
            return start, window.graph, window.denied_attempts, flags

        def matches(ip):
            node = window.graph.nodes[ip]
            zone_ok = (not zone or (node["zone"] is None if zone == "!unknown" else node["zone"] == zone[5:]))
            risk_ok = {
                "": True, "flagged": ip in flags, "critical": ip in self.critical,
                "unflagged": ip not in flags and ip not in self.critical,
            }[risk]
            return zone_ok and risk_ok

        matching = {ip for ip in window.graph if matches(ip)}

        def eligible(src, dst):
            return src in matching or dst in matching

        graph = nx.subgraph_view(window.graph, filter_edge=eligible)
        denied = {pair: attributes for pair, attributes in window.denied_attempts.items()
                  if eligible(*pair)}
        visible = matching | {ip for pair in graph.edges for ip in pair} | {
            ip for pair in denied for ip in pair
        }
        return start, graph.subgraph(visible), denied, flags

    def _node(self, graph, ip, flags):
        attributes = graph.nodes[ip]
        zone = attributes["zone"]
        # Traffic filtering can reduce the neighborhood; reflect what is
        # currently eligible while preserving source-window behavior attributes.
        return {
            "id": ip, "ip": ip, "name": (attributes["observed_hostnames"] or [None])[0],
            "hostnames": attributes["observed_hostnames"], "asset_ids": attributes["asset_ids"],
            "asset_types": attributes["asset_types"], "asset_type_sources": attributes["asset_type_sources"],
            "interfaces": attributes["interfaces"], "interface_roles": attributes["interface_roles"],
            "scope": attributes["address_scope"], "zone": zone, "zone_status": attributes["zone_status"],
            "group": "zone:" + zone if zone else "scope:" + attributes["address_scope"],
            "group_label": zone or SCOPE_NAMES[attributes["address_scope"]],
            "critical": ip in self.critical, "findings": flags.get(ip, {"count": 0, "names": []}),
            "in_degree": graph.in_degree(ip), "out_degree": graph.out_degree(ip),
            "observations": attributes["incident_observations_by_class"],
            "sent_max": None if attributes["reported_sent_bytes_max"] is None else str(attributes["reported_sent_bytes_max"]),
            "received_max": None if attributes["reported_received_bytes_max"] is None else str(attributes["reported_received_bytes_max"]),
        }

    @staticmethod
    def _edge(attributes):
        src, dst, kind = (attributes[key] for key in ("src_ip", "dst_ip", "traffic_class"))
        return {
            "id": _edge_id(src, dst, kind), "source": src, "target": dst, "kind": kind,
            "count": attributes["event_count"], "ports": attributes["destination_ports"],
            "source_ports": attributes["source_ports"], "protocols": attributes["protocol_counts"],
            "services": attributes["service_counts"], "actions": attributes["action_counts"],
            "first_seen_at": attributes["first_seen_at"], "last_seen_at": attributes["last_seen_at"],
            "sent_max": None if attributes["reported_sent_bytes_max"] is None else str(attributes["reported_sent_bytes_max"]),
            "received_max": None if attributes["reported_received_bytes_max"] is None else str(attributes["reported_received_bytes_max"]),
            "new_edge": attributes.get("new_edge"),
            "historical_windows": attributes.get("historical_windows"),
            "finding_count": attributes["annotated_observations"], "zone_pairs": attributes["zone_pairs"],
        }

    def _fragment(self, graph, links, ips, flags):
        return {"nodes": [self._node(graph, ip, flags) for ip in dict.fromkeys(ips)],
                "edges": [self._edge(attributes) for attributes in links]}

    def _neighbors(self, graph, denied, root, depth, include_denied):
        seen_nodes = {root}
        seen_edges = set()
        queue = deque([(root, 0)])
        attempts = {}
        if include_denied:
            for (src, dst), edge in denied.items():
                attempts.setdefault(src, []).append(edge)
                if dst != src:
                    attempts.setdefault(dst, []).append(edge)
        while queue:
            current, level = queue.popleft()
            if level >= depth:
                continue
            links = [data for _, _, data in graph.out_edges(current, data=True)]
            links.extend(data for _, _, data in graph.in_edges(current, data=True))
            links.extend(attempts.get(current, ()))
            links.sort(key=lambda data: (data["traffic_class"] != "denied", -data["event_count"],
                                         data["src_ip"], data["dst_ip"]))
            for edge in links:
                src, dst, kind = (edge[key] for key in ("src_ip", "dst_ip", "traffic_class"))
                key = (src, dst, kind)
                if key in seen_edges:
                    continue
                seen_edges.add(key)
                other = dst if src == current else src
                if kind == "accepted" and other not in seen_nodes:
                    seen_nodes.add(other)
                    queue.append((other, level + 1))
                yield edge

    def route(self, action, params):
        if action == "metadata":
            return {"windows": self.windows, "default_window": self.default_window, **self.facets}
        if action not in ("overview", "search", "neighbors", "path", "edge"):
            raise RequestError("Unknown explorer endpoint", 404)
        start, graph, denied, flags = self._scope(params)
        if action == "overview":
            accepted = sum(data["event_count"] for _, _, data in graph.edges(data=True))
            attempts = sum(data["event_count"] for data in denied.values())
            counts = Counter(node["zone"] or SCOPE_NAMES[node["address_scope"]]
                             for _, node in graph.nodes(data=True))
            root = max(graph, key=lambda ip: (graph.degree(ip), ip in flags, ip), default=None)
            payload = {"root": root, "start": start, "end": start + WINDOW,
                       "totals": {"assets": len(graph), "accepted": accepted, "denied": attempts,
                                  "flagged": len(flags.keys() & set(graph))},
                       "groups": dict(counts)}
            if root is None:
                return payload | {"nodes": [], "edges": [], "next_offset": None}
            links = list(islice(self._neighbors(graph, denied, root, 1, params.get("attempts") == "1"),
                                PAGE_SIZE + 1))
            shown = links[:PAGE_SIZE]
            ips = [root, *(ip for edge in shown for ip in (edge["src_ip"], edge["dst_ip"]))]
            return payload | self._fragment(graph, shown, ips, flags) | {
                "next_offset": PAGE_SIZE if len(links) > PAGE_SIZE else None
            }
        if action == "search":
            term = params.get("q", "").strip().casefold()
            if not term or len(term) > 180:
                return {"results": []}
            matches = []
            for ip, node in graph.nodes(data=True):
                names = node["observed_hostnames"]
                if term in ip or any(term in name.casefold() for name in names):
                    rank = 0 if term == ip or any(term == n.casefold() for n in names) else 1
                    matches.append((rank, ip))
            return {"results": [self._node(graph, ip, flags) for _, ip in sorted(matches)[:14]]}
        if action == "neighbors":
            root = _ip(params.get("ip", ""), "ip")
            if root not in graph:
                raise RequestError("Asset is outside the selected time window and filters", 404)
            depth = _number(params.get("depth", "1"), "depth", 1, 4)
            offset = _number(params.get("offset", "0"), "offset", 0, 100000)
            links = list(islice(self._neighbors(graph, denied, root, depth, params.get("attempts") == "1"),
                                offset, offset + PAGE_SIZE + 1))
            shown = links[:PAGE_SIZE]
            ips = [root, *(ip for edge in shown for ip in (edge["src_ip"], edge["dst_ip"]))]
            return self._fragment(graph, shown, ips, flags) | {
                "next_offset": offset + PAGE_SIZE if len(links) > PAGE_SIZE else None,
            }
        if action == "path":
            src, dst = (_ip(params.get(key, ""), key) for key in ("source", "target"))
            if src not in graph or dst not in graph:
                raise RequestError("Both assets must be in the selected time window and filters", 404)
            try:
                path = nx.shortest_path(graph, src, dst)
            except nx.NetworkXNoPath:
                return {"path": [], "nodes": [], "edges": []}
            if len(path) > 250:
                raise RequestError("The path exceeds the map's asset limit. Narrow the query scope.", 422)
            return {"path": path} | self._fragment(
                graph, [graph.edges[a, b] for a, b in zip(path, path[1:])], path, flags
            )
        if action == "edge":
            src, dst = (_ip(params.get(key, ""), key) for key in ("source", "target"))
            kind = params.get("kind", "")
            if kind not in ("accepted", "denied"):
                raise RequestError("Edge kind must be accepted or denied")
            edge = graph.get_edge_data(src, dst) if kind == "accepted" else denied.get((src, dst))
            if edge is None:
                raise RequestError("Connection is outside the selected scope", 404)
            ids = edge["event_ids"][:8]
            placeholders = ",".join("?" for _ in ids)
            with closing(self._connect()) as db:
                records = db.execute(f"""
                    SELECT e.event_id, e.event_at, e.event_action, e.protocol, e.src_port,
                           e.dst_port, e.service, e.record_number, r.line_start, s.original_name, s.format,
                           s.sha256
                    FROM events e JOIN evidence r USING(source_sha256, record_number)
                    JOIN sources s ON s.sha256=e.source_sha256
                    WHERE e.event_id IN ({placeholders})
                    ORDER BY e.event_epoch, e.record_number
                """, ids)
                return self._edge(edge) | {"evidence": [dict(row) for row in records]}


def serve(explorer, frontend, port):
    frontend = Path(frontend).resolve()

    class Handler(BaseHTTPRequestHandler):
        def response(self, status, content, media_type):
            self.send_response(status)
            self.send_header("Content-Type", media_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(content)

        def json(self, status, value):
            self.response(status, json.dumps(value, separators=(",", ":")).encode(), "application/json")

        def do_GET(self):
            parsed = urlsplit(self.path)
            if self.headers.get("Host", "").split(":", 1)[0] not in ("127.0.0.1", "localhost"):
                self.json(403, {"error": "Use the loopback address for the local explorer"})
                return
            if parsed.path.startswith("/api/"):
                if not parsed.path.startswith("/api/v1/explorer/"):
                    self.json(404, {"error": "Unknown API route"})
                    return
                try:
                    raw = parse_qs(parsed.query, max_num_fields=20)
                    if any(len(value) != 1 for value in raw.values()):
                        raise RequestError("Each query parameter must occur once")
                    params = {key: values[0] for key, values in raw.items()}
                    self.json(200, explorer.route(parsed.path.rsplit("/", 1)[1], params))
                except RequestError as exc:
                    self.json(exc.status, {"error": str(exc)})
                except ValueError:
                    self.json(400, {"error": "Invalid explorer query"})
                return
            target = (frontend / unquote(parsed.path).lstrip("/")).resolve()
            if not target.is_relative_to(frontend):
                self.json(404, {"error": "File not found"})
                return
            if target == frontend:
                target = frontend / "index.html"
            if not target.is_file():
                self.json(404, {"error": "Build the frontend or use the Vite dev server"})
                return
            media_type = mimetypes.guess_type(target)[0] or "application/octet-stream"
            self.response(200, target.read_bytes(), media_type)

    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        print(f"NetScope Explorer at http://127.0.0.1:{server.server_port}", flush=True)
        server.serve_forever()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("--inventory", type=Path)
    parser.add_argument("--frontend", type=Path, default=Path(__file__).resolve().parents[1] / "explorer/dist")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    inventory = json.loads(args.inventory.read_text(encoding="utf-8")) if args.inventory else None
    try:
        serve(Explorer(args.database, inventory), args.frontend, args.port)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
