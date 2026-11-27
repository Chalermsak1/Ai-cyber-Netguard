"""Classify assets using explicit inventory and firewall metadata."""

import ipaddress
import re
from functools import lru_cache

from .model import address_scope, ip_address, text_value

ROLE = re.compile(r"\((lan|wan|dmz|undefined)\)$", re.IGNORECASE)


class Classifier:
    def __init__(self, config=None):
        if config is None:
            config = {}
        if not isinstance(config, dict):
            raise ValueError("classification config must be an object")
        unknown = config.keys() - {"assets", "cidr_zones", "interface_zones", "device_interface_zones"}
        if unknown:
            raise ValueError(f"unknown classification config keys: {', '.join(sorted(unknown))}")

        def mapping(key):
            value = config.get(key, {})
            if not isinstance(value, dict):
                raise ValueError(f"{key} must be an object")
            return value

        self.assets = {}
        for ip, asset in mapping("assets").items():
            if not isinstance(asset, dict) or asset.keys() - {"id", "type", "zone"}:
                raise ValueError("asset entries accept id, type and zone")
            canonical = ip_address(ip)
            if canonical in self.assets:
                raise ValueError(f"duplicate canonical asset IP: {canonical}")
            self.assets[canonical] = {key: text_value(value) for key, value in asset.items()}
        self.interfaces = {text_value(name): text_value(zone)
                           for name, zone in mapping("interface_zones").items()}
        self.device_interfaces = {}
        for device, interfaces in mapping("device_interface_zones").items():
            if not isinstance(interfaces, dict):
                raise ValueError("device_interface_zones values must be objects")
            for name, zone in interfaces.items():
                self.device_interfaces[(text_value(device), text_value(name))] = text_value(zone)
        networks = [(ipaddress.ip_network(network), text_value(zone))
                    for network, zone in mapping("cidr_zones").items()]
        if len({network for network, _ in networks}) != len(networks):
            raise ValueError("duplicate canonical CIDR")
        self.networks = sorted(networks, key=lambda entry: -entry[0].prefixlen)
        self._ip_class = lru_cache(maxsize=65536)(self._classify_ip)

    def _classify_ip(self, ip):
        address = ipaddress.ip_address(ip)
        for network, zone in self.networks:
            if address in network:
                return address_scope(ip), zone
        return address_scope(ip), None

    def endpoint(self, ip, device, interface, observed_host):
        scope, cidr_zone = self._ip_class(ip)
        interface = interface if isinstance(interface, str) else None
        role_match = ROLE.search(interface or "")
        role = role_match[1].lower() if role_match else None
        asset = self.assets.get(ip, {})
        choices = (
            (asset.get("zone"), "asset_inventory"),
            (cidr_zone, "cidr_mapping"),
            (self.device_interfaces.get((device, interface)), "device_interface_mapping"),
            (self.interfaces.get(interface), "interface_mapping"),
        )
        zone, zone_source = next(((zone, source) for zone, source in choices if zone), (None, None))
        observed_type = observed_host.get("host_type")
        observed_type = observed_type if isinstance(observed_type, str) and observed_type.strip() else None
        return {
            "address_scope": scope,
            "interface": interface,
            "interface_role": role,
            "zone": zone,
            "zone_source": zone_source,
            "asset_id": asset.get("id"),
            "asset_type": asset.get("type") or observed_type,
            "asset_type_source": ("asset_inventory" if asset.get("type")
                                  else "observed_host_metadata" if observed_type else None),
        }

    def classify(self, event, fields):
        src = self.endpoint(event["src_ip"], event["device_id"], fields.get("src_intf"),
                            fields if event["host_ip"] == event["src_ip"] else {})
        dst = self.endpoint(event["dst_ip"], event["device_id"], fields.get("dst_intf"),
                            fields if event["host_ip"] == event["dst_ip"] else {})
        cross_zone = (int(src["zone"] != dst["zone"]) if src["zone"] and dst["zone"] else None)
        return src, dst, cross_zone
