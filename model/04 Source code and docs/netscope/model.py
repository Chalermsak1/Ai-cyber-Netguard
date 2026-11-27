"""Typed known fields with the unmodified extracted fields retained alongside."""

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
COUNTERS = ("net_sentbytes", "net_recvbytes", "net_sentpkts", "net_rcvdpkts", "net_sessionduration")
LIFECYCLE = {"start", "timeout", "close", "server-rst", "client-rst", "ip-conn"}
KNOWN_FIELDS = set("""
itime adom_oid app_cat app_id app_name app_service data_parsername data_sourceid
data_sourcename data_sourcetype data_timestamp dst_geo dst_intf dst_ip dst_mac
dst_port epid euid event_action event_id event_message event_profile event_severity
event_subtype event_type host_hwvendor host_hwver host_ip host_location host_mac
host_name host_osfamily host_osname host_osver host_type loguid net_proto net_rcvdpkts
net_recvbytes net_sentbytes net_sentpkts net_sessionduration net_sessionid src_domain
src_geo src_intf src_ip src_mac src_natip src_natport src_port threat_action threat_id
threat_name threat_pattern threat_ref threat_severity threat_type
""".split())
RFC1918 = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
MAC = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
ICMP = {1, 58}


def timestamp(value) -> datetime:
    if isinstance(value, bool):
        raise ValueError("invalid timestamp")
    if isinstance(value, int) or isinstance(value, str) and re.fullmatch(r"-?[0-9]+", value):
        return EPOCH + timedelta(seconds=int(value))
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])", value
    ):
        raise ValueError("timestamp requires epoch seconds or RFC3339 with offset")
    return datetime.fromisoformat(value[:-1] + "+00:00" if value[-1] in "Zz" else value).astimezone(timezone.utc)


def utc_string(seconds: int | None) -> str | None:
    if seconds is None:
        return None
    try:
        return (EPOCH + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")
    except OverflowError:
        return None  # An aligned window can extend beyond ISO year 1 or 9999.


def bounded_integer(value, maximum: int) -> int:
    if isinstance(value, bool) or not (
        isinstance(value, int) or isinstance(value, str) and re.fullmatch(r"[0-9]+", value)
    ):
        raise ValueError("expected a nonnegative integer")
    value = int(value)
    if not 0 <= value <= maximum:
        raise ValueError("integer out of range")
    return value


def ip_address(value) -> str:
    if not isinstance(value, str) or "%" in value:
        raise ValueError("expected an IP address string without a scope ID")
    return str(ipaddress.ip_address(value))


def text_value(value) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("expected nonempty text")
    value.encode("utf-8")
    return value


def identifier(value) -> str:
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return text_value(value)


def address_scope(ip: str) -> str:
    address = ipaddress.ip_address(ip)
    if any(address in network for network in RFC1918):
        return "rfc1918"
    if address.version == 6 and address in ipaddress.ip_network("fc00::/7"):
        return "unique_local"
    if address.is_global and not address.is_multicast:
        return "global_unicast"
    return "other_special"


def traffic_class(event_type: str, subtype: str, action: str) -> str:
    if (event_type, subtype) == ("traffic", "forward"):
        if action == "accept":
            return "accepted"
        if action == "deny":
            return "denied"
        if action in LIFECYCLE:
            return "lifecycle"
        return "unclassified"
    return "security" if event_type == "utm" else "unclassified"


def is_annotated(fields: dict) -> bool:
    return any(key.startswith("threat_") and value not in (None, "") for key, value in fields.items())


@dataclass
class Normalization:
    event: dict
    errors: list[str]
    warnings: list[str]


def normalize(fields: dict) -> Normalization:
    errors = []
    warnings = []

    def read(key, converter, *, required=False, warn_missing=False):
        value = fields.get(key)
        if value is None or value == "":
            if required:
                errors.append(f"missing:{key}")
            elif warn_missing:
                warnings.append(f"missing:{key}")
            return None
        try:
            return converter(value)
        except (ValueError, OverflowError):
            (errors if required else warnings).append(f"invalid:{key}")
            return None

    event_time = read("data_timestamp", timestamp, required=True)
    export_time = read("itime", timestamp, warn_missing=True)
    event = {
        "event_epoch": (event_time - EPOCH) // timedelta(seconds=1) if event_time else None,
        "itime_epoch": (export_time - EPOCH) // timedelta(seconds=1) if export_time else None,
        "src_ip": read("src_ip", ip_address, required=True),
        "dst_ip": read("dst_ip", ip_address, required=True),
        "protocol": read("net_proto", lambda v: bounded_integer(v, 255), required=True),
        "device_id": read("data_sourceid", identifier, required=True),
        "loguid": read("loguid", identifier),
        "session_id": read("net_sessionid", identifier),
        "host_ip": read("host_ip", ip_address),
        "src_nat_ip": read("src_natip", ip_address),
        "dst_nat_ip": read("dst_natip", ip_address),
        "service": read("app_service", text_value),
    }
    for field in ("event_type", "event_subtype", "event_action"):
        event[field] = read(field, lambda v: text_value(v).strip().lower(), required=True)
    for field in ("src_port", "dst_port", "src_natport", "dst_natport"):
        event[field] = read(field, lambda v: bounded_integer(v, 65535))
    for field in COUNTERS:
        event[field] = read(field, lambda v: bounded_integer(v, (1 << 63) - 1))
    for field in ("src_mac", "dst_mac", "host_mac"):
        value = read(field, text_value)
        if value is not None and not MAC.fullmatch(value):
            warnings.append(f"invalid:{field}")
    if event["protocol"] in ICMP and (event["src_port"] is not None or event["dst_port"] is not None):
        warnings.append("unexpected_transport_ports_for_icmp")
        event["src_port"] = event["dst_port"] = None
    if event["protocol"] in {6, 17}:
        for port in ("src_port", "dst_port"):
            if event[port] is None and fields.get(port) in (None, ""):
                warnings.append(f"missing:{port}")

    if not errors:
        event["traffic_class"] = traffic_class(event["event_type"], event["event_subtype"],
                                               event["event_action"])
        threat_action = fields.get("threat_action")
        if (event["traffic_class"] == "accepted" and isinstance(threat_action, str)
                and threat_action.strip().lower() in {"block", "blocked", "deny", "denied", "drop", "dropped"}):
            event["traffic_class"] = "security"
            warnings.append("accept_conflicts_with_threat_block")
        if event["traffic_class"] == "unclassified":
            warnings.append("unclassified_traffic")
        event["event_at"] = event_time.isoformat().replace("+00:00", "Z")
        event["export_itime_at"] = export_time.isoformat().replace("+00:00", "Z") if export_time else None
        event["has_threat_annotation"] = int(is_annotated(fields))
    return Normalization(event, errors, warnings)
