"""Evaluate synthetic traffic cases against an ordered firewall policy."""
import argparse
import ipaddress
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

PROTOCOLS = {"tcp", "udp", "icmp"}


def require_keys(value, required, optional=()):
    missing = required - value.keys() if isinstance(value, dict) else required
    if not isinstance(value, dict) or missing:
        raise ValueError(f"expected object with fields {', '.join(sorted(required))}")
    extra = value.keys() - required - set(optional)
    if extra:
        raise ValueError(f"unknown fields: {', '.join(sorted(extra))}")


def label(value):
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise ValueError("labels must be nonempty printable text")
    return value


def port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("port must be an integer from 1 through 65535")
    return value


def choice(value, allowed):
    if not isinstance(value, str) or value not in allowed:
        raise ValueError(f"expected one of: {', '.join(sorted(allowed))}")
    return value


def addresses(value, *, network=False):
    if not isinstance(value, str):
        raise ValueError("address or network must be a string")
    if network:
        if value == "any":
            return None
        if "/" not in value:
            raise ValueError("network must use CIDR notation or 'any'")
        return ipaddress.ip_network(value, strict=True)
    return ipaddress.ip_address(value)


@dataclass(frozen=True)
class Rule:
    name: str
    action: str
    protocol: str
    source: object
    destination: object
    ports: frozenset = field(default_factory=frozenset)

    def matches(self, case):
        return (
            (self.protocol == "any" or self.protocol == case.protocol)
            and (self.source is None or case.source in self.source)
            and (self.destination is None or case.destination in self.destination)
            and (not self.ports or case.destination_port in self.ports)
        )


@dataclass(frozen=True)
class Case:
    name: str
    protocol: str
    source: object
    destination: object
    expected: str
    destination_port: int | None = None


def rule_from_json(value):
    require_keys(value, {"name", "action", "protocol", "source", "destination"}, {"destination_ports"})
    protocol = choice(value["protocol"], PROTOCOLS | {"any"})
    ports = value.get("destination_ports", [])
    if not isinstance(ports, list):
        raise ValueError("destination_ports must be a list of integers")
    if "destination_ports" in value and (not ports or protocol not in {"tcp", "udp"}):
        raise ValueError("destination_ports must be nonempty and only applies to tcp or udp")
    source = addresses(value["source"], network=True)
    destination = addresses(value["destination"], network=True)
    if source and destination and source.version != destination.version:
        raise ValueError("rule source and destination networks must use the same IP version")
    return Rule(label(value["name"]), choice(value["action"], {"allow", "deny"}),
                protocol, source, destination, frozenset(port(p) for p in ports))


def case_from_json(value):
    require_keys(value, {"name", "protocol", "source", "destination", "expected"}, {"destination_port"})
    protocol = choice(value["protocol"], PROTOCOLS)
    destination_port = value.get("destination_port")
    if protocol in {"tcp", "udp"}:
        destination_port = port(destination_port)
    elif "destination_port" in value:
        raise ValueError("ICMP cases cannot specify a port")
    source = addresses(value["source"])
    destination = addresses(value["destination"])
    if source.version != destination.version:
        raise ValueError("case source and destination must use the same IP version")
    return Case(label(value["name"]), protocol, source, destination,
                choice(value["expected"], {"allow", "deny"}), destination_port)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def load_rows(path, parser, *, nonempty=False):
    try:
        values = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        if not isinstance(values, list) or (nonempty and not values):
            raise ValueError("expected a nonempty JSON array" if nonempty else "expected a JSON array")
        result = []
        names = set()
        for line, row in enumerate(values, 1):
            try:
                item = parser(row)
                if item.name in names:
                    raise ValueError(f"duplicate name {item.name!r}")
                names.add(item.name)
                result.append(item)
            except ValueError as error:
                raise ValueError(f"item {line}: {error}") from error
        return result
    except (OSError, ValueError) as error:
        raise ValueError(f"{path}: {error}") from error


def decide(rules, case):
    for index, rule in enumerate(rules, 1):
        if rule.matches(case):
            return rule.action, f"rule {index}: {rule.name}"
    return "deny", "default deny"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path)
    parser.add_argument("cases", type=Path)
    args = parser.parse_args(argv)
    try:
        rules = load_rows(args.policy, rule_from_json)
        cases = load_rows(args.cases, case_from_json, nonempty=True)
    except ValueError as error:
        print(f"Input error: {error}", file=sys.stderr)
        return 2
    failures = 0
    for case in cases:
        actual, reason = decide(rules, case)
        good = actual == case.expected
        failures += not good
        print(f"{'PASS' if good else 'FAIL'} {case.name}: expected={case.expected} actual={actual} ({reason})")
    print(f"{len(cases) - failures}/{len(cases)} cases passed")
    return int(failures > 0)


if __name__ == "__main__":
    sys.exit(main())
