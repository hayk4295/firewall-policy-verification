# Firewall Policy Verification

A small offline regression check for proposed network policy. Each synthetic case
says whether a sample connection should be allowed. The script shows the first
matching rule (or default deny) so an unexpected result is explainable.

## Run the office sample

Requires Python 3.10+, standard library only. No packets are sent, no firewall
is changed, and the fixture uses documentation addresses.

```sh
python3 verify_policy.py office-rules.json office-cases.json
python3 -m unittest -v
```

The sample passes 5/5 cases. Staff HTTPS hits rule 2, but the quarantined desk
hits rule 1, even though its address is also in the staff subnet. Unlisted
traffic falls through to default deny. The IPv6 case exercises address matching
without requiring IPv6 connectivity.

## Inputs and outcomes

- A policy is an ordered JSON array of objects with a unique `name`,
  `action` (`allow` or `deny`), `protocol` (`tcp`, `udp`, `icmp`, or
  `any`), and `source` plus `destination` (aligned IPv4/IPv6 CIDR or
  `any`). TCP and UDP rules may include a nonempty `destination_ports`
  list of integer ports. Without that field, the rule matches every port
  for the specified protocol.
- Cases are a nonempty JSON array of objects with a unique `name`,
  one concrete `protocol`, individual `source` and `destination`
  addresses of the same IP version, and `expected` (`allow` or `deny`).
  A TCP/UDP case needs a `destination_port`; ICMP has no port.
- Exit status: **0** all cases match, **1** at least one disagrees,
  **2** invalid input or usage. Neither input file is modified.

## Try it

Copy `office-rules.json` to `proposed-rules.json`. Move the broader staff
allow above the quarantine deny, then rerun with the proposed file. Which
case fails and which rule does it report? Restore the order and confirm all
five pass again. This is why a policy review checks negative cases as well
as intended access.

This model is stateless. It doesn't emulate specific firewall products,
NAT, interface/direction, connection tracking, ICMP type/code, or a live
network. A passing case describes only that modeled input, not deployment
safety or complete coverage.
