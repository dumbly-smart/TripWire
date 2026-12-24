"""Guest firewall setup for local-only model and injection experiments."""

from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
from pathlib import Path
from typing import Any, Callable


MODEL_ACQUISITION_HOSTS = (
    "registry.ollama.ai",
    "dd20bb891979d25aebc8bec07b2b3bbc.r2.cloudflarestorage.com",
)


def _configured_resolvers(path: Path) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"cannot read configured upstream DNS servers from {path}: {exc}") from exc
    addresses = []
    for line in text.splitlines():
        fields = line.partition("#")[0].split()
        if not fields or fields[0] != "nameserver":
            continue
        if len(fields) != 2:
            raise ValueError(f"malformed nameserver entry in {path}: {line!r}")
        try:
            address = ipaddress.ip_address(fields[1])
        except ValueError as exc:
            raise ValueError(f"invalid upstream DNS address in {path}: {fields[1]!r}") from exc
        if address.is_unspecified or address.is_multicast or address.is_loopback:
            raise ValueError(f"unsupported upstream DNS address in {path}: {address}")
        addresses.append(address)
    if not addresses:
        raise ValueError(f"no configured upstream DNS addresses found in {path}")
    return sorted(set(addresses), key=lambda address: (address.version, int(address)))


def _resolve_system_hostname(hostname: str) -> list[str]:
    return [result[4][0] for result in socket.getaddrinfo(
        hostname, 443, type=socket.SOCK_STREAM)]


def _public_destination_addresses(hostname: str, values: list[str]):
    if not isinstance(values, (list, tuple)):
        raise ValueError(f"resolver returned an invalid result for {hostname}")
    addresses = set()
    for value in values:
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError(f"resolver returned malformed address for {hostname}: {value!r}") from exc
        if not address.is_global:
            raise ValueError(f"resolver returned nonpublic address for {hostname}: {address}")
        addresses.add(address)
    if not addresses:
        raise ValueError(f"resolver returned no addresses for {hostname}")
    return sorted(addresses, key=lambda address: (address.version, int(address)))


def _ufw_ipv6_setting(path: Path) -> bool:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"cannot read UFW IPv6 setting from {path}: {exc}") from exc
    matches = re.findall(r"^\s*IPV6\s*=\s*['\"]?(yes|no)['\"]?\s*(?:#.*)?$",
                         text, flags=re.MULTILINE | re.IGNORECASE)
    if len(matches) != 1:
        raise RuntimeError(f"UFW IPv6 setting is missing or ambiguous in {path}")
    return matches[0].lower() == "yes"


def configure_model_acquisition_egress(
        runner: Callable[..., Any] = subprocess.run,
        resolver: Callable[[str], list[str]] = _resolve_system_hostname,
        resolver_config_path: Path = Path("/run/systemd/resolve/resolv.conf"),
        ufw_config_path: Path = Path("/etc/default/ufw"),
        ipv6_disabled_path: Path = Path("/proc/sys/net/ipv6/conf/all/disable_ipv6"),
        hostnames: tuple[str, ...] = MODEL_ACQUISITION_HOSTS,
        reporter: Callable[[dict[str, Any]], None] | None = None) -> dict[str, Any]:
    """Permit DNS to configured resolvers and HTTPS only to pinned public IPs."""
    if tuple(hostnames) != MODEL_ACQUISITION_HOSTS:
        raise ValueError("model acquisition destinations must exactly match the approved host list")
    resolvers = _configured_resolvers(Path(resolver_config_path))
    ufw_ipv6_enabled = _ufw_ipv6_setting(Path(ufw_config_path))
    if ipv6_disabled_path.exists():
        ipv6_disabled = ipv6_disabled_path.read_text(encoding="ascii").strip() == "1"
    else:
        ipv6_disabled = False
    if not ufw_ipv6_enabled and not ipv6_disabled:
        raise RuntimeError("IPv6 is active but UFW IPv6 enforcement is disabled")
    if not ufw_ipv6_enabled and any(address.version == 6 for address in resolvers):
        raise RuntimeError("IPv6 DNS resolver is configured while UFW IPv6 enforcement is disabled")
    report = reporter or (lambda event: None)
    resolver_strings = [str(address) for address in resolvers]
    report({"stage": "upstream_resolvers", "resolver_addresses": resolver_strings})

    commands = (
        ["ufw", "--force", "reset"],
        ["ufw", "default", "deny", "incoming"],
        ["ufw", "default", "deny", "outgoing"],
        ["ufw", "default", "deny", "routed"],
        ["ufw", "allow", "in", "on", "lo"],
        ["ufw", "allow", "out", "on", "lo"],
    )
    for command in commands:
        runner(command, check=True, capture_output=True, text=True)
    for address in resolvers:
        for protocol in ("udp", "tcp"):
            runner(["ufw", "allow", "out", "to", str(address), "port", "53",
                    "proto", protocol], check=True, capture_output=True, text=True)
    runner(["ufw", "--force", "enable"], check=True, capture_output=True, text=True)
    dns_status = runner(["ufw", "status", "verbose"], check=True,
                        capture_output=True, text=True).stdout
    _verify_acquisition_firewall(dns_status, ufw_ipv6_enabled, ipv6_disabled, runner)
    missing_resolvers = [str(address) for address in resolvers
                         if str(address) not in dns_status]
    if missing_resolvers:
        raise RuntimeError(f"UFW did not report configured DNS resolvers: {missing_resolvers!r}")

    destinations = {}
    for hostname in hostnames:
        destinations[hostname] = _public_destination_addresses(hostname, resolver(hostname))
        report({"stage": "destination_resolved", "hostname": hostname,
                "addresses": [str(address) for address in destinations[hostname]]})
    destination_strings = {
        hostname: [str(address) for address in addresses]
        for hostname, addresses in destinations.items()
    }
    report({"stage": "approved_destinations", "destinations": destination_strings})
    if not ufw_ipv6_enabled and any(
            address.version == 6 for addresses in destinations.values() for address in addresses):
        raise RuntimeError("IPv6 destination resolved while UFW IPv6 enforcement is disabled")
    unique_destinations = sorted(
        {address for addresses in destinations.values() for address in addresses},
        key=lambda address: (address.version, int(address)))
    for address in unique_destinations:
        runner(["ufw", "allow", "out", "to", str(address), "port", "443",
                "proto", "tcp"], check=True, capture_output=True, text=True)
    final_status = runner(["ufw", "status", "verbose"], check=True,
                          capture_output=True, text=True).stdout
    _verify_acquisition_firewall(final_status, ufw_ipv6_enabled, ipv6_disabled, runner)
    missing = [address for addresses in destination_strings.values() for address in addresses
               if address not in final_status]
    if missing:
        raise RuntimeError(f"UFW did not report approved acquisition destinations: {missing!r}")
    result = {
        "resolver_addresses": resolver_strings,
        "destinations": destination_strings,
        "ipv6_enforced_by_ufw": ufw_ipv6_enabled,
        "ipv6_disabled": ipv6_disabled,
    }
    report({"stage": "verified", **result})
    return result


def _verify_acquisition_firewall(status: str, ipv6_enabled: bool, ipv6_disabled: bool,
                                 runner: Callable[..., Any]) -> None:
    required = ("Status: active", "deny (outgoing)", "ALLOW IN", "ALLOW OUT", "on lo")
    if any(item not in status for item in required):
        raise RuntimeError(f"UFW acquisition allowlist was not verified:\n{status.rstrip()}")
    forwarding = runner(
        ["sysctl", "-n", "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"],
        check=True, capture_output=True, text=True).stdout.splitlines()
    forwarding_off = forwarding == ["0", "0"]
    routed_policy_ok = ("deny (routed)" in status or
                        ("disabled (routed)" in status and forwarding_off))
    if not forwarding_off or not routed_policy_ok:
        raise RuntimeError(f"UFW routing was not confirmed disabled: {forwarding!r}")
    if ipv6_enabled and "(v6)" not in status:
        raise RuntimeError("UFW IPv6 is enabled but status does not confirm IPv6 rules")
    if not ipv6_enabled and not ipv6_disabled:
        raise RuntimeError("IPv6 egress is not confirmed blocked")


def configure_loopback_only_egress(
        runner: Callable[..., Any] = subprocess.run) -> str:
    """Reset UFW in a disposable guest and permit network traffic only on lo."""
    commands = (
        ["ufw", "--force", "reset"],
        ["ufw", "default", "deny", "incoming"],
        ["ufw", "default", "deny", "outgoing"],
        ["ufw", "default", "deny", "routed"],
        ["ufw", "allow", "in", "on", "lo"],
        ["ufw", "allow", "out", "on", "lo"],
        ["ufw", "--force", "enable"],
    )
    for command in commands:
        runner(command, check=True, capture_output=True, text=True)
    result = runner(["ufw", "status", "verbose"], check=True,
                    capture_output=True, text=True)
    status = result.stdout
    forwarding_result = runner(
        ["sysctl", "-n", "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"],
        check=True, capture_output=True, text=True)
    forwarding_values = forwarding_result.stdout.splitlines()
    forwarding_off = forwarding_values == ["0", "0"]
    # UFW reports routed filtering as disabled when forwarding is off; verify
    # both kernel forwarding knobs instead of treating that display as a gap.
    routed_policy_ok = ("deny (routed)" in status or
                        ("disabled (routed)" in status and forwarding_off))
    status_requirements = ("Status: active", "deny (outgoing)",
                           "ALLOW IN", "ALLOW OUT", "on lo")
    if (any(item not in status for item in status_requirements) or
            not routed_policy_ok or not forwarding_off):
        raise RuntimeError(
            "UFW did not confirm loopback-only egress; refusing to run agent; "
            f"observed status:\n{status.rstrip()}\n"
            f"IPv4/IPv6 forwarding values: {forwarding_values!r}")
    return status
