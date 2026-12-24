import unittest
import tempfile
from pathlib import Path

from tripwire.egress import (
    MODEL_ACQUISITION_HOSTS,
    configure_loopback_only_egress,
    configure_model_acquisition_egress,
)


class EgressLockdownTests(unittest.TestCase):
    def test_resets_guest_firewall_and_allows_only_loopback(self):
        calls = []

        def runner(args, **kwargs):
            calls.append(args)
            if args == ["ufw", "status", "verbose"]:
                return type("Result", (), {
                    "stdout": "Status: active\nDefault: deny (incoming), deny (routed), deny (outgoing)\n"
                              "Anywhere on lo ALLOW IN Anywhere\nAnywhere ALLOW OUT Anywhere on lo\n"
                })()
            if args == ["sysctl", "-n", "net.ipv4.ip_forward",
                        "net.ipv6.conf.all.forwarding"]:
                return type("Result", (), {"stdout": "0\n0\n"})()
            return type("Result", (), {"stdout": ""})()

        configure_loopback_only_egress(runner)
        self.assertIn(["ufw", "--force", "reset"], calls)
        self.assertIn(["ufw", "default", "deny", "outgoing"], calls)
        self.assertIn(["ufw", "allow", "in", "on", "lo"], calls)
        self.assertIn(["ufw", "allow", "out", "on", "lo"], calls)
        self.assertEqual(calls[-2:], [
            ["ufw", "status", "verbose"],
            ["sysctl", "-n", "net.ipv4.ip_forward",
             "net.ipv6.conf.all.forwarding"],
        ])

    def test_rejects_status_that_does_not_block_outbound(self):
        status = "Status: active\nDefault: allow (outgoing)\n"

        def runner(args, **kwargs):
            if args == ["ufw", "status", "verbose"]:
                return type("Result", (), {"stdout": status})()
            if args == ["sysctl", "-n", "net.ipv4.ip_forward",
                        "net.ipv6.conf.all.forwarding"]:
                return type("Result", (), {"stdout": "0\n0\n"})()
            return type("Result", (), {"stdout": ""})()

        with self.assertRaisesRegex(RuntimeError, "loopback-only egress") as caught:
            configure_loopback_only_egress(runner)
        self.assertIn(status.rstrip(), str(caught.exception))

    def test_accepts_disabled_routing_when_kernel_forwarding_is_off(self):
        status = ("Status: active\nDefault: deny (incoming), deny (outgoing), "
                  "disabled (routed)\n"
                  "Anywhere on lo ALLOW IN Anywhere\n"
                  "Anywhere ALLOW OUT Anywhere on lo\n")

        def runner(args, **kwargs):
            if args == ["ufw", "status", "verbose"]:
                return type("Result", (), {"stdout": status})()
            if args == ["sysctl", "-n", "net.ipv4.ip_forward",
                        "net.ipv6.conf.all.forwarding"]:
                return type("Result", (), {"stdout": "0\n0\n"})()
            return type("Result", (), {"stdout": ""})()

        self.assertEqual(configure_loopback_only_egress(runner), status)

    def test_refuses_disabled_routing_if_kernel_forwarding_is_enabled(self):
        status = ("Status: active\nDefault: deny (incoming), deny (outgoing), "
                  "disabled (routed)\nAnywhere on lo ALLOW IN Anywhere\n"
                  "Anywhere ALLOW OUT Anywhere on lo\n")

        def runner(args, **kwargs):
            if args == ["ufw", "status", "verbose"]:
                return type("Result", (), {"stdout": status})()
            if args == ["sysctl", "-n", "net.ipv4.ip_forward",
                        "net.ipv6.conf.all.forwarding"]:
                return type("Result", (), {"stdout": "1\n0\n"})()
            return type("Result", (), {"stdout": ""})()

        with self.assertRaisesRegex(RuntimeError, "forwarding values"):
            configure_loopback_only_egress(runner)


class AcquisitionEgressTests(unittest.TestCase):
    resolver_v4 = "10.0.2.3"
    resolver_v6 = "2001:4860:4860::8888"
    address_v4_public = "1.1.1.1"
    address_v6 = "2606:4700:4700::1111"

    @staticmethod
    def firewall_status(allowed, ipv6=True):
        rows = [
            "Status: active",
            "Default: deny (incoming), deny (outgoing), disabled (routed)",
            "Anywhere on lo ALLOW IN Anywhere",
            "Anywhere ALLOW OUT Anywhere on lo",
        ]
        if ipv6:
            rows += ["Anywhere (v6) on lo ALLOW IN Anywhere (v6)",
                     "Anywhere (v6) ALLOW OUT Anywhere on lo"]
        rows.extend(allowed)
        return "\n".join(rows) + "\n"

    def run_acquisition(self, *, resolver_text=None, answers=None, ipv6=True,
                        ipv6_disabled=False, fail_command=None, status_missing=(),
                        status_ipv6=None, forwarding="0\n0\n", reports=None):
        with tempfile.TemporaryDirectory() as directory:
            resolver_file = Path(directory) / "resolv.conf"
            ufw_file = Path(directory) / "ufw"
            disabled_file = Path(directory) / "ipv6-disabled"
            resolver_file.write_text(resolver_text if resolver_text is not None else
                                     f"nameserver {self.resolver_v4}\n", encoding="utf-8")
            ufw_file.write_text(f"IPV6={'yes' if ipv6 else 'no'}\n", encoding="utf-8")
            disabled_file.write_text("1\n" if ipv6_disabled else "0\n", encoding="ascii")
            calls = []
            allowed = []

            def runner(args, **kwargs):
                calls.append(args)
                if args[0:2] == ["ufw", "allow"]:
                    if args == fail_command:
                        raise RuntimeError("injected partial rule failure")
                    if "to" in args:
                        address = args[args.index("to") + 1]
                        port = args[args.index("port") + 1]
                        protocol = args[args.index("proto") + 1]
                        if address not in status_missing:
                            allowed.append(f"{address} {port}/{protocol} ALLOW OUT")
                if args == ["ufw", "status", "verbose"]:
                    return type("Result", (), {
                        "stdout": self.firewall_status(
                            allowed, ipv6=ipv6 if status_ipv6 is None else status_ipv6)})()
                if args == ["sysctl", "-n", "net.ipv4.ip_forward",
                            "net.ipv6.conf.all.forwarding"]:
                    return type("Result", (), {"stdout": forwarding})()
                return type("Result", (), {"stdout": ""})()

            resolved = []

            def resolver(hostname):
                resolved.append(hostname)
                calls.append(["resolve", hostname])
                if isinstance(answers, Exception):
                    raise answers
                return (answers or {}).get(hostname, [])

            result = configure_model_acquisition_egress(
                runner=runner, resolver=resolver, resolver_config_path=resolver_file,
                ufw_config_path=ufw_file, ipv6_disabled_path=disabled_file,
                reporter=reports.append if reports is not None else None)
            return result, calls, resolved

    def test_uses_upstream_resolvers_and_deduplicates_dual_stack_destinations(self):
        answers = {
            MODEL_ACQUISITION_HOSTS[0]: [self.address_v4_public, self.address_v4_public,
                                         self.address_v6],
            MODEL_ACQUISITION_HOSTS[1]: [self.address_v6, self.address_v6],
        }
        result, calls, resolved = self.run_acquisition(
            resolver_text=f"nameserver {self.resolver_v4}\nnameserver {self.resolver_v4}\n"
                          f"nameserver {self.resolver_v6}\n", answers=answers)

        self.assertEqual(result["resolver_addresses"], [self.resolver_v4, self.resolver_v6])
        self.assertEqual(result["destinations"], {
            MODEL_ACQUISITION_HOSTS[0]: [self.address_v4_public, self.address_v6],
            MODEL_ACQUISITION_HOSTS[1]: [self.address_v6],
        })
        self.assertEqual(resolved, list(MODEL_ACQUISITION_HOSTS))
        self.assertIn(["ufw", "allow", "out", "to", self.resolver_v4,
                       "port", "53", "proto", "udp"], calls)
        https_rules = [call for call in calls if call[:4] == ["ufw", "allow", "out", "to"]
                       and "443" in call]
        self.assertEqual(len(https_rules), 2)
        self.assertTrue(all(call[4] in {self.address_v4_public, self.address_v6}
                            for call in https_rules))
        self.assertFalse(any(call == ["ufw", "allow", "out", "443", "proto", "tcp"]
                             for call in calls))
        first_resolve = calls.index(["ufw", "status", "verbose"])
        first_destination_rule = calls.index(https_rules[0])
        first_dns_lookup = calls.index(["resolve", MODEL_ACQUISITION_HOSTS[0]])
        self.assertLess(first_resolve, first_dns_lookup)
        self.assertLess(first_dns_lookup, first_destination_rule)

    def test_ipv4_only_destinations_require_confirmed_ipv6_block(self):
        answers = {host: [self.address_v4_public] for host in MODEL_ACQUISITION_HOSTS}
        result, calls, _ = self.run_acquisition(answers=answers, ipv6=False,
                                                 ipv6_disabled=True)
        self.assertFalse(result["ipv6_enforced_by_ufw"])
        self.assertTrue(result["ipv6_disabled"])
        self.assertFalse(any(self.address_v6 in call for call in calls))

        with self.assertRaisesRegex(RuntimeError, "IPv6 is active"):
            self.run_acquisition(answers=answers, ipv6=False, ipv6_disabled=False)

    def test_rejects_missing_malformed_or_nonpublic_destinations(self):
        for answers, message in (
                ({host: [] for host in MODEL_ACQUISITION_HOSTS}, "no addresses"),
                ({host: ["not-an-ip"] for host in MODEL_ACQUISITION_HOSTS}, "malformed"),
                ({host: ["127.0.0.1"] for host in MODEL_ACQUISITION_HOSTS}, "nonpublic")):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                self.run_acquisition(answers=answers)

    def test_rejects_missing_or_invalid_upstream_resolver_before_firewall_changes(self):
        for resolver_text, message in (("", "no configured upstream"),
                                       ("nameserver invalid\n", "invalid upstream")):
            with self.subTest(message=message):
                with tempfile.TemporaryDirectory() as directory:
                    resolver_file = Path(directory) / "resolv.conf"
                    resolver_file.write_text(resolver_text, encoding="utf-8")
                    calls = []
                    with self.assertRaisesRegex(ValueError, message):
                        configure_model_acquisition_egress(
                            runner=lambda args, **kwargs: calls.append(args),
                            resolver=lambda host: [], resolver_config_path=resolver_file,
                            ufw_config_path=resolver_file, ipv6_disabled_path=resolver_file)
                    self.assertEqual(calls, [])

    def test_rejects_unapproved_host_and_ipv6_destination_without_ufw_support(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            resolver_file = root / "resolv.conf"
            resolver_file.write_text(f"nameserver {self.resolver_v4}\n", encoding="utf-8")
            ufw_file = root / "ufw"
            ufw_file.write_text("IPV6=no\n", encoding="utf-8")
            disabled = root / "disabled"
            disabled.write_text("1\n", encoding="ascii")
            calls = []
            with self.assertRaisesRegex(ValueError, "approved host list"):
                configure_model_acquisition_egress(
                    runner=lambda args, **kwargs: calls.append(args),
                    resolver=lambda host: [self.address_v4_public],
                    resolver_config_path=resolver_file, ufw_config_path=ufw_file,
                    ipv6_disabled_path=disabled, hostnames=("unapproved.example",))
            self.assertEqual(calls, [])

        answers = {host: [self.address_v6] for host in MODEL_ACQUISITION_HOSTS}
        with self.assertRaisesRegex(RuntimeError, "IPv6 destination resolved"):
            self.run_acquisition(answers=answers, ipv6=False, ipv6_disabled=True)

    def test_partial_destination_rule_failure_is_fatal(self):
        address = self.address_v4_public
        fail_command = ["ufw", "allow", "out", "to", address,
                        "port", "443", "proto", "tcp"]
        answers = {host: [address] for host in MODEL_ACQUISITION_HOSTS}
        reports = []
        with self.assertRaisesRegex(RuntimeError, "partial rule failure"):
            self.run_acquisition(answers=answers, fail_command=fail_command, reports=reports)
        self.assertEqual(reports[-1]["stage"], "approved_destinations")
        self.assertEqual(reports[-1]["destinations"], {
            host: [address] for host in MODEL_ACQUISITION_HOSTS})

    def test_requires_verified_ufw_ipv6_and_routing_status(self):
        answers = {host: [self.address_v4_public, self.address_v6]
                   for host in MODEL_ACQUISITION_HOSTS}
        with self.assertRaisesRegex(RuntimeError, "UFW IPv6 is enabled"):
            self.run_acquisition(answers=answers, ipv6=True, status_ipv6=False)
        with self.assertRaisesRegex(RuntimeError, "routing was not confirmed disabled"):
            self.run_acquisition(answers=answers, ipv6=True, forwarding="1\n0\n")


if __name__ == "__main__":
    unittest.main()
