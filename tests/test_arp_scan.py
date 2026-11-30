"""ARP önbellek taraması testleri (ağ erişimi olmadan)."""

import unittest

from paketlab.arp_scan import (
    ArpScanError,
    arp_scan,
    default_interface,
    interface_info,
    parse_arp_cache,
    parse_interface_info,
    subnet_hosts,
)

MAC_OS_CACHE = """? (192.168.1.1) at c0:49:43:5a:79:43 on en0 ifscope [ethernet]
? (192.168.1.4) at 80:45:6b:31:97:3c on en0 ifscope [ethernet]
? (192.168.1.9) at (incomplete) on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (192.168.1.77) at 0:0:0:0:0:0 on en0 ifscope [ethernet]
"""

LINUX_CACHE = """? (192.168.1.1) at aa:bb:cc:dd:ee:01 [ether] on eth0
? (192.168.1.2) at aa:bb:cc:dd:ee:02 [ether] on eth0
"""

PROC_NET_ARP = """IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0
192.168.1.2      0x1         0x0         00:00:00:00:00:00     *        eth0
"""

IFCONFIG_MACOS = """en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	ether 46:28:4b:98:79:95
	inet6 fe80::dd:4ebf:244d:f782%en0 prefixlen 64 secured scopeid 0xb
	inet 192.168.1.7 netmask 0xffffff00 broadcast 192.168.1.255
	status: active
"""

IPROUTE_LINUX = """2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
    link/ether 02:42:ac:11:00:02 brd ff:ff:ff:ff:ff:ff
    inet 172.17.0.2/16 brd 172.17.255.255 scope global eth0
"""


class ParseCacheTests(unittest.TestCase):
    def test_macos_cache(self):
        records = parse_arp_cache(MAC_OS_CACHE)
        by_ip = {record["ip"]: record for record in records}
        self.assertEqual(by_ip["192.168.1.1"]["mac"], "c0:49:43:5a:79:43")
        self.assertEqual(by_ip["192.168.1.1"]["interface"], "en0")
        self.assertNotIn("192.168.1.9", by_ip)  # incomplete
        self.assertNotIn("192.168.1.77", by_ip)  # sıfır MAC

    def test_linux_cache(self):
        records = parse_arp_cache(LINUX_CACHE)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["mac"], "aa:bb:cc:dd:ee:01")

    def test_proc_net_arp(self):
        records = parse_arp_cache(PROC_NET_ARP)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["ip"], "192.168.1.1")
        self.assertEqual(records[0]["interface"], "eth0")

    def test_empty_and_garbage(self):
        self.assertEqual(parse_arp_cache(""), [])
        self.assertEqual(parse_arp_cache("hello world\nnot an arp line"), [])


class InterfaceParseTests(unittest.TestCase):
    def test_macos_ifconfig(self):
        info = parse_interface_info(IFCONFIG_MACOS)
        self.assertEqual(info["ip"], "192.168.1.7")
        self.assertEqual(info["netmask"], "255.255.255.0")
        self.assertEqual(info["mac"], "46:28:4b:98:79:95")
        self.assertEqual(info["cidr"], "192.168.1.0/24")

    def test_linux_iproute(self):
        info = parse_interface_info(IPROUTE_LINUX)
        self.assertEqual(info["ip"], "172.17.0.2")
        self.assertEqual(info["netmask"], "255.255.0.0")
        self.assertEqual(info["cidr"], "172.17.0.0/16")
        self.assertEqual(info["mac"], "02:42:ac:11:00:02")

    def test_interface_info_uses_first_command(self):
        calls = []

        def runner(command):
            calls.append(command)
            return IFCONFIG_MACOS

        info = interface_info("en0", runner=runner)
        self.assertEqual(info["ip"], "192.168.1.7")
        self.assertEqual(calls[0][0], "ifconfig")

    def test_empty_interface(self):
        with self.assertRaises(ArpScanError):
            interface_info("")


class DefaultInterfaceTests(unittest.TestCase):
    def test_macos_route(self):
        def runner(command):
            if command[0] == "route":
                return "   route to: default\n  interface: en0\n"
            return ""

        self.assertEqual(default_interface(runner=runner), "en0")

    def test_linux_ip_route(self):
        def runner(command):
            if command[0] == "route":
                return ""
            return "default via 172.17.0.1 dev eth0 proto dhcp\n"

        self.assertEqual(default_interface(runner=runner), "eth0")

    def test_not_found(self):
        with self.assertRaises(ArpScanError):
            default_interface(runner=lambda command: "")


class SubnetTests(unittest.TestCase):
    def test_hosts(self):
        self.assertEqual(subnet_hosts("192.168.1.0/30"), ["192.168.1.1", "192.168.1.2"])
        self.assertEqual(subnet_hosts("10.0.0.0/32"), ["10.0.0.0"])

    def test_limit(self):
        with self.assertRaises(ArpScanError):
            subnet_hosts("10.0.0.0/16", limit=10)

    def test_invalid(self):
        with self.assertRaises(ArpScanError):
            subnet_hosts("not-a-subnet")


class ScanTests(unittest.TestCase):
    def _scan(self, cache, **kwargs):
        probed = {}

        def probe(hosts, port):
            probed["hosts"] = hosts
            probed["port"] = port

        options = dict(
            subnet="192.168.1.0/24",
            iface="en0",
            wait=0,
            limit=1024,
            probe=probe,
            cache_reader=lambda: parse_arp_cache(cache),
            interface_reader=lambda iface: {"ip": "192.168.1.7", "interface": iface},
            sleeper=lambda seconds: None,
        )
        options.update(kwargs)
        return arp_scan(**options), probed

    def test_filters_own_and_other_subnets(self):
        cache = MAC_OS_CACHE + "? (10.0.0.5) at aa:bb:cc:dd:ee:99 on en0 ifscope [ethernet]\n"
        results, probed = self._scan(cache)
        addresses = [record["ip"] for record in results]
        self.assertEqual(addresses, ["192.168.1.1", "192.168.1.4"])
        self.assertNotIn("192.168.1.7", addresses)  # kendi IP
        self.assertNotIn("10.0.0.5", addresses)  # başka alt ağ
        self.assertEqual(len(probed["hosts"]), 254)
        self.assertEqual(probed["port"], 9)

    def test_include_self(self):
        cache = "? (192.168.1.7) at aa:bb:cc:dd:ee:07 on en0 ifscope [ethernet]\n"
        results, _probed = self._scan(cache, include_self=True)
        self.assertEqual([record["ip"] for record in results], ["192.168.1.7"])

    def test_sorted_by_ip(self):
        cache = (
            "? (192.168.1.20) at aa:bb:cc:dd:ee:20 on en0 ifscope [ethernet]\n"
            "? (192.168.1.2) at aa:bb:cc:dd:ee:02 on en0 ifscope [ethernet]\n"
        )
        results, _probed = self._scan(cache)
        self.assertEqual([record["ip"] for record in results], ["192.168.1.2", "192.168.1.20"])

    def test_auto_subnet_from_interface(self):
        cache = MAC_OS_CACHE
        results = arp_scan(
            subnet=None,
            iface="en0",
            wait=0,
            probe=lambda hosts, port: None,
            cache_reader=lambda: parse_arp_cache(cache),
            interface_reader=lambda iface: {
                "ip": "192.168.1.7",
                "netmask": "255.255.255.0",
                "cidr": "192.168.1.0/24",
            },
            sleeper=lambda seconds: None,
        )
        self.assertEqual(len(results), 2)
        self.assertTrue(all(record["subnet"] == "192.168.1.0/24" for record in results))

    def test_missing_interface_info(self):
        with self.assertRaises(ArpScanError):
            arp_scan(
                iface="en0",
                wait=0,
                probe=lambda hosts, port: None,
                cache_reader=lambda: [],
                interface_reader=lambda iface: {"ip": None, "cidr": None},
                sleeper=lambda seconds: None,
            )


class CliArpScanTests(unittest.TestCase):
    def test_loopback_scan_runs(self):
        from paketlab.cli import main

        code = main(["arp-scan", "--subnet", "127.0.0.0/30", "--wait", "0.05", "--json"])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
