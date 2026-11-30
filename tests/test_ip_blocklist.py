import ipaddress
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ai_firewall.cli import build_ip_blocklist
from ai_firewall.config import load_config
from ai_firewall.intel import update_feeds
from ai_firewall.ip_blocklist import render, write_ip_blocklist
from ai_firewall.ip_intel import load_ip_dir, parse_ip_line, parse_networks, sanitize

CONFIG = str(ROOT / "config" / "example_config.json")
net = ipaddress.ip_network

# Private and special ranges that must never reach a router blocklist.
UNSAFE = ["10.0.0.0/8", "192.168.0.0/16", "127.0.0.0/8", "0.0.0.0/8", "100.64.0.0/10",
          "169.254.0.0/16", "172.16.0.0/12", "224.0.0.0/4", "fe80::/10", "fc00::/7",
          "::1/128", "0.0.0.0/0", "192.168.1.1", "172.20.5.0/24"]


class ParseTests(unittest.TestCase):
    def test_accepted_formats(self):
        for line, want in [
            ("1.2.3.4", "1.2.3.4/32"),
            ("1.2.3.0/24", "1.2.3.0/24"),
            ("1.2.3.0/24 ; SBL123", "1.2.3.0/24"),
            ("1.0.0.1             # cloudflare-dns.com", "1.0.0.1/32"),
            ("2a01:4f8::/32", "2a01:4f8::/32"),
            ("1.2.3.9/24", "1.2.3.0/24"),
        ]:
            self.assertEqual(str(parse_ip_line(line)), want, line)

    def test_rejected(self):
        for line in ["<html>", "evil.example", "# comment", "; comment", "", "1.2.3.4 5.6.7.8",
                     "999.1.1.1"]:
            self.assertIsNone(parse_ip_line(line), line)

    def test_bad_never_block_entry_fails_loudly(self):
        with self.assertRaises(ValueError):
            parse_networks(["1.1.1.1", "not-an-ip"])


class SanitizeTests(unittest.TestCase):
    def test_unsafe_ranges_removed(self):
        self.assertEqual(sanitize([net(n) for n in UNSAFE]), [])

    def test_wide_ranges_and_containers_removed(self):
        # 8.0.0.0/7 is public but implausibly wide; 172.0.0.0/8 contains 172.16.0.0/12.
        self.assertEqual(sanitize([net("8.0.0.0/7"), net("172.0.0.0/8"), net("2000::/3")]), [])

    def test_never_block_ips(self):
        protected = parse_networks(["1.1.1.1", "8.8.8.8"])
        result = sanitize([net("1.1.1.0/24"), net("8.8.8.8/32"), net("5.6.7.0/24")], protected)
        self.assertEqual(result, [net("5.6.7.0/24")])

    def test_collapse(self):
        result = sanitize([net("5.6.7.0/25"), net("5.6.7.128/25"), net("5.6.7.10/32"),
                           net("2a01:4f8::/32")])
        self.assertEqual(result, [net("5.6.7.0/24"), net("2a01:4f8::/32")])

    def test_private_only_feed_gives_empty_list_not_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "firehol.netset").write_text("\n".join(["# private only", *UNSAFE]) + "\n")
            out = os.path.join(tmp, "ip.txt")
            config = load_config(CONFIG)
            self.assertEqual(build_ip_blocklist(config, tmp, out), 0)
            self.assertEqual(Path(out).read_text().splitlines()[1:], [])


class OutputTests(unittest.TestCase):
    NETS = [net("5.6.7.0/24"), net("9.9.8.0/24"), net("2a01:4f8::/32")]

    def test_plain(self):
        lines = render(self.NETS, "plain").splitlines()
        self.assertTrue(lines[0].startswith("#"))
        self.assertEqual(lines[1:], ["5.6.7.0/24", "9.9.8.0/24", "2a01:4f8::/32"])

    def test_nftables_structure(self):
        text = render(self.NETS, "nftables")
        self.assertEqual(text.count("{"), text.count("}"))
        for n in self.NETS:
            self.assertEqual(text.count(f"{n},"), 1)
        self.assertIn("delete table inet ghost_firewall", text)

    def test_nftables_empty_sets_have_no_elements_block(self):
        self.assertNotIn("elements", render([], "nftables"))

    @unittest.skipUnless(shutil.which("nft"), "nft not installed")
    def test_nftables_parses_with_real_nft(self):
        for networks in (self.NETS, []):
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "ip.nft")
                write_ip_blocklist(path, networks, "nftables")
                # Check mode parses the file; it may still need netlink access.
                result = subprocess.run(["nft", "-c", "-f", path], capture_output=True, text=True)
                if "Operation not permitted" in result.stderr:
                    self.skipTest("nft check mode needs CAP_NET_ADMIN here")
                self.assertEqual(result.returncode, 0, result.stderr)


class PipelineTests(unittest.TestCase):
    def test_rebuilt_not_merged(self):
        with tempfile.TemporaryDirectory() as tmp:
            feeds, out = os.path.join(tmp, "feeds"), os.path.join(tmp, "ip.txt")
            os.mkdir(feeds)
            config = load_config(CONFIG)
            Path(feeds, "a.txt").write_text("5.6.7.8\n8.8.8.8\n10.0.0.1\n")
            self.assertEqual(build_ip_blocklist(config, feeds, out), 1)
            Path(feeds, "a.txt").write_text("6.6.6.6\n")
            build_ip_blocklist(config, feeds, out)
            self.assertEqual(Path(out).read_text().splitlines()[1:], ["6.6.6.6/32"])
            self.assertEqual(load_ip_dir(feeds), {net("6.6.6.6/32")})

    def test_update_feeds_uses_ip_validator(self):
        body = "\n".join(f"5.6.7.{i} ; SBL{i}" for i in range(20)).encode()
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = body
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("urllib.request.urlopen", return_value=response):
            status = update_feeds([{"name": "drop", "url": "https://example.invalid/drop.txt"}],
                                  tmp, line_parser=parse_ip_line)
            self.assertEqual(status, {"drop": "ok: 20 entries"})
            # The domain validator would reject every line, so the old copy is kept.
            status = update_feeds([{"name": "drop2", "url": "https://example.invalid/drop.txt"}], tmp)
            self.assertEqual(status["drop2"],
                             "skipped, no previous copy: only 0 entries in download (min 10)")

    def test_min_entries_allows_tiny_feeds(self):
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b"5.6.7.8\n9.9.8.7\n"
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("urllib.request.urlopen", return_value=response):
            feed = {"name": "c2", "url": "https://example.invalid/c2.txt"}
            self.assertNotEqual(update_feeds([feed], tmp, line_parser=parse_ip_line)["c2"], "ok: 2 entries")
            feed["min_entries"] = 1
            self.assertEqual(update_feeds([feed], tmp, line_parser=parse_ip_line)["c2"], "ok: 2 entries")


class NoLogTests(unittest.TestCase):
    def test_cli_runs_without_dns_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(os.path.join(tmp, "ip_intel"))
            Path(tmp, "ip_intel", "f.txt").write_text("5.6.7.8\n")
            result = subprocess.run(
                [sys.executable, str(ROOT / "src" / "ai_firewall" / "cli.py"),
                 "--config", CONFIG, "--state-dir", tmp],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("total=0", result.stdout)
            self.assertIn("ip_blocklist_size=1", result.stdout)
            self.assertEqual(Path(tmp, "ip_blocklist.txt").read_text().splitlines()[1:], ["5.6.7.8/32"])


if __name__ == "__main__":
    unittest.main()
