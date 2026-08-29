from __future__ import annotations

import socket
import unittest
from collections import namedtuple
from unittest.mock import patch

from app.inspect.collectors.network import collect_network, normalize_connection
from app.inspect.collectors.processes import collect_processes, normalize_process


class FakeProcess:
    def __init__(self, info: dict) -> None:
        self.info = info


class CollectorTests(unittest.TestCase):
    def test_process_normalization_and_redaction(self) -> None:
        record = normalize_process({
            "pid": 42, "ppid": 1, "name": "worker.exe", "exe": r"C:\Temp\worker.exe",
            "username": "PC\\user", "cmdline": ["worker.exe", "--api-key", "secret"],
            "create_time": 0.0, "status": "running", "cpu_percent": 1, "memory_percent": 2, "cwd": r"C:\Temp",
        })
        self.assertEqual(record.pid, 42)
        self.assertEqual(record.cmdline[-1], "********")

    def test_process_collection_accepts_mock_iterator(self) -> None:
        records, status = collect_processes([FakeProcess({"pid": 7, "name": "ok.exe"})])
        self.assertEqual(status.status, "OK")
        self.assertEqual(records[0].name, "ok.exe")

    @patch("app.inspect.collectors.network.psutil.process_iter", return_value=[])
    def test_network_normalization(self, _process_iter) -> None:
        Address = namedtuple("Address", "ip port")
        Connection = namedtuple("Connection", "fd family type laddr raddr status pid")
        raw = Connection(1, socket.AF_INET, socket.SOCK_STREAM, Address("127.0.0.1", 5000), Address("8.8.8.8", 443), "ESTABLISHED", 7)
        item = normalize_connection(raw, {7: "browser.exe"})
        self.assertEqual(item.process_name, "browser.exe")
        self.assertTrue(item.external)

        records, status = collect_network(external_only=True, connections=[raw])
        self.assertEqual(status.status, "OK")
        self.assertEqual(len(records), 1)


if __name__ == "__main__":
    unittest.main()

