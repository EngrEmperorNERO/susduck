from __future__ import annotations

import subprocess
import unittest
from copy import deepcopy
from unittest.mock import Mock, patch

import psutil

from app.inspect.collectors.processes import collect_processes
from app.inspect.collectors.security import collect_security
from app.inspect.collectors.startup import collect_startup
from app.inspect.models import CollectorResult, ProcessEvidence
from app.services.inspection import InspectionService


class FakeProcess:
    def __init__(self, info=None, error=None):
        self._info = info
        self._error = error

    @property
    def info(self):
        if self._error:
            raise self._error
        return dict(self._info)


class FastInventoryTests(unittest.TestCase):
    def test_fast_inventory_omits_expensive_and_deep_attributes(self) -> None:
        seen = {}

        def process_iter(attrs, ad_value=None):
            seen["attrs"] = attrs
            return [FakeProcess({"pid": 10, "name": "child.exe", "exe": r"C:\Tools\child.exe", "username": "PC\\u", "cmdline": []})]

        with patch("app.inspect.collectors.processes.psutil.process_iter", side_effect=process_iter), \
             patch("app.inspect.collectors.processes.psutil._ppid_map", return_value={10: 4}):
            records, status = collect_processes()
        self.assertEqual(status.status, "OK")
        self.assertNotIn("status", seen["attrs"])
        self.assertNotIn("create_time", seen["attrs"])
        self.assertNotIn("cpu_percent", seen["attrs"])
        self.assertNotIn("cwd", seen["attrs"])
        self.assertEqual(records[0].signature_status, "Not collected")
        self.assertEqual(records[0].sha256, "NOT_COLLECTED")
        self.assertNotEqual(records[0].signature_status, "NotSigned")

    def test_fast_inventory_maps_parent_names_without_per_process_parent_lookup(self) -> None:
        processes = [
            FakeProcess({"pid": 4, "name": "parent.exe", "exe": "", "username": "u", "cmdline": []}),
            FakeProcess({"pid": 10, "name": "child.exe", "exe": "", "username": "u", "cmdline": []}),
        ]
        with patch("app.inspect.collectors.processes.psutil.process_iter", return_value=processes), \
             patch("app.inspect.collectors.processes.psutil._ppid_map", return_value={4: 0, 10: 4}):
            records, _ = collect_processes()
        self.assertEqual(records[1].ppid, 4)
        self.assertEqual(records[1].parent_name, "parent.exe")

    def test_failed_parent_snapshot_does_not_break_inventory(self) -> None:
        processes = [FakeProcess({"pid": 10, "name": "child.exe", "exe": "", "username": "u", "cmdline": []})]
        with patch("app.inspect.collectors.processes.psutil.process_iter", return_value=processes), \
             patch("app.inspect.collectors.processes.psutil._ppid_map", side_effect=OSError("snapshot unavailable")):
            records, status = collect_processes()
        self.assertEqual(status.status, "OK")
        self.assertEqual([item.pid for item in records], [10])
        self.assertIsNone(records[0].ppid)

    def test_access_denied_and_exited_processes_do_not_break_inventory(self) -> None:
        processes = [
            FakeProcess(error=psutil.AccessDenied(1)),
            FakeProcess(error=psutil.NoSuchProcess(2)),
            FakeProcess({"pid": 3, "name": "ok.exe"}),
        ]
        records, status = collect_processes(processes)
        self.assertEqual([item.pid for item in records], [3])
        self.assertEqual(status.status, "PARTIAL")
        self.assertIn("access denied", status.message)
        self.assertIn("disappeared", status.message)


class StagedEnrichmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.process = ProcessEvidence(
            100, name="app.exe", exe=r"C:\Program Files\Vendor\app.exe",
            signature_status="Not collected", sha256="NOT_COLLECTED",
        )

    @patch("app.services.inspection.collect_signature")
    @patch("app.services.inspection.sha256_file")
    def test_broad_processes_defers_signature_and_hash(self, hash_mock, signature_mock) -> None:
        service = InspectionService()
        with patch("app.services.inspection.collect_processes", return_value=([deepcopy(self.process)], CollectorResult())), \
             patch("app.services.inspection.collect_network", return_value=([], CollectorResult())), \
             patch("app.services.inspection.collect_startup", return_value=([], CollectorResult())):
            payload = service.processes()
        hash_mock.assert_not_called()
        signature_mock.assert_not_called()
        self.assertEqual(payload["findings"][0].process.signature_status, "Not collected")

    def test_inspect_deep_enrichment_is_cached_by_normalized_executable_path(self) -> None:
        service = InspectionService()
        first = deepcopy(self.process)
        second = deepcopy(self.process)
        second.pid = 101
        with patch("app.services.inspection.collect_process", side_effect=[(first, CollectorResult()), (second, CollectorResult())]), \
             patch("app.services.inspection.collect_network", return_value=([], CollectorResult())), \
             patch("app.services.inspection.collect_startup", return_value=([], CollectorResult())), \
             patch("app.services.inspection.sha256_file", return_value="ABC") as hash_mock, \
             patch("app.services.inspection.collect_signature", return_value=("Valid", "CN=Vendor", CollectorResult())) as signature_mock, \
             patch("app.services.inspection.collect_file_metadata", return_value=("created", "modified", False)) as metadata_mock, \
             patch("app.services.inspection.os.path.exists", return_value=True):
            finding_a, _ = service.process(100)
            finding_b, _ = service.process(101)
        self.assertEqual(hash_mock.call_count, 1)
        self.assertEqual(signature_mock.call_count, 1)
        self.assertEqual(metadata_mock.call_count, 1)
        self.assertEqual(finding_a.risk.score, finding_b.risk.score)
        self.assertEqual(finding_b.process.sha256, "ABC")

    def test_enrichment_failure_preserves_inventory_and_never_means_unsigned(self) -> None:
        service = InspectionService()
        with patch("app.services.inspection.collect_process", return_value=(deepcopy(self.process), CollectorResult())), \
             patch("app.services.inspection.collect_network", return_value=([], CollectorResult())), \
             patch("app.services.inspection.collect_startup", return_value=([], CollectorResult())), \
             patch("app.services.inspection.sha256_file", side_effect=OSError("denied")), \
             patch("app.services.inspection.collect_signature", side_effect=OSError("unavailable")), \
             patch("app.services.inspection.collect_file_metadata", side_effect=OSError("gone")):
            finding, status = service.process(100)
        self.assertEqual(status.status, "OK")
        self.assertEqual(finding.process.signature_status, "Unavailable")
        self.assertNotIn("unsigned executable", [reason.rule for reason in finding.risk.reasons])


class BoundedPowerShellTests(unittest.TestCase):
    def test_startup_timeout_is_bounded_and_graceful(self) -> None:
        with patch("app.inspect.collectors.startup._collect_registry"), \
             patch("app.inspect.collectors.startup._collect_startup_folders"), \
             patch("app.inspect.collectors.startup.platform.system", return_value="Windows"), \
             patch("app.inspect.collectors.startup._powershell_executable", return_value="powershell.exe"), \
             patch("app.inspect.collectors.startup.subprocess.run", side_effect=subprocess.TimeoutExpired("powershell", 8)) as run:
            items, status = collect_startup()
        self.assertEqual(items, [])
        self.assertEqual(status.status, "UNAVAILABLE")
        self.assertEqual(run.call_args.kwargs["timeout"], 8)
        self.assertFalse(run.call_args.kwargs["shell"])

    def test_security_timeout_is_bounded_and_graceful(self) -> None:
        with patch("app.inspect.collectors.security.shutil.which", return_value="powershell.exe"), \
             patch("app.inspect.collectors.security.platform.system", return_value="Windows"), \
             patch("app.inspect.collectors.security.platform.release", return_value="11"), \
             patch("app.inspect.collectors.security.platform.version", return_value="test"), \
             patch("app.inspect.collectors.security.subprocess.run", side_effect=subprocess.TimeoutExpired("powershell", 8)) as run:
            _posture, status = collect_security()
        self.assertEqual(status.status, "UNAVAILABLE")
        self.assertEqual(run.call_args.kwargs["timeout"], 8)
        self.assertFalse(run.call_args.kwargs["shell"])
        command = run.call_args.args[0]
        self.assertEqual(command[:4], ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"])


class ScanProgressTests(unittest.TestCase):
    def test_scan_reports_real_counts_and_timings(self) -> None:
        events = []
        service = InspectionService()
        with patch("app.services.inspection.collect_processes", return_value=([deepcopy(ProcessEvidence(1, name="one.exe"))], CollectorResult())), \
             patch("app.services.inspection.collect_network", return_value=([], CollectorResult())), \
             patch("app.services.inspection.collect_startup", return_value=([], CollectorResult())), \
             patch("app.services.inspection.collect_security", return_value=(Mock(), CollectorResult())), \
             patch("app.services.inspection.collect_system", return_value=Mock()):
            payload = service.overview(progress=lambda state, stage: events.append((state, stage)))
        self.assertIn(("complete", "Processes collected: 1"), events)
        self.assertIn(("complete", "Network connections collected: 0"), events)
        self.assertIn(("running", "Correlating findings"), events)
        self.assertIn("process_inventory", payload["timings"])
        self.assertEqual(payload["findings"][0].risk.score, 0)


if __name__ == "__main__":
    unittest.main()
