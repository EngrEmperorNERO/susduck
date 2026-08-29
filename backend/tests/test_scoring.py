from __future__ import annotations

import unittest

from app.inspect.models import NetworkConnection, PersistenceItem, ProcessEvidence
from app.inspect.scoring import classify_score, score_process


class ScoringTests(unittest.TestCase):
    def test_unsigned_appdata_binary(self) -> None:
        process = ProcessEvidence(10, name="updater.exe", exe=r"C:\Users\demo\AppData\Roaming\updater.exe", signature_status="NotSigned")
        risk = score_process(process)
        self.assertEqual(risk.score, 25)
        self.assertEqual(risk.classification, "Low")
        self.assertEqual([reason.points for reason in risk.reasons], [15, 10])

    def test_signed_program_files_binary(self) -> None:
        process = ProcessEvidence(10, exe=r"C:\Program Files\Vendor\app.exe", signature_status="Valid", signer="CN=Microsoft Corporation")
        risk = score_process(process)
        self.assertEqual(risk.score, 0)
        self.assertIn(-25, [reason.points for reason in risk.reasons])
        self.assertIn(-10, [reason.points for reason in risk.reasons])

    def test_multiple_indicators_and_clamping(self) -> None:
        process = ProcessEvidence(
            10, name="odd.exe", exe=r"C:\Users\Public\Temp\odd.exe", parent_name="powershell.exe",
            signature_status="NotSigned", recently_created=True, path_missing=True,
            persistence=[PersistenceItem("registry_run", "Odd", "HKCU Run", "odd.exe")],
            connections=[NetworkConnection(10, remote_address="8.8.8.8", external=True)],
        )
        risk = score_process(process)
        self.assertEqual(risk.score, 100)
        self.assertEqual(risk.classification, "Critical")
        self.assertGreater(sum(reason.points for reason in risk.reasons), 100)

    def test_classification_boundaries(self) -> None:
        expected = {0: "Informational", 24: "Informational", 25: "Low", 44: "Low", 45: "Medium", 64: "Medium", 65: "High", 79: "High", 80: "Critical", 100: "Critical"}
        for score, classification in expected.items():
            with self.subTest(score=score):
                self.assertEqual(classify_score(score), classification)


if __name__ == "__main__":
    unittest.main()

