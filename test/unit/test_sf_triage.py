# test_sf_triage.py
"""sf.py --triage must use the saved settings, which hold the OpenRouter key and the proxy."""
import unittest
from unittest.mock import patch

import sf


class TestTriageCommand(unittest.TestCase):

    def test_saved_settings_are_used(self):
        saved = {"_llm_enabled": "1", "_llm_api_key": "k", "_socks1type": "5", "_socks2addr": "127.0.0.1"}
        with patch("sys.argv", ["sf.py", "--triage", "scan-x"]), \
                patch.object(sf, "logListenerSetup"), patch.object(sf, "logWorkerSetup"), \
                patch.object(sf, "SpiderFootDb") as db, patch.object(sf, "SpiderFootCorrelator"), \
                patch.object(sf.SpiderFootHelpers, "loadModulesAsDict", return_value={"sfp_test": {"opts": {}}}), \
                patch("floodplain.CorrelationTriage") as triage:
            db.return_value.configGet.return_value = saved
            triage.return_value.triage.return_value = {"triaged": 0, "model": "m", "truncated": False}
            with self.assertRaises(SystemExit) as stopped:
                sf.main()

        self.assertEqual(stopped.exception.code, 0)
        config = triage.call_args.args[1]
        self.assertIs(config["_llm_enabled"], True)
        self.assertEqual(config["_socks1type"], "5")
        self.assertEqual(config["_socks2addr"], "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
