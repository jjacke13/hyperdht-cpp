"""Python server holepunch opt-out bridge checks."""

import unittest
from unittest.mock import patch

from hyperdht import _server


class PythonServerHolepunch(unittest.TestCase):
    def test_toggles_without_changing_the_veto_callback(self):
        server = _server.Server(123, None)
        with patch.object(_server, "_set_holepunch_enabled") as native:
            server.set_holepunch_enabled(False)
            server.set_holepunch_enabled(True)
        self.assertEqual([call.args for call in native.call_args_list], [(123, 0), (123, 1)])
        self.assertEqual(server._callbacks, [])

    def test_old_library_reports_missing_support_when_called(self):
        server = _server.Server(123, None)
        with patch.object(_server, "_set_holepunch_enabled", None):
            with self.assertRaisesRegex(RuntimeError, "native library does not support"):
                server.set_holepunch_enabled(False)
