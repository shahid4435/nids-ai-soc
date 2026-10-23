"""Product launcher compatibility and presentation boundary checks."""

from contextlib import redirect_stdout
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ml.demo import server as legacy
from ml.peelsight import server


class ProductServerTests(unittest.TestCase):
    def test_launcher_reuses_existing_implementation(self):
        self.assertIs(server.main, legacy.main)
        self.assertIs(server.Handler, legacy.Handler)
        self.assertIs(server.PeelSightHTTPServer, legacy.DemoHTTPServer)
        self.assertEqual(server.Handler.server_version, 'PeelSight/1')

    def test_help_uses_product_terminology(self):
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(SystemExit) as exc:
            server.main(['--help'])
        self.assertEqual(exc.exception.code, 0)
        text = output.getvalue()
        self.assertIn('PeelSight', text)
        self.assertIn('Local mode', text)
        self.assertNotRegex(text.lower(), r'\b(demo|mock|prototype|college project)\b')

    def test_startup_output_and_explicit_workspace(self):
        with tempfile.TemporaryDirectory() as directory:
            output = io.StringIO()
            with patch.object(legacy, 'DemoService') as service, patch.object(legacy, 'DemoHTTPServer') as http:
                http.return_value.server_port = 8766
                http.return_value.serve_forever.side_effect = KeyboardInterrupt
                service.return_value.directory = Path(directory)
                with redirect_stdout(output):
                    server.main(['--workspace', directory, '--port', '8766'])
                service.assert_called_once_with(Path(directory))
                http.assert_called_once_with(8766, service.return_value)
                service.return_value.close.assert_called_once()
                http.return_value.server_close.assert_called_once()
            text = output.getvalue()
            self.assertIn('PeelSight: http://127.0.0.1:8766', text)
            self.assertIn('Mode: Local', text)
            self.assertNotRegex(text.lower(), r'\b(demo|mock|prototype|college project)\b')

    def test_live_is_disabled_and_not_a_navigation_route(self):
        html = (legacy.STATIC / 'index.html').read_text()
        self.assertRegex(html, r'id="mode-live"[^>]*disabled[^>]*aria-disabled="true"')
        self.assertIn('Live mode is unavailable. Continuous monitoring is not implemented.', html)
        self.assertNotIn('data-page="live"', html)


if __name__ == '__main__':
    unittest.main()
