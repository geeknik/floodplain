import io
import json
import subprocess
import sys
import unittest
from unittest import mock
from unittest.mock import patch

import docx
import PIL.Image
import pptx
import pypdf
import pytest

from floodplain import SpiderFootEvent, metadata_parser
import modules.sfp_filemeta as filemeta_module
from modules.sfp_filemeta import _parse_metadata, sfp_filemeta
from sflib import SpiderFoot


def _make_office_document(file_ext):
    output = io.BytesIO()
    if file_ext == "docx":
        document = docx.Document()
    else:
        document = pptx.Presentation()
    document.core_properties.author = "Alice"
    document.core_properties.comments = "Reviewed"
    document.save(output)
    return output.getvalue()


@pytest.mark.usefixtures
class TestModuleFilemeta(unittest.TestCase):

    def test_opts(self):
        module = sfp_filemeta()
        self.assertEqual(len(module.opts), len(module.optdescs))

    def test_setup(self):
        sf = SpiderFoot(self.default_options)
        module = sfp_filemeta()
        module.setup(sf, dict())

    def test_watchedEvents_should_return_list(self):
        module = sfp_filemeta()
        self.assertIsInstance(module.watchedEvents(), list)

    def test_producedEvents_should_return_list(self):
        module = sfp_filemeta()
        self.assertIsInstance(module.producedEvents(), list)

    def test_parse_metadata_uses_isolated_helper(self):
        process = mock.Mock()
        process.stdout.read.return_value = json.dumps(
            {"status": "ok", "metadata": ["Alice", "Reviewed"]},
        ).encode("ascii")
        process.poll.return_value = 0
        process.wait.return_value = 0
        process.returncode = 0

        with mock.patch("modules.sfp_filemeta.subprocess.Popen", return_value=process) as popen:
            metadata = _parse_metadata(b"office content", "docx")

        self.assertEqual(metadata, ["Alice", "Reviewed"])
        command = popen.call_args.args[0]
        self.assertEqual(command[0], sys.executable)
        self.assertEqual(command[-1], "docx")
        self.assertTrue(popen.call_args.kwargs["close_fds"])
        self.assertTrue(popen.call_args.kwargs["start_new_session"])
        process.stdin.write.assert_called_once_with(b"office content")
        process.stdout.read.assert_called_once_with(metadata_parser.MAX_OUTPUT_SIZE + 1)

    def test_parse_metadata_kills_timed_out_helper(self):
        process = mock.Mock()
        process.stdout.read.return_value = b""
        process.poll.return_value = None
        process.wait.side_effect = [
            subprocess.TimeoutExpired([sys.executable], 15), None,
        ]

        with mock.patch("modules.sfp_filemeta.subprocess.Popen", return_value=process):
            with self.assertRaisesRegex(ValueError, "wall-time limit"):
                _parse_metadata(b"office content", "pptx")

        process.kill.assert_called_once_with()

    def test_parse_metadata_bounds_helper_output(self):
        process = mock.Mock()
        process.stdout.read.return_value = b"x" * (metadata_parser.MAX_OUTPUT_SIZE + 1)
        process.poll.return_value = None
        process.wait.return_value = 0

        with mock.patch("modules.sfp_filemeta.subprocess.Popen", return_value=process):
            with self.assertRaisesRegex(ValueError, "too much data"):
                _parse_metadata(b"office content", "docx")

        process.stdout.read.assert_called_once_with(metadata_parser.MAX_OUTPUT_SIZE + 1)
        process.kill.assert_called_once_with()

    @unittest.skipUnless(sys.platform.startswith(("linux", "darwin")), "requires POSIX resource limits")
    def test_parse_metadata_accepts_real_docx_and_pptx(self):
        for file_ext in ("docx", "pptx"):
            with self.subTest(file_ext=file_ext):
                metadata = _parse_metadata(_make_office_document(file_ext), file_ext)

                self.assertEqual(metadata, ["Alice", "Reviewed"])

    def test_handleEvent_preserves_office_metadata_results(self):
        sf = mock.Mock()
        sf.fetchUrl.return_value = {"content": b"x" * 512}
        module = sfp_filemeta()
        module.setup(sf, {"_useragent": "unit-test"})
        module.notifyListeners = mock.Mock()
        source_event = SpiderFootEvent("ROOT", "example.test", "source", None)
        event = SpiderFootEvent(
            "LINKED_URL_INTERNAL", "https://example.test/report.docx", "source", source_event,
        )

        with mock.patch("modules.sfp_filemeta._parse_metadata", return_value=["Alice", "Reviewed"]):
            module.handleEvent(event)

        output_event = module.notifyListeners.call_args.args[0]
        self.assertEqual(output_event.eventType, "RAW_FILE_META_DATA")
        self.assertEqual(output_event.data, "Alice, Reviewed")


def make_pdf(**info):
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=72, height=72)
    writer.add_metadata({f"/{k}": v for k, v in info.items()})
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def make_image(fmt, software):
    image = PIL.Image.new("RGB", (64, 64), "white")
    exif = PIL.Image.Exif()
    exif[0x0131] = software
    out = io.BytesIO()
    image.save(out, fmt, exif=exif)
    return out.getvalue()


@pytest.mark.usefixtures
class TestModuleFilemetaIsolation(unittest.TestCase):

    def _run(self, url, content):
        module = sfp_filemeta()
        module.setup(SpiderFoot(self.default_options), {'_useragent': 'x', 'timeout': 5})
        root = SpiderFootEvent('ROOT', 'example.com', '', '')
        event = SpiderFootEvent('LINKED_URL_INTERNAL', url, 'test', root)
        emitted = []
        with patch.object(module.sf, 'fetchUrl', return_value={'content': content}) as fetch, \
                patch.object(module, 'notifyListeners', side_effect=emitted.append):
            module.handleEvent(event)
        self.assertEqual(fetch.call_count, 1)
        return [(e.eventType, e.data) for e in emitted]

    def test_pdf_software_and_author(self):
        events = self._run('https://example.com/a.pdf', make_pdf(Producer='AcmePDF 1.2', Author='Zoë', Keywords='k' * 400))
        self.assertEqual(events[0][0], 'RAW_FILE_META_DATA')
        self.assertIn('Zoë', events[0][1])
        self.assertIn(('SOFTWARE_USED', 'AcmePDF 1.2'), events)

    def test_images_are_processed_once(self):
        for name, fmt in (('a.jpg', 'JPEG'), ('a.jpeg', 'JPEG'), ('a.tiff', 'TIFF'), ('a.tif', 'TIFF')):
            with self.subTest(name=name):
                events = self._run(f'https://example.com/{name}', make_image(fmt, 'AcmeCam 3'))
                self.assertEqual([e[0] for e in events], ['RAW_FILE_META_DATA', 'SOFTWARE_USED'])
                self.assertEqual(events[1][1], 'AcmeCam 3')

    def test_oversized_metadata_is_truncated_not_dropped(self):
        info = {f'K{i}': '\U0001F600' * 1000 for i in range(100)}
        data = filemeta_module._parse_metadata(make_pdf(Producer='P', **info), 'pdf')
        self.assertTrue(data)
        self.assertTrue(all(len(v) <= 512 for v in data.values()))

    def test_untrusted_parsers_are_not_loaded_in_the_scanner(self):
        with open(filemeta_module.__file__, encoding='utf-8') as f:
            source = f.read()
        for parser in ('pypdf', 'exifread', 'docx', 'pptx'):
            self.assertNotRegex(source, rf'(?m)^\s*(import|from) {parser}\b')

    def _run_child(self, code):
        """Feed the exchange function a stand-in parser running the given code.

        Args:
            code (str): Python source for the child process

        Returns:
            bytes: child output
        """
        process = subprocess.Popen([sys.executable, '-c', code], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            return filemeta_module._exchange_parser(process, b'x')
        finally:
            self.assertIsNotNone(process.poll())
            process.stdout.close()

    def test_memory_watchdog_kills_a_growing_parser(self):
        code = "import time; b = bytearray(b'x') * (300 << 20); time.sleep(20)"
        with patch.object(filemeta_module.metadata_parser, 'KERNEL_MEMORY_LIMIT', False), \
                patch.object(filemeta_module.metadata_parser, 'PARSER_MEMORY_BYTES', 100 << 20):
            with self.assertRaisesRegex(ValueError, 'memory limit'):
                self._run_child(code)

    def test_memory_watchdog_fails_closed_when_it_cannot_measure(self):
        with patch.object(filemeta_module.metadata_parser, 'KERNEL_MEMORY_LIMIT', False), \
                patch.object(filemeta_module, '_resident_bytes', return_value=None):
            with self.assertRaisesRegex(ValueError, 'memory limit'):
                self._run_child('import time; time.sleep(20)')

    def test_memory_watchdog_allows_normal_files(self):
        with patch.object(filemeta_module.metadata_parser, 'KERNEL_MEMORY_LIMIT', False):
            data = filemeta_module._parse_metadata(make_pdf(Producer='P'), 'pdf')
        self.assertEqual(data, {'/Producer': 'P'})
