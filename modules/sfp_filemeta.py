# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_filemeta
# Purpose:      From Spidering and from searching search engines, extracts file
#               meta data from files matching certain file extensions.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     25/04/2014
# Copyright:   (c) Steve Micallef 2014
# Licence:     MIT
# -------------------------------------------------------------------------------

import concurrent.futures
from contextlib import suppress
import json
import subprocess
import sys
import time

from floodplain import SpiderFootEvent, SpiderFootPlugin
from floodplain import metadata_parser


_PARSER_TIMEOUT_SECONDS = 15


def _write_parser_input(stream, content):
    try:
        with suppress(BrokenPipeError):
            stream.write(content)
            stream.flush()
    finally:
        with suppress(BrokenPipeError):
            stream.close()


def _remaining_parser_time(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise concurrent.futures.TimeoutError
    return remaining


def _stop_parser(process):
    if process.poll() is None:
        with suppress(ProcessLookupError):
            process.kill()
        process.wait()


def _exchange_parser(process, content):
    deadline = time.monotonic() + _PARSER_TIMEOUT_SECONDS
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        input_future = executor.submit(_write_parser_input, process.stdin, content)
        output_future = executor.submit(
            process.stdout.read, metadata_parser.MAX_OUTPUT_SIZE + 1,
        )
        try:
            output = output_future.result(timeout=_remaining_parser_time(deadline))
            if len(output) > metadata_parser.MAX_OUTPUT_SIZE:
                raise ValueError("Metadata parser returned too much data")
            input_future.result(timeout=_remaining_parser_time(deadline))
            process.wait(timeout=_remaining_parser_time(deadline))
        except (concurrent.futures.TimeoutError, subprocess.TimeoutExpired) as error:
            _stop_parser(process)
            raise ValueError("Metadata parser exceeded its wall-time limit") from error
        except Exception:
            _stop_parser(process)
            raise
    return output


def _parse_metadata(content, file_ext):
    if len(content) > metadata_parser.MAX_INPUT_SIZE:
        raise ValueError("File exceeds its size limit")

    # -P: keep floodplain/ off the child's sys.path so its modules can never
    # shadow a stdlib or third-party import inside the parser process.
    command = [sys.executable, "-P", metadata_parser.__file__, file_ext]
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
    output = _exchange_parser(process, content)

    try:
        response = json.loads(output.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("Metadata parser returned an invalid response") from error

    if not isinstance(response, dict):
        raise ValueError("Metadata parser returned an invalid response")
    if process.returncode != 0 or response.get("status") != "ok":
        detail = response.get("error", "Metadata parser stopped without a result")
        raise ValueError(detail)
    metadata = response.get("metadata")
    values = metadata.values() if isinstance(metadata, dict) else metadata
    if not isinstance(metadata, (dict, list)) or any(not isinstance(value, str) for value in values):
        raise ValueError("Metadata parser returned invalid metadata")
    return metadata


class sfp_filemeta(SpiderFootPlugin):

    meta = {
        'name': "File Metadata Extractor",
        'summary': "Extracts meta data from documents and images.",
        'flags': [],
        'useCases': ["Footprint"],
        'categories': ["Content Analysis"]
    }

    # Default options
    opts = {
        'fileexts': ["docx", "pptx", 'pdf', 'jpg', 'jpeg', 'tiff', 'tif'],
        'timeout': 300
    }

    # Option descriptions
    optdescs = {
        'fileexts': "File extensions of files you want to analyze the meta data of (PDF, DOCX, PPTX, JPEG and TIFF are supported.)",
        'timeout': "Download timeout for files, in seconds."
    }

    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        self.__dataSource__ = "Target Website"

        self.opts = dict(self.opts)
        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    # What events is this module interested in for input
    def watchedEvents(self):
        return ["LINKED_URL_INTERNAL", "INTERESTING_FILE"]

    # What events this module produces
    # This is to support the end user in selecting modules based on events
    # produced.
    def producedEvents(self):
        return ["RAW_FILE_META_DATA", "SOFTWARE_USED"]

    # Handle events sent to this module
    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        if eventData in self.results:
            return

        self.results[eventData] = True

        for fileExt in self.opts['fileexts']:
            if self.checkForStop():
                return

            if "." + fileExt.lower() in eventData.lower():
                # Fetch the file, allow much more time given that these files are
                # typically large.
                ret = self.sf.fetchUrl(eventData, timeout=self.opts['timeout'],
                                       useragent=self.opts['_useragent'], disableContentEncoding=True,
                                       sizeLimit=metadata_parser.MAX_INPUT_SIZE,
                                       verify=False)
                if ret['content'] is None:
                    self.error(f"Unable to fetch file for meta analysis: {eventData}")
                    return

                if len(ret['content']) < 512:
                    self.error(f"Strange content encountered, size of {len(ret['content'])}")
                    return

                try:
                    data = _parse_metadata(ret['content'], fileExt.lower())
                except Exception as e:
                    self.error(f"Unable to parse meta data from: {eventData} ({e})")
                    return

                if not data:
                    self.debug(f"No meta data found in {eventData}")
                    return
                self.debug("Obtained meta data from " + eventData)

                # Office files yield a list of values, PDFs and images named fields.
                meta = ", ".join(data) if isinstance(data, list) else str(data)

                rawevt = SpiderFootEvent("RAW_FILE_META_DATA", meta, self.__name__, event)
                self.notifyListeners(rawevt)

                named = data if isinstance(data, dict) else {}
                for field in ("/Producer", "/Creator", "Application", "Image Software"):
                    # Strip non-ASCII
                    software = ''.join(c if ord(c) < 128 else ' ' for c in named.get(field, '')).strip()
                    if software:
                        evt = SpiderFootEvent("SOFTWARE_USED", software, self.__name__, rawevt)
                        self.notifyListeners(evt)

                # One URL is one file, even if several extensions match (.tif/.tiff).
                return

# End of sfp_filemeta class
