import logging
from abc import ABC
from typing import List, Optional, Tuple

from credsweeper.common.constants import MIN_DATA_LEN
from credsweeper.content.data_content import DataContent
from credsweeper.content.lines_content import LinesContent
from credsweeper.credentials.candidate import Candidate
from credsweeper.deep_scanner.abstract_scanner import AbstractScanner

logger = logging.getLogger(__name__)


class StringsScanner(AbstractScanner, ABC):
    """Implements known binary file scanning with ASCII strings representations"""

    shelf = True

    @staticmethod
    def match(data: bytes | bytearray) -> bool:
        """Match logic in data_scan"""
        return True

    @staticmethod
    def get_enumerated_lines(data: bytes) -> List[Tuple[int, str]]:
        """Processes binary to found ASCII strings. Use offset instead line number."""
        enumerated_lines = []
        offset = -1
        previous_line_length = 0
        line_items = []
        for i, x in enumerate(data):
            if 0x09 == x or 0x20 <= x <= 0x7E:
                # TAB, SPACE and visible ASCII symbols
                if 0 > offset:
                    # use start of string as line number
                    offset = i
                line_items.append(chr(x))
                continue
            if MIN_DATA_LEN <= len(line_items) or 64 <= previous_line_length and 4 <= len(line_items):
                # minimal valuable line for a PEM sequence
                line = ''.join(line_items)
                enumerated_lines.append((offset, line))
                previous_line_length = len(line)
            else:
                previous_line_length = 0
            offset = -1
            line_items.clear()
        if MIN_DATA_LEN <= len(line_items) or 64 <= previous_line_length and 4 <= len(line_items):
            enumerated_lines.append((offset, ''.join(line_items)))
        return enumerated_lines

    def data_scan(
            self,  #
            data_provider: DataContent,  #
            depth: int,  #
            recursive_limit_size: int) -> Optional[List[Candidate]]:
        """Scan binary files for ASCII strings"""
        if strings := StringsScanner.get_enumerated_lines(data_provider.data):
            string_data_provider = LinesContent(lines=[x[1] for x in strings],
                                                line_numbers=[x[0] for x in strings],
                                                file_path=data_provider.file_path,
                                                file_type=data_provider.file_type,
                                                info=f"{data_provider.info}|STRINGS")
            return self.scanner.scan(string_data_provider)
        return None if strings is None else []
