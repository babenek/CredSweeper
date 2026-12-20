import logging
from abc import ABC
from typing import List, Optional

from credsweeper.content.data_content import DataContent
from credsweeper.content.lines_content import LinesContent
from credsweeper.credentials.candidate import Candidate
from credsweeper.deep_scanner.abstract_scanner import AbstractScanner

logger = logging.getLogger(__name__)


class TextScanner(AbstractScanner, ABC):
    """Regular text scanner with lines splitting"""

    shelf = True

    @staticmethod
    def match(data: bytes | bytearray) -> bool:
        """Match logic in data_scan"""
        return True

    def data_scan(
            self,  #
            data_content: DataContent,  #
            depth: int,  #
            recursive_limit_size: int) -> Optional[List[Candidate]]:
        """Scan binary files for well encoded text and split it into strings"""
        lines_content = LinesContent(lines=data_content.lines,
                                            file_path=data_content.file_path,
                                            file_type=data_content.file_type,
                                            info=f"{data_content.info}|TEXT")
        return self.scanner.scan(lines_content)
