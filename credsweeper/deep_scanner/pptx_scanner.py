import io
import logging
from abc import ABC
from typing import List, Optional

from pptx import Presentation

from credsweeper.content.data_content import DataContent
from credsweeper.content.lines_content import LinesContent
from credsweeper.credentials.candidate import Candidate
from credsweeper.deep_scanner.abstract_scanner import AbstractScanner

logger = logging.getLogger(__name__)


class PptxScanner(AbstractScanner, ABC):
    """Implements pptx scanning"""

    shelf = True

    @staticmethod
    def match(data: bytes | bytearray) -> bool:
        """Assume, ZIP prefix and common office files were checked before"""
        if b"ppt/presentation.xml" in data:
            return True
        return False

    def data_scan(
            self,  #
            data_provider: DataContent,  #
            depth: int,  #
            recursive_limit_size: int) -> Optional[List[Candidate]]:
        """Tries to scan pptx text elements for all slides"""
        try:
            candidates = []
            pptx_lines = []
            presentation = Presentation(io.BytesIO(data_provider.data))
            for line_num, slide in enumerate(presentation.slides, start=1):
                for shape in slide.shapes:
                    if shape.has_text_frame:
                        for paragraph in shape.text_frame.paragraphs:
                            pptx_lines.append(paragraph.text)
                string_data_provider = LinesContent(lines=pptx_lines,
                                                    file_path=data_provider.file_path,
                                                    file_type=data_provider.file_type,
                                                    info=f"{data_provider.info}|PPTX:{line_num}")
                pptx_candidates = self.scanner.scan(string_data_provider)
                candidates.extend(pptx_candidates)
            return candidates
        except Exception as exc:  # pylint: disable=broad-exception-caught
            # fallback
            logger.warning("%s:%s:%s", type(exc), exc, data_provider.descriptor)
        return None
