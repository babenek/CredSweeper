import logging
from abc import ABC
from typing import List, Optional

from credsweeper.common.constants import MAX_LINE_LENGTH
from credsweeper.content.data_content import DataContent
from credsweeper.content.lines_content import LinesContent
from credsweeper.credentials.candidate import Candidate
from credsweeper.deep_scanner.abstract_scanner import AbstractScanner
from credsweeper.logger import TRACE
from credsweeper.utils.html_extractor import HtmlExtractor

logger = logging.getLogger(__name__)


class HtmlScanner(AbstractScanner, ABC):
    """Implements HTML scanning if possible"""

    shelf = True

    @staticmethod
    def match(data: bytes | bytearray) -> bool:
        """Used to detect HTML format. Suppose, invocation of is_xml() was True before."""
        for opening_tag, closing_tag in [(b"<html", b"</html>"), (b"<body", b"</body>"), (b"<table", b"</table>"),
                                         (b"<p>", b"</p>"), (b"<span>", b"</span>"), (b"<div>", b"</div>"),
                                         (b"<li>", b"</li>"), (b"<ol>", b"</ol>"), (b"<ul>", b"</ul>"),
                                         (b"<th>", b"</th>"), (b"<tr>", b"</tr>"), (b"<td>", b"</td>")]:
            opening_pos = data.find(opening_tag, 0, MAX_LINE_LENGTH)
            if 0 <= opening_pos < data.find(closing_tag, opening_pos):
                # opening and closing tags were found - suppose it is an HTML
                return True
        return False

    def data_scan(
            self,  #
            data_content: DataContent,  #
            depth: int,  #
            recursive_limit_size: int) -> Optional[List[Candidate]]:
        """Tries to represent data as HTML text and scan as text lines"""

        try:
            if result := HtmlExtractor().extract(data_content.text, depth, recursive_limit_size,
                                                 self.scanner.keywords_required_substrings_check):
                lines, line_numbers, _ = result
                if not lines:
                    # no human-readable text was rendered
                    return []
                lines_content = LinesContent(lines=lines,
                                                    line_numbers=line_numbers,
                                                    file_path=data_content.file_path,
                                                    file_type=data_content.file_type,
                                                    info=f"{data_content.info}|HTML")
                return self.scanner.scan(lines_content)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            # fallback
            logger.log(TRACE, "Cannot parse as HTML %s:%s %s", type(exc), exc, data_content.descriptor)
        return None
