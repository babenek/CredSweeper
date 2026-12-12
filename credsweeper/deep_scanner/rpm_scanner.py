import io
import logging
from abc import ABC
from typing import List, Optional

import rpmfile

from credsweeper.content.data_content import DataContent
from credsweeper.credentials.candidate import Candidate
from credsweeper.deep_scanner.abstract_scanner import AbstractScanner
from credsweeper.file_handler.check_exclude_file import check_exclude_file
from credsweeper.utils.util import Util

# from credsweeper.utils.file_path_extractor import FilePathExtractor

logger = logging.getLogger(__name__)


class RpmScanner(AbstractScanner, ABC):
    """Implements rpm scanning"""

    @staticmethod
    def match(data: bytes | bytearray) -> bool:
        """According https://en.wikipedia.org/wiki/List_of_file_signatures"""
        if data.startswith(b"\xED\xAB\xEE\xDB"):
            return True
        return False

    def data_scan(
            self,  #
            data_provider: DataContent,  #
            depth: int,  #
            recursive_limit_size: int) -> Optional[List[Candidate]]:
        """Extracts files one by one from the package type and launches recursive scan"""
        try:
            candidates = []
            with rpmfile.open(fileobj=io.BytesIO(data_provider.data)) as rpm_file:
                for member in rpm_file.getmembers():
                    # skip directory
                    if 0 != member.isdir:
                        continue
                    if check_exclude_file(self.config, member.name):
                        continue
                    if 0 > recursive_limit_size - member.size:
                        logger.warning("%s: size %s is over limit %s depth:%s", member.filename, member.size,
                                       recursive_limit_size, depth)
                        continue
                    rpm_content = DataContent(data=rpm_file.extractfile(member).read(),
                                              file_path=data_provider.file_path,
                                              file_type=Util.get_type(member.name),
                                              info=f"{data_provider.info}|RPM:{member.name}")
                    rpm_candidates = self.recursive_scan(rpm_content, depth, recursive_limit_size)
                    candidates.extend(rpm_candidates)
            return candidates
        except Exception as exc:  # pylint: disable=broad-exception-caught
            # fallback
            logger.warning("%s:%s:%s", type(exc), exc, data_provider.descriptor)
        return None
