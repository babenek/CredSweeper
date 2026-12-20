import logging
from abc import ABC
from typing import List, Optional

import yaml

from credsweeper.common.constants import MAX_LINE_LENGTH
from credsweeper.content.data_content import DataContent
from credsweeper.content.structure_content import StructureContent
from credsweeper.credentials.candidate import Candidate
from credsweeper.deep_scanner.abstract_scanner import AbstractScanner
from credsweeper.logger import TRACE

logger = logging.getLogger(__name__)


class YamlScanner(AbstractScanner, ABC):
    """Implements scanning of data if it is YAML"""

    @staticmethod
    def match(data: bytes | bytearray) -> bool:
        """Applied in represent_as_structure"""
        if 0 < data.find(b':', 0, MAX_LINE_LENGTH) or 0 <= data.find(b"!!", 0, MAX_LINE_LENGTH) \
                or 2 < data.count(b'\n', 0, MAX_LINE_LENGTH):
            return True
        return False

    def data_scan(
            self,  #
            data_content: DataContent,  #
            depth: int,  #
            recursive_limit_size: int) -> Optional[List[Candidate]]:
        """Tries to represent data as markup language and scan as structure"""
        try:
            structure = yaml.safe_load(data_content.text)
            if isinstance(structure, (bytes, dict, list, set)):
                # simple data may be scanned as plain text
                struct_data_content = StructureContent(struct=structure,
                                                        file_path=data_content.file_path,
                                                        file_type=data_content.file_type,
                                                        info=f"{data_content.info}|YAML")
                new_limit = recursive_limit_size - len(data_content.data)
                candidates = self.structure_scan(struct_data_content, depth, new_limit)
                return candidates
        except yaml.error.YAMLError as yaml_exc:
            logger.log(TRACE, "Cannot parse as yaml %s %s", yaml_exc, data_content.descriptor)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            # fallback
            logger.warning("Cannot parse as yaml %s:%s %s", type(exc), exc, data_content.descriptor)
        return None
