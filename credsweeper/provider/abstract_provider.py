import io
import logging
import os
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Union, Tuple, Sequence, List

from credsweeper.common.constants import MIN_DATA_LEN
from credsweeper.config.config import Config
from credsweeper.content.abstract_content import AbstractContent
from credsweeper.file_handler.check_exclude_file import check_exclude_file

logger = logging.getLogger(__name__)


class AbstractProvider(ABC):
    """Base class for all files provider objects."""

    def __init__(self, paths: Sequence[Union[str, Path, io.BytesIO, Tuple[Union[str, Path], io.BytesIO]]]) -> None:
        """Initialize Files Provider object for 'paths'.

        Args:
            paths: file paths list to scan or io.BytesIO or tuple with both

        """
        self.paths = paths

    @property
    def paths(self) -> Sequence[Union[str, Path, io.BytesIO, Tuple[Union[str, Path], io.BytesIO]]]:
        """paths getter"""
        return self.__paths

    @paths.setter
    def paths(self, paths: Sequence[Union[str, Path, io.BytesIO, Tuple[Union[str, Path], io.BytesIO]]]) -> None:
        """paths setter"""
        self.__paths = paths

    @abstractmethod
    def get_scannable_files(self, config: Config) -> Sequence[AbstractContent]:
        """Get list of file object for analysis based on attribute "paths".

        Args:
            config: dict of credsweeper configuration

        Return:
            file objects to analyze

        """
        raise NotImplementedError()

    @staticmethod
    def get_file_paths(config: Config, path: Union[str, Path]) -> List[str]:
        """Get all files in the directory. Automatically exclude files non-code or data files (such as .jpg).

        Args:
            config: credsweeper configuration
            path: path to the file or directory to be scanned

        Return:
            List all non-excluded files in the directory

        """
        _path = os.path.expanduser(path)  # Replace ~ character with a full path to the home directory
        if not os.path.exists(_path):
            logger.warning("Path '%s' does not exist", _path)
        file_paths = []
        if os.path.isfile(_path):
            # suppose, the file is located outside and should be scanned
            if not check_exclude_file(config, _path) \
                    and not AbstractProvider.check_file_size(_path, config.size_limit):
                file_paths.append(_path)
        elif os.path.isdir(_path):
            for dirpath, _, filenames in os.walk(_path):
                for filename in filenames:
                    file_path = os.path.join(f"{dirpath}", f"{filename}")
                    if check_exclude_file(config, file_path) or os.path.islink(file_path):
                        continue
                    if os.path.isfile(file_path) and not AbstractProvider.check_file_size(file_path, config.size_limit):
                        file_paths.append(file_path)
        else:
            pass  # symbolic links and so on
        return file_paths

    @staticmethod
    def check_file_size(
            reference: Union[str, Path, io.BytesIO, Tuple[Union[str, Path], io.BytesIO]],  #
            limit: int | None = None,  #
    ) -> bool:
        """
        Checks whether the file is over the size limit from configuration or less MIN_DATA_LEN

        Args:
            reference: various types of a file reference
            limit: the size limit

        Return:
            True when the file is oversize or less than MIN_DATA_LEN, or unsupported
        """
        path = reference[1] if isinstance(reference, tuple) else reference
        if isinstance(path, (str, Path)):
            file_size = os.path.getsize(path)
        elif isinstance(path, io.BytesIO):
            current_pos = path.tell()
            path.seek(0, io.SEEK_END)
            file_size = path.tell() - current_pos
            path.seek(current_pos, io.SEEK_SET)
        else:
            logger.error("Unknown path type: %s", path)
            return True

        if MIN_DATA_LEN > file_size:
            logger.debug("Size (%s) of the file '%s' is too small", file_size, path)
            return True
        if isinstance(limit, int) and limit < file_size:
            logger.warning("Size (%s) of the file '%s' is over limit (%s)", file_size, path, limit)
            return True

        return False
