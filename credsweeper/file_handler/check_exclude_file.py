import logging

from credsweeper.config.config import Config
from credsweeper.utils.util import Util

logger = logging.getLogger(__name__)


def check_exclude_file(config: Config, path: str) -> bool:
    """
    Checks whether file should be excluded

    Args:
        config: Config
        path: str - full path preferred

    Return:
        True when the file full path should be excluded according config
    """
    if config.pedantic:
        # completely ignore the path to scan the file
        return False
    path = path.replace('\\', '/')
    lower_path = path.lower()
    if config.exclude_path_pattern.match(lower_path):
        return True
    for exclude_path in config.exclude_paths:
        # must be case-sensitive
        if exclude_path in path:
            return True
    file_extension = Util.get_extension(lower_path, lower=False)
    if file_extension in config.exclude_extensions:
        return True
    if not config.depth and file_extension in config.exclude_containers:
        return True
    # --depth or --doc enables scan for all documents extensions
    if not (config.depth or config.doc) and file_extension in config.exclude_documents:
        return True
    return False
