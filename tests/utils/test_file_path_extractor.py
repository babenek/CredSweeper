import os.path
import pathlib
import tempfile
import unittest
from typing import List
from unittest import mock

from humanfriendly import parse_size

from credsweeper.config.config import Config
from credsweeper.utils.file_path_extractor import FilePathExtractor
from tests import AZ_STRING


class TestFilePathExtractor(unittest.TestCase):

    def setUp(self):
        config_dict = {
            "size_limit": None,
            "find_by_ext": False,
            "find_by_ext_list": [],
            "doc": False,
            "pedantic": False,
            "depth": 0,
            "exclude": {
                "path": [],
                "path_pattern": [
                    ".*\\.min\\.js", ".*message.*\\.properties", ".*locale.*\\.properties", ".*makefile.*",
                    ".*package-lock\\.json", ".*package\\.json", ".*\\.css", ".*\\.scss"
                ],
                "containers": [],
                "documents": [],
                "extension": []
            },
            "source_ext": [],
            "source_quote_ext": [],
            "bruteforce_list": [],
            "check_for_literals": [],
            "use_filters": False,
            "line_data_output": [],
            "candidate_output": [],
            "max_password_value_length": 0,
            "max_url_cred_value_length": 0,
        }
        self.config = Config(config_dict)

        # excluded with "path_pattern" (was NOT_ALLOWED_PATH_PATTERN)
        self.paths_exc = ["dummy.css", "tmp/dummy.scss", "c:\\temp\\dummy.css", "./sample.min.js"]
        # "/.git/"
        self.paths_git = ["C:\\.git\\dummy", "./.git/dummy.sample", "~/.git\\dummy.txt"]
        # not excluded
        self.paths_src = ["dummy.py", "/tmp/dummy.py", "tmp/dummy.py", "C:\\dummy.py", "temp\\dummy.py"]
        # not excluded when --depth are set
        self.paths_pak = ["dummy.gz", "/tmp/dummy.gz", "tmp/dummy.gz", "C:\\dummy.gz", "temp\\dummy.gz"]
        # not excluded when --doc or --depth are set
        self.paths_doc = ["dummy.pdf", "/tmp/dummy.pdf", "tmp/dummy.pdf", "C:\\dummy.pdf", "temp\\dummy.pdf"]
        # extension to be excluded always
        self.paths_ext = ["dummy.so", "dummy.so", "/tmp/dummy.so", "tmp/dummy.so", "C:\\dummy.so", "temp\\dummy.so"]

    def tearDown(self):
        del self.config

    def assert_true_check_exclude_file(self, paths: List[str]):
        for i in paths:
            self.assertTrue(FilePathExtractor.check_exclude_file(self.config, i), i)

    def assert_false_check_exclude_file(self, paths: List[str]):
        for i in paths:
            self.assertFalse(FilePathExtractor.check_exclude_file(self.config, i), i)

    def test_check_exclude_file_p(self) -> None:
        # matched only not_allowed_path_pattern
        self.config.exclude_containers = [".gz"]
        self.config.exclude_documents = [".pdf"]
        self.config.exclude_extensions = [".so"]
        self.config.exclude_paths = ["/.git/"]
        self.config.depth = 1
        self.config.doc = False
        self.assert_true_check_exclude_file(self.paths_exc)
        self.assert_true_check_exclude_file(self.paths_git)
        self.assert_false_check_exclude_file(self.paths_src)
        self.assert_false_check_exclude_file(self.paths_pak)
        self.assert_false_check_exclude_file(self.paths_doc)
        self.assert_true_check_exclude_file(self.paths_ext)

        # pdf should be not filtered
        self.config.depth = 0
        self.config.doc = True
        self.assert_true_check_exclude_file(self.paths_exc)
        self.assert_true_check_exclude_file(self.paths_git)
        self.assert_false_check_exclude_file(self.paths_src)
        self.assert_true_check_exclude_file(self.paths_pak)
        self.assert_false_check_exclude_file(self.paths_doc)
        self.assert_true_check_exclude_file(self.paths_ext)

    def test_check_exclude_file_n(self) -> None:
        # none of extension are in config
        self.assert_true_check_exclude_file(self.paths_exc)
        self.assert_false_check_exclude_file(self.paths_git)
        self.assert_false_check_exclude_file(self.paths_src)
        self.assert_false_check_exclude_file(self.paths_pak)
        self.assert_false_check_exclude_file(self.paths_doc)
        self.assert_false_check_exclude_file(self.paths_ext)

        # matched only exclude_extensions
        self.config.exclude_containers = [".gz"]
        self.config.exclude_documents = [".pdf"]
        self.config.exclude_extensions = [".so"]
        self.assert_true_check_exclude_file(self.paths_exc)
        self.assert_false_check_exclude_file(self.paths_git)
        self.assert_false_check_exclude_file(self.paths_src)
        self.assert_true_check_exclude_file(self.paths_pak)
        self.assert_true_check_exclude_file(self.paths_doc)
        self.assert_true_check_exclude_file(self.paths_ext)
