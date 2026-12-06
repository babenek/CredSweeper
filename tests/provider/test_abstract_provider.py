import os
import tempfile
import unittest
from unittest import mock

from humanfriendly import parse_size
from credsweeper.provider.abstract_provider import AbstractProvider


class TestAbstractProvider(unittest.TestCase):

    def test_get_file_paths_size_limit_n(self) -> None:
        # the file is over the size limit - it is skipped
        with tempfile.TemporaryDirectory() as tmp_dir:
            target_path = os.path.join(tmp_dir, "target")
            with open(target_path, "w") as f:
                f.write(AZ_STRING)
            self.config.size_limit = 10
            self.assertListEqual([], AbstractProvider.get_file_paths(self.config, target_path))

    def test_get_file_paths_size_limit_p(self) -> None:
        # the file is under the size limit - it is scanned
        with tempfile.TemporaryDirectory() as tmp_dir:
            target_path = os.path.join(tmp_dir, "target")
            with open(target_path, "w") as f:
                f.write(AZ_STRING)
            self.config.size_limit = 1000
            self.assertListEqual([target_path], AbstractProvider.get_file_paths(self.config, target_path))

    def test_skip_symlink_n(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            sub_dir = os.path.join(tmp_dir, "sub_dir")
            os.mkdir(sub_dir)
            target_path = os.path.join(sub_dir, "target")
            with open(target_path, "w") as f:
                f.write(AZ_STRING)
            s_link_path = os.path.join(tmp_dir, "s_link")
            os.symlink(target_path, s_link_path)
            s_dir_path = os.path.join(tmp_dir, "s_dir_link")
            os.symlink(sub_dir, s_dir_path)

            dirs_walked = set()
            files_walked = set()
            for root, dirs, files in os.walk(tmp_dir):
                files_walked.update(files)
                dirs_walked.update(dirs)
            self.assertEqual({"sub_dir", "s_dir_link"}, dirs_walked)
            self.assertEqual({"target", "s_link"}, files_walked)

            paths = AbstractProvider.get_file_paths(self.config, tmp_dir)
            self.assertEqual(1, len(paths))
            self.assertEqual(target_path, paths[0])

    def test_get_file_paths_n(self) -> None:
        self.assertListEqual([], AbstractProvider.get_file_paths(self.config, Path("~/not_existed_path")))

    @mock.patch("os.path.getsize")
    def test_check_file_size_p(self, mock_getsize) -> None:
        mock_getsize.return_value = parse_size("11MiB")

        self.assertTrue(AbstractProvider.check_file_size("", parse_size("10MiB")))

    @mock.patch("os.path.getsize")
    def test_check_file_size_n(self, mock_getsize) -> None:
        mock_getsize.return_value = parse_size("11MiB")
        self.config.size_limit = None
        self.assertFalse(AbstractProvider.check_file_size(""))
        self.assertFalse(AbstractProvider.check_file_size("", parse_size("11MiB")))
