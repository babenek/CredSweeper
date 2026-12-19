import unittest

from credsweeper import CredSweeper
from credsweeper.common.constants import RECURSIVE_SCAN_LIMITATION
from credsweeper.content.structure_content import StructureContent
from tests.file_handler.zip_bomb_1 import zb1
from tests.file_handler.zip_bomb_2 import zb2


class TestStructureContent(unittest.TestCase):

    def test_free_n(self) -> None:
        provider = StructureContent({})
        provider.free()
        self.assertIsNone(provider.struct)
        provider.free()
        provider.free()

    def test_data_n(self) -> None:
        with self.assertRaises(NotImplementedError):
            _ = StructureContent({}).data

    def test_scan_zipfile_bomb_n(self) -> None:
        # negative limit, depth=5
        cs = CredSweeper(depth=5)
        zb_struct = [zb1, zb2, "password=tizen"]
        content_provider = StructureContent(zb_struct, "zip_bombs")
        res_2 = cs.deep_scanner.structure_scan(content_provider, 5, -1)
        self.assertEqual(0, len(res_2))

    def test_scan_zipfile_bomb_p(self) -> None:
        # default limit, depth=5
        cs = CredSweeper(depth=5)
        zb_struct = [zb1, zb2, "password=tizen"]
        content_provider = StructureContent(zb_struct, "zip_bombs")
        res_2 = cs.deep_scanner.structure_scan(content_provider, 5, RECURSIVE_SCAN_LIMITATION)
        self.assertEqual(1, len(res_2))
