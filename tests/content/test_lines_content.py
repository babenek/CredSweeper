import unittest

from credsweeper.content.analysis_target import AnalysisTarget
from credsweeper.content.string_content import LinesContent
from tests import AZ_STRING
from tests.filters.conftest import DUMMY_DESCRIPTOR


class TestLinesContent(unittest.TestCase):

    def test_get_analysis_target_p(self) -> None:
        """Evaluate that lines data correctly extracted from file"""
        lines = ["line one", "password='in_line_2'"]
        content_provider = LinesContent(lines)
        analysis_targets = [x for x in content_provider.yield_analysis_target(0)]

        self.assertEqual(len(lines), len(analysis_targets))

        expected_target = AnalysisTarget(0, lines, [1, 2], DUMMY_DESCRIPTOR)
        self.assertEqual(expected_target.line, analysis_targets[0].line)
        # check second target and line numeration
        expected_target = AnalysisTarget(1, lines, [1, 2], DUMMY_DESCRIPTOR)
        self.assertEqual(expected_target.line, analysis_targets[1].line)

        # specific line numeration
        content_provider = LinesContent(lines, [42, -1])
        analysis_targets = [x for x in content_provider.yield_analysis_target(0)]
        self.assertEqual(42, analysis_targets[0].line_num)
        self.assertEqual(-1, analysis_targets[1].line_num)

    def test_get_analysis_target_n(self) -> None:
        """Negative cases check"""
        # empty list
        content_provider = LinesContent([])
        analysis_targets = [x for x in content_provider.yield_analysis_target(0)]
        self.assertEqual(0, len(analysis_targets))

        # mismatched amount of lists
        content_provider = LinesContent(["a", "b", "c"], [2, 3])
        analysis_targets = [x for x in content_provider.yield_analysis_target(0)]
        self.assertEqual(3, len(analysis_targets))
        self.assertEqual(1, analysis_targets[0].line_num)
        self.assertEqual(2, analysis_targets[1].line_num)
        self.assertEqual(3, analysis_targets[2].line_num)

        content_provider = LinesContent(["a", "b", "c"], [5, 3, 4, 5])
        analysis_targets = [x for x in content_provider.yield_analysis_target(0)]
        self.assertEqual(3, len(analysis_targets))
        self.assertEqual(1, analysis_targets[0].line_num)
        self.assertEqual(2, analysis_targets[1].line_num)
        self.assertEqual(3, analysis_targets[2].line_num)

    def test_free_n(self) -> None:
        provider = LinesContent([AZ_STRING])
        provider.free()
        self.assertListEqual([], provider.lines)
        provider.free()
        provider.free()

    def test_data_n(self) -> None:
        with self.assertRaises(NotImplementedError):
            _ = LinesContent([AZ_STRING]).data
