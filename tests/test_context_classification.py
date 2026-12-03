import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                'support'))

from core.config import xsschecker
from core.htmlParser import htmlParser


class FakeResponse:
    def __init__(self, text):
        self.text = text


class ContextClassificationTest(unittest.TestCase):
    def classify(self, body):
        database = htmlParser(FakeResponse(body), None)
        return [entry['context'] for entry in database.values()]

    def test_html_text_node(self):
        self.assertEqual(
            self.classify('<div>%s</div>' % xsschecker), ['html'])

    def test_double_quoted_attribute(self):
        contexts = self.classify('<input value="%s">' % xsschecker)
        self.assertEqual(contexts, ['attribute'])

    def test_single_quoted_attribute(self):
        contexts = self.classify("<input value='%s'>" % xsschecker)
        self.assertEqual(contexts, ['attribute'])

    def test_unquoted_attribute(self):
        contexts = self.classify('<input value=%s>' % xsschecker)
        self.assertEqual(contexts, ['attribute'])

    def test_attribute_name_reflection_is_not_value(self):
        database = htmlParser(
            FakeResponse('<input %s=1>' % xsschecker), None)
        entry = next(iter(database.values()))
        self.assertEqual(entry['context'], 'attribute')
        self.assertEqual(entry['details']['type'], 'name')

    def test_script_reflection_midline_is_script_context(self):
        body = '<script>var a = "%s" + 1;\nvar b = 2;</script>' % xsschecker
        self.assertEqual(self.classify(body), ['script'])

    def test_closed_comment(self):
        self.assertEqual(
            self.classify('<!-- foo %s bar -->' % xsschecker), ['comment'])

    def test_unterminated_comment_stays_comment_context(self):
        database = htmlParser(
            FakeResponse('<!-- foo %s' % xsschecker), None)
        entry = next(iter(database.values()))
        self.assertEqual(entry['context'], 'comment')
        self.assertFalse(entry['details']['closed'])

    def test_parseable_unterminated_tag_stays_attribute(self):
        database = htmlParser(
            FakeResponse('<div class=%s' % xsschecker), None)
        entry = next(iter(database.values()))
        self.assertEqual(entry['context'], 'attribute')

    def test_unparseable_reflection_is_marked_unknown(self):
        database = htmlParser(
            FakeResponse('< %s' % xsschecker), None)
        entry = next(iter(database.values()))
        self.assertEqual(entry['context'], 'unknown')
        self.assertIn('reason', entry['details'])

    def test_every_reflection_is_accounted_for(self):
        body = ('<div>%s</div><input value="%s">'
                '<script>var a="%s";</script><!-- %s -->') % (
                    xsschecker, xsschecker, xsschecker, xsschecker)
        database = htmlParser(FakeResponse(body), None)
        self.assertEqual(len(database), 4)
        self.assertEqual(
            sorted(entry['context'] for entry in database.values()),
            ['attribute', 'comment', 'html', 'script'])


if __name__ == '__main__':
    unittest.main()
