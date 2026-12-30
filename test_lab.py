import unittest
from analyze import analyze, ROOT


class DnsTests(unittest.TestCase):
    def test_negative(self):
        row = analyze(ROOT / 'before.pcap')[0]
        self.assertEqual((row['status'], row['ms']), ('NXDOMAIN', 24))

    def test_positive(self):
        row = analyze(ROOT / 'after.pcap')[0]
        self.assertEqual((row['status'], row['answers'], row['ms']),
                         ('ANSWER', ['192.0.2.80'], 18))

    def test_unanswered(self):
        row = analyze(ROOT / 'unanswered.pcap')[0]
        self.assertEqual((row['status'], row['ms']), ('NO_REPLY_SEEN', None))

    def test_control(self):
        for case in ('before', 'after', 'unanswered'):
            rows = analyze(ROOT / (case + '.pcap'))
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[1]['answers'], ['192.0.2.81'])
