import csv
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from run_model import aggregate, clean, run


class ModelTests(unittest.TestCase):
    def test_wrapped_values_and_blocked_observations(self):
        self.assertEqual(clean('src_ip="192.0.2.1"'), '192.0.2.1')
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'input.csv'
            p.write_text('src_ip,dst_ip,src_intf,dst_intf,dst_port,net_proto,event_action,data_timestamp\n'
                         'src_ip=192.0.2.1,dst_ip=198.51.100.1,src_intf=lan,dst_intf=dmz,dst_port=3389,net_proto=6,event_action=deny,data_timestamp=100\n'
                         'src_ip=192.0.2.1,dst_ip=198.51.100.1,src_intf=lan,dst_intf=dmz,dst_port=0,net_proto=1,event_action=accept,data_timestamp=110\n'
                         'src_ip=192.0.2.1,dst_ip=198.51.100.1,src_intf=lan,dst_intf=dmz,dst_port=bad,net_proto=6,event_action=accept,data_timestamp=120\n')
            nodes, edges, keys, features, audit = aggregate(p)
            self.assertIn('192.0.2.1', nodes)
            self.assertFalse(edges['192.0.2.1', '198.51.100.1', 3389]['traversable'])
            self.assertTrue(edges['192.0.2.1', '198.51.100.1', 0]['traversable'])
            self.assertEqual(features.tolist(), [[1, 2, 2, 1, 10]])
            self.assertEqual(audit['skipped_invalid'], 1)
            self.assertEqual(audit['valid_rows'], 2)

    def test_separate_training_and_scoring_is_reproducible(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for name, count in [('train.csv', 40), ('test.csv', 5)]:
                with (base/name).open('w', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(['src_ip', 'dst_ip', 'src_zone', 'dst_zone', 'dst_port', 'data_timestamp', 'event_action'])
                    for i in range(count):
                        for j in range(i % 4 + 1):
                            writer.writerow([f'192.0.2.{i+1}', '198.51.100.1', 'clients', 'servers', 443, 100+j, 'accept'])
            first = run(base/'train.csv', base/'test.csv', base/'one.json')
            second = run(base/'train.csv', base/'test.csv', base/'two.json')
            self.assertEqual(first, second)
            self.assertEqual(first['meta']['model']['training_pairs'], 40)
            self.assertEqual(first['meta']['model']['test_pairs'], 5)
            self.assertEqual(sum(e['n'] for e in first['edges']), first['meta']['audit']['valid_rows'])
            self.assertNotIn('metrics', first)
            self.assertTrue(all(0 <= e['score'] <= 1 for e in first['edges']))


if __name__ == '__main__':
    unittest.main()
