import importlib.util, os, struct, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import sdtest


class TestChunkLayout(unittest.TestCase):
    def test_chunks_for_exact_and_short_tail(self):
        c = sdtest.chunks_for(4 * 1024 * 1024 * 3)
        self.assertEqual(c, [(0, 4 * 1024 * 1024),
                             (4 * 1024 * 1024, 4 * 1024 * 1024),
                             (8 * 1024 * 1024, 4 * 1024 * 1024)])
        c2 = sdtest.chunks_for(4 * 1024 * 1024 * 2 + 2 * 1024 * 1024)
        self.assertEqual(c2[-1], (8 * 1024 * 1024, 2 * 1024 * 1024))
        self.assertEqual(sum(n for _, n in c2), 10 * 1024 * 1024)

    def test_chunk_data_stamps_every_4k_sector(self):
        nonce = 0x123456789ABCDEF
        off = 4 * 1024 * 1024 * 7
        data = sdtest.chunk_data(nonce, off, sdtest.CHUNK)
        self.assertEqual(len(data), sdtest.CHUNK)
        for j in (0, 1, 511, 1023):
            tag = struct.unpack_from('<8sQQQ', data, j * sdtest.SECTOR)
            self.assertEqual(tag, (sdtest.MAGIC, nonce, off + j * sdtest.SECTOR, j))

    def test_deterministic_and_offset_dependent(self):
        a = sdtest.chunk_data(42, 0, sdtest.SECTOR)
        b = sdtest.chunk_data(42, 0, sdtest.SECTOR)
        c = sdtest.chunk_data(42, sdtest.SECTOR, sdtest.SECTOR)
        d = sdtest.chunk_data(43, 0, sdtest.SECTOR)
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)  # absolute offset differs (wrap-around detection)
        self.assertNotEqual(a, d)  # run nonce differs (stale/wrong-run detection)

    def test_stats(self):
        s = sdtest.stats([0.1] * 99 + [6.0])
        self.assertEqual(s['median'], 0.1)
        self.assertEqual(s['over5s'], 1)
        self.assertEqual(s['over1s'], 1)
        self.assertGreaterEqual(s['p99'], s['median'])
        # worst 256 MiB window = 64 chunks of 4 MiB
        vals = [0.1] * 64 + [1.0] * 64
        w = sdtest.stats(vals)
        self.assertEqual(w['worst_window_start_gib'], 0.25)
        self.assertAlmostEqual(w['worst_window_mib'], 4.0, places=1)


class TestConfigure(unittest.TestCase):
    def test_configure_device_and_protect(self):
        sdtest.configure('/dev/sdb', '/tmp/sdtest-unittest', [('0xdeadbeef', 62410752 * 512)], 9.5)
        self.assertEqual(sdtest.DEV, '/dev/sdb')
        self.assertEqual(sdtest.DEVNAME, 'sdb')
        self.assertEqual(sdtest.SYSDEV, '/sys/block/sdb')
        self.assertIsNotNone(sdtest.KERR_RE)
        self.assertTrue(sdtest.KERR_RE.search('kernel: I/O error, dev sdb, sector 123'))
        self.assertTrue(sdtest.KERR_RE.search('kernel: Sense Key : Hardware Error [current]'))
        # USB reset regex must be scoped to the card's USB port (or disabled)
        pat = sdtest._build_kerr('2-3')
        self.assertTrue(pat.search('usb 2-3: reset high-speed USB device number 4'))
        self.assertFalse(pat.search('usb 1-2: reset high-speed USB device number 9'))
        nopat = sdtest._build_kerr(None)
        self.assertFalse(nopat.search('usb 2-3: reset high-speed USB device number 4'))
        self.assertEqual(sdtest.parse_protect('0xdeadbeef@62410752'),
                         ('0xdeadbeef', 62410752 * 512))
        self.assertEqual(sdtest.parse_protect('0xdeadbeef'), ('0xdeadbeef', None))
        self.assertEqual(sdtest._usb_port_from_devpath(
            '/sys/devices/pci0000:00/0000:00:14.0/usb2/2-3/2-3:1.0/host0/target0:0:0/0:0:0:0'), '2-3')


if __name__ == '__main__':
    unittest.main()
