import os
from pathlib import Path
import tempfile
import unittest

from fedora_system_monitor.capsules.resource_rescue.chrome_renderers import resolve_renderers


class RendererTests(unittest.TestCase):
    def test_scopes_client_ids_to_the_native_hosts_browser(self):
        with tempfile.TemporaryDirectory() as temp:
            proc = Path(temp)
            def process(pid, parent, args):
                path = proc / str(pid)
                path.mkdir()
                (path / 'exe').symlink_to('/opt/google/chrome/chrome')
                fields = ['S', str(parent)] + ['0'] * 17 + [str(pid*100), '0', '50']
                (path / 'stat').write_text(f'{pid} (chrome) ' + ' '.join(fields))
                (path / 'cmdline').write_bytes(args)
            process(10, 1, b'chrome\0')
            process(12, 10, b'chrome --type=zygote\0')
            process(14, 12, b'chrome --type=renderer --renderer-client-id=5\0')
            process(20, 1, b'chrome --user-data-dir=other\0')
            process(24, 20, b'chrome\0--type=renderer\0--renderer-client-id=5\0')
            info = resolve_renderers({5}, proc=proc, parent=10)
            self.assertEqual(info, {5: {'pid':14, 'start_ticks':1400,
                                        'rss_bytes':50 * os.sysconf('SC_PAGE_SIZE')}})
            self.assertEqual(resolve_renderers({5}, proc=proc, parent=20)[5]['pid'],24)
            process(15, 12, b'chrome --type=renderer --renderer-client-id=5\0')
            self.assertEqual(resolve_renderers({5}, proc=proc, parent=10), {})
            self.assertEqual(resolve_renderers({5}, proc=proc, parent=999), {})
