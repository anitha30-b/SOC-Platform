"""Only stdlib child processes and owned loopback sockets; no application imports."""
from pathlib import Path
import os
import runpy
import subprocess
import sys
import tempfile
import unittest

GUARD = Path(__file__).with_name('verification_network_guard.py')


class GuardTests(unittest.TestCase):
    def child(self, body):
        code = 'import runpy, socket\nrunpy.run_path(' + repr(str(GUARD)) + ')\n' + body
        result = subprocess.run([sys.executable, '-I', '-c', code], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_external_resolution_is_rejected_before_dns(self):
        self.child('''try:
    socket.getaddrinfo('synthetic.invalid', 443)
except RuntimeError:
    pass
else:
    raise AssertionError('External resolution was not blocked')
''')

    def test_external_connect_is_rejected_before_connection(self):
        self.child('''s = socket.socket()
try:
    s.connect(('198.51.100.10', 443))
except RuntimeError:
    pass
else:
    raise AssertionError('External connect was not blocked')
finally:
    s.close()
''')

    def test_external_udp_is_rejected_before_send(self):
        self.child('''s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto(b'synthetic-never-sent', ('198.51.100.10', 53))
except RuntimeError:
    pass
else:
    raise AssertionError('External datagram was not blocked')
finally:
    s.close()
''')

    def test_wildcard_bind_is_rejected(self):
        self.child('''s = socket.socket()
try:
    s.bind(('0.0.0.0', 0))
except RuntimeError:
    pass
else:
    raise AssertionError('Non-local bind was not blocked')
finally:
    s.close()
''')

    def test_owned_loopback_socket_pair_can_exchange_data(self):
        self.child('''with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    with socket.create_connection(listener.getsockname(), timeout=2) as client:
        server, _ = listener.accept()
        with server:
            client.sendall(b'fixture')
            assert server.recv(7) == b'fixture'
''')

    def test_child_test_path_preserves_only_the_reviewed_guard(self):
        namespace = runpy.run_path(str(GUARD.with_name('verify_source.py')), run_name='guard_path_fixture')
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            candidate = base/'candidate'
            (candidate/'deployment').mkdir(parents=True)
            guard = base/'guard'
            guard.mkdir()
            reviewed = GUARD.read_bytes()
            (candidate/'deployment/verification_network_guard.py').write_bytes(reviewed)
            (guard/'sitecustomize.py').write_bytes(reviewed)
            python_path = namespace['verification_python_path'](candidate, str(guard))
            self.assertEqual(python_path.split(os.pathsep)[0], str(guard.resolve()))
            (guard/'sitecustomize.py').write_text('# changed guard', encoding='utf-8')
            with self.assertRaises(ValueError):
                namespace['verification_python_path'](candidate, str(guard))


if __name__ == '__main__':
    unittest.main(verbosity=2)
