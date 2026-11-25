"""Verify application-test guards without opening any target connection."""
import ast
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class VerificationIsolationTests(unittest.TestCase):
    def test_target_io_and_commands_are_blocked_but_asyncio_pipe_works(self):
        tree = ast.parse(Path(__file__).with_name('verify_source.py').read_text(encoding='utf-8'))
        bootstrap = next(ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
            and any(isinstance(name, ast.Name) and name.id == 'BOOTSTRAP' for name in node.targets))
        source = '''import asyncio, socket, subprocess, sys
def denied(call):
    try: call()
    except RuntimeError as error:
        assert 'Isolated verification blocked' in str(error), str(error)
    else: raise AssertionError('Target operation escaped the application-test guard')
denied(lambda: socket.socket().connect(('203.0.113.1', 80)))
denied(lambda: socket.socket().connect(('127.0.0.1', 9)))
denied(lambda: socket.socket().bind(('127.0.0.1', 0)))
denied(lambda: subprocess.run([sys.executable, '-c', 'print(123)']))
left, right = socket.socketpair()
left.close(); right.close()
async def local_task(): return 42
assert asyncio.run(local_task()) == 42
print('ISOLATION_PASS')
'''
        with tempfile.TemporaryDirectory(prefix='soc-test-guard-') as directory:
            root = Path(directory)
            path = root / 'backend/tests/isolation_fixture.py'
            path.parent.mkdir(parents=True)
            path.write_text(source, encoding='utf-8')
            env = dict(os.environ, PYTHON_DOTENV_DISABLED='1', PYTHONUTF8='1')
            result = subprocess.run([sys.executable, '-c', bootstrap, str(path)],
                cwd=root, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('ISOLATION_PASS', result.stdout)


if __name__ == '__main__': unittest.main(verbosity=2)
