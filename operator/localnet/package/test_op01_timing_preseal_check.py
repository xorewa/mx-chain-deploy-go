"""Offline refusal checks for the frozen Node's OP01 launcher syntax."""
import importlib.util
from pathlib import Path
import unittest
from unittest import mock


path = Path(__file__).with_name('op01-timing-preseal-check.py')
spec = importlib.util.spec_from_file_location('op01_timing_preseal', path)
preseal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preseal)


class PresealLauncherTest(unittest.TestCase):
    def test_profile_selector_accepts_exact_3600_and_refuses_drift(self):
        node = 'a' * 40
        deploy = 'b' * 40
        launcher = '''nativeRuntimeLimit() {
  local limit=3600 profile_file actual
  case ${LOCALNET_RUNTIME_PROFILE:-legacy} in
    legacy|op01) ;;
    ordinary) limit=600 ;;
  esac
  [[ "$seconds" -ge 1 && "$seconds" -le "$limit" ]] || return 1
}
'''
        sources = {
            node + ':scripts/testnet/include/terminal.sh': launcher,
            deploy + ':operator/localnet/package/p7-op01-compose.py':
                '"gas_limit": numbers["gas_limit"], "poll_attempts": 60',
            deploy + ':operator/localnet/package/templates/local-overrides.sh':
                'export LOCALNET_MAX_SECONDS=600',
            deploy + ':operator/localnet/package/write-overrides.py': '--op01-timing op01-local-overrides.sh',
            deploy + ':operator/localnet/package/templates/op01-local-overrides.sh':
                'export LOCALNET_MAX_SECONDS=3600',
        }

        def fake_git(repo, *args):
            if args[0] == 'rev-parse':
                return args[1].replace('^{commit}', '') if 'commit' in args[1] else 'c' * 40
            if args[:3] == ('show', '-s', '--format=%G?'):
                return 'G'
            return sources[args[1]]

        with mock.patch.object(preseal, 'git', side_effect=fake_git):
            result = preseal.inspect('node', node, 'deploy', deploy)
            self.assertTrue(result['timing_source_ready'], result)
            sources[node + ':scripts/testnet/include/terminal.sh'] = launcher.replace(
                'legacy|op01) ;;', 'legacy) ;;')
            self.assertFalse(preseal.inspect('node', node, 'deploy', deploy)['timing_source_ready'])
            sources[node + ':scripts/testnet/include/terminal.sh'] = launcher.replace(
                'local limit=3600', 'local limit=600')
            self.assertFalse(preseal.inspect('node', node, 'deploy', deploy)['timing_source_ready'])


if __name__ == '__main__':
    unittest.main()
