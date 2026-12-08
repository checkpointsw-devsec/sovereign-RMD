import argparse
import contextlib
import importlib.util
import io
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock


PROJECT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('install_portal', PROJECT / 'install-portal.py')
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)


class InstallerSettingsTest(unittest.TestCase):
    def test_preserves_unmanaged_settings_on_upgrade(self):
        with tempfile.TemporaryDirectory() as work:
            env = Path(work) / 'portal.env'
            env.write_text('PORTAL_PORT=8080\nPORTAL_PUBLIC_ORIGIN="https://portal.example.test"\n'
                           'GATEWAY_API_PORT=8081\nPORTAL_REQUIRE_MFA=true\n'
                           '# Administrator settings\nGATEWAY_ENROLLMENT_DISABLED=true\n'
                           'GATEWAY_REGISTRATION_CA_FILE="/app/config/registration ca.pem"\n'
                           'GATEWAY_ADDRESS_PORT=18082\nGATEWAYS_FILE=/app/data/gateways.json\n', encoding='utf-8')
            env.chmod(0o600)
            args = argparse.Namespace(yes=True, mode=None, portal_port=None, public_origin=None, api_port=None,
                                      require_mfa=None, gateway_public_domain=None)
            with mock.patch.object(installer, 'ENV_FILE', env), mock.patch.object(installer.os, 'chown'):
                previous = installer.read_settings()
                _, settings = installer.collect(args, previous)
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    installer.write_settings(settings, False)
                self.assertNotIn('registration ca.pem', output.getvalue())
                self.assertEqual(installer.read_settings(), previous)
                self.assertIn('GATEWAY_REGISTRATION_CA_FILE="/app/config/registration ca.pem"', env.read_text())
                self.assertEqual(env.stat().st_mode & 0o777, 0o600)
                args.mode, args.api_port = 'local', 0
                _, settings = installer.collect(args, previous)
                with contextlib.redirect_stdout(io.StringIO()):
                    installer.write_settings(settings, False)
                updated = installer.read_settings()
                self.assertNotIn('PORTAL_PUBLIC_ORIGIN', updated)
                self.assertNotIn('GATEWAY_API_PORT', updated)
                self.assertEqual(updated['GATEWAY_ENROLLMENT_DISABLED'], 'true')

    def test_compose_env_keeps_a_custom_proxy_port_and_unmanaged_settings(self):
        with tempfile.TemporaryDirectory() as work:
            compose_env = Path(work) / '.env'
            original = '# Local settings\nPROJECT_SETTING=keep\nPORTAL_PORT = 8080\n'
            compose_env.write_text(original, encoding='utf-8')
            compose_env.chmod(0o600)
            with mock.patch.object(installer, 'COMPOSE_ENV', compose_env), mock.patch.object(installer.os, 'fchown'), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                installer.write_compose_env('remote', 'local', '8097', True)
                self.assertIn('PORTAL_PORT=8097', output.getvalue())
                self.assertEqual(compose_env.read_text(encoding='utf-8'), original)
                installer.write_compose_env('remote', 'local', '8097', False)
                self.assertEqual(compose_env.read_text(encoding='utf-8'),
                                 '# Local settings\nPROJECT_SETTING=keep\nCOMPOSE_PROFILES=proxy\nPORTAL_PORT=8097\n')
                self.assertEqual(compose_env.stat().st_mode & 0o777, 0o600)
                installer.write_compose_env('local', 'local', '8097', False)
                self.assertEqual(compose_env.read_text(encoding='utf-8'), '# Local settings\nPROJECT_SETTING=keep\n')

    def test_migrates_the_stock_legacy_proxy_environment_only(self):
        compose_text = (PROJECT / 'docker-compose.yml').read_text(encoding='utf-8')
        marker = '    environment:\n      PORTAL_PORT: "${PORTAL_PORT:-8080}"\n'
        self.assertIn(marker, compose_text)
        legacy = compose_text.replace(marker, '    env_file: portal.env\n    environment:\n')
        with tempfile.TemporaryDirectory() as work:
            project = Path(work)
            compose = project / 'docker-compose.yml'
            compose.write_text('# Keep custom comments\n' + legacy, encoding='utf-8')
            compose.chmod(0o640)
            with mock.patch.object(installer, 'PROJECT', project), mock.patch.object(installer.os, 'fchown'), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                installer.migrate_proxy_environment(True)
                self.assertEqual(compose.read_text(encoding='utf-8'), '# Keep custom comments\n' + legacy)
                installer.migrate_proxy_environment(False)
                installer.migrate_proxy_environment(False)
                self.assertEqual(compose.read_text(encoding='utf-8'), '# Keep custom comments\n' + compose_text)
                self.assertEqual(compose.stat().st_mode & 0o777, 0o640)
                self.assertEqual(output.getvalue().count('Updated the bundled nginx service'), 1)
                custom = legacy.replace('    env_file: portal.env\n    environment:',
                                        '    env_file: [portal.env]\n    environment:')
                compose.write_text(custom, encoding='utf-8')
                installer.migrate_proxy_environment(False)
                self.assertEqual(compose.read_text(encoding='utf-8'), custom)
                self.assertIn('Review the custom proxy env_file', output.getvalue())

    def test_enrollment_defaults_to_8443_and_keeps_a_configured_port(self):
        options = ['install-portal.py', '--mode', 'remote', '--public-origin', 'https://portal.example.test',
                   '--enrollment-ip', '192.0.2.10', '--no-relay-firewall', '--yes']
        with mock.patch.object(installer.sys, 'argv', options):
            args = installer.parse_args()
        _, settings = installer.collect(args, {})
        self.assertEqual(settings['PORTAL_PORT'], '8080')
        self.assertEqual(installer.HTTPS_PORT, 443)
        with mock.patch.object(installer, 'enrollment_status', return_value=None):
            plan = installer.collect_enrollment(args, settings, False, {})
        self.assertEqual(plan['port'], 8443)

        with tempfile.TemporaryDirectory() as work:
            project = Path(work)
            data = project / 'data'
            data.mkdir()
            with contextlib.closing(sqlite3.connect(data / 'portal.sqlite3')) as connection:
                connection.execute('CREATE TABLE enrollment_settings (id, port)')
                connection.execute('INSERT INTO enrollment_settings VALUES (1, 18444)')
                connection.commit()
            with mock.patch.multiple(installer, PROJECT=project, DATA=data, CONFIG=project / 'config'), \
                    mock.patch.object(installer, 'container_running', return_value=False), \
                    mock.patch.object(installer, 'current_enrollment_tls'), contextlib.redirect_stdout(io.StringIO()):
                self.assertIsNone(installer.collect_enrollment(args, settings, False, {}))
                args.reconfigure_enrollment = True
                self.assertEqual(installer.collect_enrollment(args, settings, False, {})['port'], 18444)
                args.enrollment_port = 9443
                self.assertEqual(installer.collect_enrollment(args, settings, False, {})['port'], 9443)


class StandaloneInstallerTest(unittest.TestCase):
    image = 'ghcr.io/example/gateway-access-portal@sha256:' + 'a' * 64

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.project = Path(directory.name)
        patcher = mock.patch.object(installer, 'PROJECT', self.project)
        patcher.start()
        self.addCleanup(patcher.stop)
        output = contextlib.redirect_stdout(io.StringIO())
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def docker(self, command, dry_run, **kwargs):
        self.assertFalse(dry_run)
        if command[1] == 'cp':
            name = command[2].removeprefix('temporary-container:/app/deploy/')
            shutil.copyfile(PROJECT / name, command[3])
        return subprocess.CompletedProcess(command, 0, stdout='temporary-container\n' if command[1] == 'create' else '')

    def test_restores_only_missing_files_and_uses_the_prebuilt_image(self):
        (self.project / 'install-portal.py').touch()
        with mock.patch.object(installer, 'run', side_effect=self.docker) as run:
            self.assertTrue(installer.prepare_deployment_files(self.image, False))
        self.assertEqual([call.args[0][1] for call in run.call_args_list], ['pull', 'create', 'cp', 'cp', 'cp', 'rm'])
        self.assertEqual(run.call_args_list[0].args[0][-1], self.image)
        self.assertEqual(run.call_args_list[-1].args[0], ['docker', 'rm', '--volumes', 'temporary-container'])
        for name in installer.DEPLOYMENT_FILES:
            self.assertEqual((self.project / name).read_bytes(), (PROJECT / name).read_bytes())

        (self.project / 'proxy/nginx.conf').write_text('# custom\n', encoding='utf-8')
        (self.project / 'proxy/templates/portal.conf.template').unlink()
        with mock.patch.object(installer, 'run', side_effect=self.docker) as run:
            self.assertTrue(installer.prepare_deployment_files(self.image, False))
            self.assertFalse(installer.prepare_deployment_files(self.image, False))
        self.assertEqual([call.args[0][1] for call in run.call_args_list], ['pull', 'create', 'cp', 'rm'])
        self.assertEqual((self.project / 'proxy/nginx.conf').read_text(encoding='utf-8'), '# custom\n')

        with mock.patch.object(installer, 'run') as run:
            installer.start('remote', self.image, False, portal_image_pulled=True)
        self.assertEqual(run.call_args_list[0].args[0], ['docker', 'compose', 'pull', '--quiet', 'proxy'])
        self.assertEqual(run.call_args_list[1].args[0], ['docker', 'compose', 'up', '-d', '--remove-orphans', '--no-build'])

    def test_dry_run_changes_nothing_and_a_failed_extraction_leaves_no_files(self):
        with mock.patch.object(installer, 'run') as run:
            self.assertTrue(installer.prepare_deployment_files(self.image, True))
        run.assert_not_called()
        self.assertEqual(list(self.project.iterdir()), [])

        def copy_failure(command, dry_run, **kwargs):
            if command[1] == 'cp' and command[2].endswith('/nginx.conf'):
                raise installer.InstallError('Missing file')
            return self.docker(command, dry_run, **kwargs)

        with mock.patch.object(installer, 'run', side_effect=copy_failure) as run:
            with self.assertRaisesRegex(installer.InstallError, 'Could not extract proxy/nginx.conf'):
                installer.prepare_deployment_files(self.image, False)
        self.assertEqual(run.call_args.args[0], ['docker', 'rm', '--volumes', 'temporary-container'])
        self.assertEqual(list(self.project.iterdir()), [])


@unittest.skipUnless(shutil.which('openssl') and hasattr(os, 'O_PATH'), 'Linux and OpenSSL are required')
class InstallerEnrollmentTlsTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.project = Path(work.name)
        self.data = self.project / 'data'
        self.config = self.project / 'config'
        self.tls = self.data / 'tls'
        self.ca = self.tls / 'enrollment-ca.crt'
        self.ca_key = self.config / 'enrollment-ca.key'
        self.cert = self.tls / 'enrollment.crt'
        self.key = self.tls / 'enrollment.key'
        patches = mock.patch.multiple(installer, PROJECT=self.project, DATA=self.data, CONFIG=self.config,
                                      TLS_DIR=self.tls, ENROLL_CA_CERT=self.ca, ENROLL_CA_KEY=self.ca_key,
                                      LEGACY_ENROLL_CA_KEY=self.tls / 'enrollment-ca.key',
                                      ENROLL_CERT=self.cert, ENROLL_KEY=self.key)
        patches.start()
        self.addCleanup(patches.stop)
        ownership = mock.patch.object(installer.os, 'fchown')
        ownership.start()
        self.addCleanup(ownership.stop)
        output = contextlib.redirect_stdout(io.StringIO())
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def test_reuses_matching_pair_and_reissues_for_changed_ip(self):
        first = {'listen_ip': '192.0.2.10'}
        paths = installer.prepare_enrollment_tls(first, False)
        ca = self.ca.read_bytes()
        original = self.cert.read_bytes()
        private_key = self.key.read_bytes()
        self.assertEqual(installer.prepare_enrollment_tls(first, False), paths)
        self.assertEqual(self.cert.read_bytes(), original)

        second = {'listen_ip': '192.0.2.11', 'current_tls': paths}
        self.assertEqual(installer.prepare_enrollment_tls(second, True), paths)
        self.assertEqual(self.cert.read_bytes(), original)
        self.assertEqual(installer.prepare_enrollment_tls(second, False), paths)
        self.assertEqual(self.ca.read_bytes(), ca)
        self.assertNotEqual(self.cert.read_bytes(), original)
        self.assertEqual(self.key.read_bytes(), private_key)
        installer.openssl(['verify', '-verify_ip', second['listen_ip'], '-trusted', self.ca, self.cert])
        self.assertEqual(self.ca_key.stat().st_mode & 0o777, 0o600)
        self.assertFalse((self.tls / 'enrollment-ca.key').exists())

    def test_renews_expired_installer_certificate_for_same_ip(self):
        address = '192.0.2.10'
        plan = {'listen_ip': address}
        installer.prepare_enrollment_tls(plan, False)
        ca = self.ca.read_bytes()
        request = self.project / 'expired.csr'
        extensions = self.project / 'expired.ext'
        extensions.write_text('subjectAltName=IP:' + address + '\n', encoding='utf-8')
        installer.openssl(['req', '-new', '-key', self.key, '-out', request, '-subj', '/CN=' + address])
        installer.openssl(['x509', '-req', '-in', request, '-CA', self.ca, '-CAkey', self.ca_key,
                           '-set_serial', '123', '-days', '0', '-extfile', extensions, '-out', self.cert])
        self.assertEqual(installer.enrollment_certificate_problem(self.cert, self.key, address), 'the certificate has expired')
        installer.prepare_enrollment_tls(plan, False)
        self.assertEqual(self.ca.read_bytes(), ca)
        self.assertIsNone(installer.enrollment_certificate_problem(self.cert, self.key, address))

    def test_refuses_to_replace_external_tls_for_another_ip(self):
        self.config.mkdir()
        certificate = self.config / 'external.crt'
        key = self.config / 'external.key'
        installer.openssl(['req', '-x509', '-newkey', 'rsa:2048', '-days', '1', '-nodes', '-keyout', key,
                           '-out', certificate, '-subj', '/CN=192.0.2.10', '-addext', 'subjectAltName=IP:192.0.2.10'])
        original = certificate.read_bytes()
        paths = {'tlsCertFile': '/app/config/external.crt', 'tlsKeyFile': '/app/config/external.key', 'enrollmentCaFile': None}
        self.data.mkdir()
        with contextlib.closing(sqlite3.connect(self.data / 'portal.sqlite3')) as connection:
            connection.execute('CREATE TABLE enrollment_settings (id, tls_cert_file, tls_key_file, enrollment_ca_file)')
            connection.execute('INSERT INTO enrollment_settings VALUES (1, ?, ?, ?)', tuple(paths.values()))
            connection.commit()
        current = installer.current_enrollment_tls({})
        self.assertEqual(current, paths)
        self.assertEqual(installer.prepare_enrollment_tls({'listen_ip': '192.0.2.10', 'current_tls': current}, False), paths)
        with self.assertRaisesRegex(installer.InstallError, 'subject alternative name.*192.0.2.11'):
            installer.prepare_enrollment_tls({'listen_ip': '192.0.2.11', 'current_tls': current}, False)
        self.assertEqual(certificate.read_bytes(), original)
        self.assertFalse(self.tls.exists())


@unittest.skipUnless(hasattr(os, 'O_PATH'), 'Linux descriptor operations are required')
class InstallerManagedFilesTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.data = self.root / 'data'
        self.config = self.root / 'config'
        self.ca_key = self.config / 'enrollment-ca.key'
        self.legacy_ca_key = self.data / 'tls' / 'enrollment-ca.key'
        self.ssh = self.root / '.ssh'
        self.ssh.mkdir()
        self.key = 'ssh-ed25519 YWJj gateway-access-portal'
        self.account = mock.Mock(pw_dir=str(self.root), pw_uid=os.geteuid(), pw_gid=os.getegid())
        for patcher in (mock.patch.multiple(installer, DATA=self.data, CONFIG=self.config,
                                            ENROLL_CA_KEY=self.ca_key, LEGACY_ENROLL_CA_KEY=self.legacy_ca_key),
                        mock.patch.object(installer.os, 'fchown'),
                        mock.patch.object(installer.pwd, 'getpwnam', return_value=self.account)):
            patcher.start()
            self.addCleanup(patcher.stop)
        output = contextlib.redirect_stdout(io.StringIO())
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def test_repairs_permissions_and_migrates_ca_on_an_ordinary_rerun(self):
        self.legacy_ca_key.parent.mkdir(parents=True)
        self.legacy_ca_key.write_bytes(b'old issuer key')
        self.legacy_ca_key.chmod(0o600)
        database = self.data / 'portal.sqlite3'
        database.touch(mode=0o644)
        installer.prepare_folders(False)
        installer.prepare_folders(False)
        self.assertEqual(self.ca_key.read_bytes(), b'old issuer key')
        self.assertEqual(self.ca_key.stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.legacy_ca_key.exists())
        self.assertEqual(database.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.data.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o750)

    def test_permission_repair_rejects_nonregular_and_linked_data_entries(self):
        self.data.mkdir()
        foreign = self.root / 'external'
        foreign.write_bytes(b'unrelated file')
        foreign.chmod(0o644)
        candidate = self.data / 'entry'
        for name, make_entry in (('symbolic link', lambda: candidate.symlink_to(foreign)),
                                 ('hard link', lambda: os.link(foreign, candidate)),
                                 ('FIFO', lambda: os.mkfifo(candidate))):
            with self.subTest(entry=name):
                make_entry()
                with self.assertRaisesRegex(installer.InstallError, 'regular file with one link'):
                    installer.prepare_folders(False)
                candidate.unlink()
                self.assertEqual(foreign.read_bytes(), b'unrelated file')
                self.assertEqual(foreign.stat().st_mode & 0o777, 0o644)

    def test_permission_repair_keeps_the_open_inode_after_a_path_swap(self):
        self.data.mkdir()
        candidate = self.data / 'entry'
        moved = self.root / 'moved-entry'
        foreign = self.root / 'external'
        for path in (candidate, foreign):
            path.touch()
            path.chmod(0o644)
        initial = candidate.stat()

        def swap_before_chown(fd, _owner, _group):
            state = os.fstat(fd)
            if (state.st_dev, state.st_ino) == (initial.st_dev, initial.st_ino):
                candidate.rename(moved)
                candidate.symlink_to(foreign)

        with mock.patch.object(installer.os, 'fchown', side_effect=swap_before_chown):
            installer.prepare_folders(False)

        self.assertTrue(candidate.is_symlink())
        self.assertEqual(moved.stat().st_mode & 0o777, 0o600)
        self.assertEqual(foreign.stat().st_mode & 0o777, 0o644)

    def test_relay_key_update_rejects_symlinked_lock_and_authorized_keys(self):
        foreign = self.root / 'external'
        foreign.write_bytes(b'unrelated file')
        foreign.chmod(0o644)
        for name in ('.gateway-enrollment.lock', 'authorized_keys'):
            target = self.ssh / name
            target.symlink_to(foreign)
            with self.assertRaisesRegex(installer.InstallError, 'regular file with one link'):
                installer.authorize_portal_key(self.key, '192.0.2.10')
            target.unlink()
            self.assertEqual(foreign.read_bytes(), b'unrelated file')
            self.assertEqual(foreign.stat().st_mode & 0o777, 0o644)

    def test_relay_key_update_preserves_gateway_keys_and_is_idempotent(self):
        keys = self.ssh / 'authorized_keys'
        keys.write_text('# Keep the existing gateway entry\n', encoding='utf-8')
        self.assertTrue(installer.authorize_portal_key(self.key, '192.0.2.10'))
        lines = keys.read_text(encoding='utf-8').splitlines()
        self.assertEqual(lines[0], '# Keep the existing gateway entry')
        self.assertTrue(lines[1].endswith(self.key))
        self.assertEqual(keys.stat().st_mode & 0o777, 0o600)
        self.assertFalse(installer.authorize_portal_key(self.key, '192.0.2.10'))
        self.assertEqual(keys.read_text(encoding='utf-8').splitlines(), lines)


class ShellSourcesTest(unittest.TestCase):
    def test_shell_sources_use_lf(self):
        for filename in ('connector.sh', 'gateway-enrollment.sh', 'gateway-bootstrap.sh.in'):
            with self.subTest(filename=filename):
                source = PROJECT / 'gateway' / filename
                self.assertTrue(source.read_bytes().startswith(b'#!/bin/sh\n'))
                self.assertNotIn(b'\r', source.read_bytes())
                subprocess.run(['sh', '-n', source], check=True)

    def test_direct_connector_invocation_reaches_argument_validation(self):
        result = subprocess.run(['sh', PROJECT / 'gateway' / 'connector.sh'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('Usage:', result.stderr)


if __name__ == '__main__':
    unittest.main()
