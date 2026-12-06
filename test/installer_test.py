import argparse
import contextlib
import importlib.util
import io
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


@unittest.skipUnless(shutil.which('openssl'), 'OpenSSL is required')
class InstallerEnrollmentTlsTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.project = Path(work.name)
        self.data = self.project / 'data'
        self.config = self.project / 'config'
        self.tls = self.data / 'tls'
        self.ca = self.tls / 'enrollment-ca.crt'
        self.ca_key = self.tls / 'enrollment-ca.key'
        self.cert = self.tls / 'enrollment.crt'
        self.key = self.tls / 'enrollment.key'
        patches = mock.patch.multiple(installer, PROJECT=self.project, DATA=self.data, CONFIG=self.config,
                                      TLS_DIR=self.tls, ENROLL_CA_CERT=self.ca, ENROLL_CA_KEY=self.ca_key,
                                      ENROLL_CERT=self.cert, ENROLL_KEY=self.key)
        patches.start()
        self.addCleanup(patches.stop)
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


class ShellSourcesTest(unittest.TestCase):
    def test_shell_sources_use_lf(self):
        for filename in ('connector.sh', 'gateway-enrollment.sh', 'gateway-bootstrap.sh.in'):
            with self.subTest(filename=filename):
                source = PROJECT / filename
                self.assertTrue(source.read_bytes().startswith(b'#!/bin/sh\n'))
                self.assertNotIn(b'\r', source.read_bytes())
                subprocess.run(['sh', '-n', source], check=True)

    def test_direct_connector_invocation_reaches_argument_validation(self):
        result = subprocess.run(['sh', PROJECT / 'connector.sh'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('Usage:', result.stderr)


if __name__ == '__main__':
    unittest.main()
