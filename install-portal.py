#!/usr/bin/env python3
"""Install or upgrade the Gateway Access portal as a Docker container on a Linux host.

Run it as root from the installation folder on the portal server:

    sudo python3 install-portal.py                 # interactive
    sudo python3 install-portal.py --dry-run       # show what would happen, change nothing
    sudo python3 install-portal.py --public-origin https://portal.example.com --api-port 8081 --require-mfa --yes
    sudo python3 install-portal.py --image registry.example.com/gateway-access-portal@sha256:...   # no checkout needed
    sudo python3 install-portal.py --publish-image registry.example.com/gateway-access-portal:1.5.0  # build once, push

What it does (see docs/admin/admin-guide.md, section 2):
  1. checks Docker and the Compose plugin,
  2. writes the non-secret settings to portal.env,
  3. prepares the private data folder (owned by the container account, 0700/0600) and the read-only
     config folder for certificates and the relay host key,
  4. remote mode: enables the HTTPS reverse proxy container (nginx, port 443) and creates a self-signed
     certificate in ./certs when none exists. Gateway web UIs use separate hostnames on the proxy.
  5. gateway enrollment (until it is configured, or with --reconfigure-enrollment): creates the enrollment
     TLS CA, certificate and key in ./data/tls, sets up the local SSH relay account "tunnel" and the
     loopback firewall for the tunnel ports, and stores the enrollment settings in the portal,
  6. builds the image and starts the containers with docker compose,
  7. waits for the portal and tells you how to read the one-time setup token.

Re-running it upgrades the image and keeps the data folder. It never reads, prints or stores passwords,
tokens or keys. Uses only the Python 3.9+ standard library.
"""

import argparse
from contextlib import ExitStack, closing, contextmanager, suppress
import fcntl
import ipaddress
import json
import os
import pwd
import secrets
import tempfile
import platform
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
from pathlib import Path
from stat import S_IMODE, S_ISDIR, S_ISREG
from urllib.parse import urlsplit

PROJECT = Path(__file__).resolve().parent
ENV_FILE = PROJECT / 'portal.env'
DATA = PROJECT / 'data'
CONFIG = PROJECT / 'config'
CERTS = PROJECT / 'certs'
CERT_FILE = CERTS / 'portal.crt'
KEY_FILE = CERTS / 'portal.key'
COMPOSE_ENV = PROJECT / '.env'
PROXY_PROFILE_LINE = 'COMPOSE_PROFILES=proxy'
LOCAL_IMAGE = 'gateway-access-portal:local'
DEPLOYMENT_FILES = ('docker-compose.yml', 'proxy/nginx.conf', 'proxy/templates/portal.conf.template')
# registry/path/name[:tag][@sha256:digest], lower case as Docker requires.
IMAGE_PATTERN = re.compile(r'^[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)+'
                           r'(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[a-f0-9]{64})?$')
CONTAINER_UID = 10001  # Must match the Dockerfile and docker-compose.yml.
CONTAINER_NAME = 'gateway-portal'
PROXY_CONTAINER_NAME = 'gateway-portal-proxy'
HTTPS_PORT = 443  # Must match proxy/templates/portal.conf.template.
DEFAULT_ENROLLMENT_PORT = 8443
# Enrollment TLS: a private CA (its certificate goes into every bundle) and the listener certificate it signs.
TLS_DIR = DATA / 'tls'
ENROLL_CA_CERT = TLS_DIR / 'enrollment-ca.crt'
ENROLL_CA_KEY = CONFIG / 'enrollment-ca.key'  # Kept root-only outside the writable data tree.
LEGACY_ENROLL_CA_KEY = TLS_DIR / 'enrollment-ca.key'
ENROLL_CERT = TLS_DIR / 'enrollment.crt'
ENROLL_KEY = TLS_DIR / 'enrollment.key'
ENROLL_CA_NAME = 'Gateway Access enrollment CA'
RELAY_HOST_KEY = CONFIG / 'relay-host-key.pub'
SSH_HOST_KEY = Path('/etc/ssh/ssh_host_ed25519_key.pub')
SSHD_DROPIN = Path('/etc/ssh/sshd_config.d/gateway-tunnel.conf')
TUNNEL_USER = 'tunnel'
PORTAL_KEY_COMMENT = 'gateway-access-portal'
FIREWALL_SCRIPT = Path('/usr/local/sbin/gateway-tunnel-firewall')
FIREWALL_UNIT = Path('/etc/systemd/system/gateway-tunnel-firewall.service')
FIREWALL_CHAIN = 'GATEWAY-TUNNELS'
BROWSER_SCRIPT = Path('/usr/local/sbin/gateway-browser-ports')
BROWSER_UNIT = Path('/etc/systemd/system/gateway-browser-ports.service')
LABEL = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
ENV_ASSIGNMENT = re.compile(r'^\s*([A-Z_][A-Z0-9_]*)(?:\s*[:=]\s*(.*))?\s*$')
ENV_HEADER = ('# Gateway Access portal settings, written by install-portal.py. Apply changes with: docker compose up -d\n'
              '# Only non-secret settings belong here. See docs/admin/admin-guide.md, section 9.\n')
INSTALLER_REMOVABLE_SETTINGS = {'PORTAL_PUBLIC_ORIGIN', 'GATEWAY_API_PORT'}


class InstallError(Exception):
    pass


def info(message):
    print('  ' + message)


def step(message):
    print('\n==> ' + message)


# --- Input validation -------------------------------------------------------------------------------

def valid_hostname(value):
    return len(value) <= 253 and all(LABEL.match(part) for part in value.split('.'))


def port(value):
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError('must be a port number')
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError('must be between 1 and 65535')
    return number


def optional_port(value):
    return 0 if str(value).strip() == '0' else port(value)


def https_origin(value):
    parts = urlsplit(str(value).strip())
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password or \
            parts.path not in ('', '/') or parts.query or parts.fragment or not valid_hostname(parts.hostname.lower()):
        raise argparse.ArgumentTypeError('use an HTTPS origin such as https://portal.example.com')
    return 'https://' + parts.netloc.lower()


def gateway_public_domain(value):
    value = value.strip().lower()
    if value and (len(value) > 211 or not valid_hostname(value)):
        raise argparse.ArgumentTypeError('use a public suffix for the gateway DNS names, without the wildcard')
    return value


def image_value(value):
    value = str(value).strip()
    if value.lower() == 'local':
        return 'local'
    if not IMAGE_PATTERN.match(value) or ('@' not in value and ':' not in value.rsplit('/', 1)[-1]):
        raise argparse.ArgumentTypeError('use a registry image with a tag or digest, e.g. registry.example.com/gateway-access-portal:1.5.0')
    return value


def mode_value(value):
    if value not in ('local', 'remote'):
        raise argparse.ArgumentTypeError('enter local or remote')
    return value


def ipv4_value(value):
    try:
        address = ipaddress.IPv4Address(str(value).strip())
    except ValueError:
        raise argparse.ArgumentTypeError('use an IPv4 address of this server, for example 192.168.10.5')
    if address.is_loopback or address.is_unspecified or address.is_multicast:
        raise argparse.ArgumentTypeError('use an address gateways can reach (not loopback or 0.0.0.0)')
    return str(address)


def port_range(value):
    match = re.fullmatch(r'\s*(\d+)\s*-\s*(\d+)\s*', str(value))
    if not match:
        raise argparse.ArgumentTypeError('use FIRST-LAST, for example 20000-32000')
    first, last = int(match.group(1)), int(match.group(2))
    if first < 1024 or last > 65535 or last - first < 2:
        raise argparse.ArgumentTypeError('use ports 1024-65535 with room for at least three ports')
    return first, last


def interface_value(value):
    value = str(value).strip()
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}', value):
        raise argparse.ArgumentTypeError('use an interface name such as Mgmt or eth1')
    return value


def relay_account(value):
    match = re.fullmatch(r'([a-zA-Z0-9_][a-zA-Z0-9_.-]*)@([a-zA-Z0-9][a-zA-Z0-9.-]*)', str(value).strip())
    if not match or not valid_hostname(match.group(2).lower()) or match.group(2).startswith('127.') or \
            match.group(2).lower() == 'localhost':
        raise argparse.ArgumentTypeError('use user@host with an address the gateways can reach, e.g. tunnel@relay.example.com')
    return match.group(0)


def user_list(value):
    names = [name.strip() for name in str(value).split(',') if name.strip()]
    for name in names:
        try:
            pwd.getpwnam(name)
        except KeyError:
            raise argparse.ArgumentTypeError('unknown local account: ' + name)
    return names


# --- Helpers -------------------------------------------------------------------------------------------

def run(command, dry_run, check=True, quiet=False):
    shown = ' '.join(str(part) for part in command)
    if dry_run:
        info('[dry-run] ' + shown)
        return subprocess.CompletedProcess(command, 0, '', '')
    result = subprocess.run([str(part) for part in command], cwd=PROJECT, text=True,
                            stdout=subprocess.PIPE if quiet else None, stderr=subprocess.PIPE if quiet else None)
    if check and result.returncode != 0:
        raise InstallError('Command failed (exit ' + str(result.returncode) + '): ' + shown)
    return result


def ask(prompt, default, convert=None, interactive=True):
    convert = convert or (lambda value: value)
    if not interactive:
        if default is None:
            raise InstallError('Missing value for "' + prompt + '". Pass it as an option.')
        return convert(default)
    while True:
        suffix = ' [' + str(default) + ']' if default not in (None, '') else ''
        answer = input('  ' + prompt + suffix + ': ').strip()
        if not answer and default is not None:
            answer = str(default)
        try:
            return convert(answer)
        except argparse.ArgumentTypeError as error:
            print('    ' + str(error))


def ask_yes(prompt, default, interactive=True):
    if not interactive:
        return default
    answer = input('  ' + prompt + (' [Y/n]' if default else ' [y/N]') + ': ').strip().lower()
    return default if not answer else answer in ('y', 'yes')


def port_in_use(number, host='127.0.0.1'):
    with socket.socket() as probe:
        probe.settimeout(0.5)
        return probe.connect_ex((host, number)) == 0


def primary_ipv4():
    """The address of the interface that holds the default route (no packet is sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(('192.0.2.1', 9))
            return probe.getsockname()[0]
    except OSError:
        return None


def container_path(path):
    return '/app/' + path.relative_to(PROJECT).as_posix()


def enrollment_host_path(filename):
    path = Path(filename)
    for mount in (DATA, CONFIG):
        root = Path(container_path(mount))
        if path.is_relative_to(root) and '..' not in path.relative_to(root).parts:
            return mount / path.relative_to(root)
    raise InstallError('Cannot verify enrollment TLS file ' + filename + ' from the installer. '
                       'Update the listener certificate and IP under Enrollment → Settings in the portal.')


def enrollment_database_path(previous):
    return enrollment_host_path(previous.get('GATEWAY_DATA_DIR') or '/app/data') / 'portal.sqlite3'


def current_enrollment_tls(previous):
    """Read the TLS references when reconfiguring an existing installation, including older portal images."""
    database = enrollment_database_path(previous)
    try:
        with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)) as connection:
            row = connection.execute('SELECT tls_cert_file, tls_key_file, enrollment_ca_file '
                                     'FROM enrollment_settings WHERE id = 1').fetchone()
    except sqlite3.Error as error:
        raise InstallError('Could not read the existing enrollment TLS settings. '
                           'Check that the enrollment database is available in ' + str(database.parent) + '.') from error
    if not row:
        raise InstallError('No existing enrollment TLS settings were found.')
    return dict(zip(('tlsCertFile', 'tlsKeyFile', 'enrollmentCaFile'), row))


def portal_node(arguments, payload=None):
    """Runs Configure-Enrollment.js inside the running portal container."""
    result = subprocess.run(['docker', 'compose', 'exec', '-T', 'portal', 'node', 'Configure-Enrollment.js', *arguments],
                            cwd=PROJECT, text=True, input=payload or '', stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode != 0:
        raise InstallError((result.stderr.strip() or 'Configure-Enrollment.js failed') + ' (docker compose logs portal)')
    return result.stdout.strip()


def enrollment_status(previous):
    """Read the current listener port even when the portal is stopped during an upgrade."""
    if container_running(CONTAINER_NAME):
        try:
            return json.loads(portal_node(['status']))
        except (InstallError, ValueError):
            pass
    try:
        database = enrollment_database_path(previous)
        with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)) as connection:
            row = connection.execute('SELECT port FROM enrollment_settings WHERE id = 1').fetchone()
    except (InstallError, sqlite3.Error):
        return {}
    return {'configured': True, 'enrollmentPort': row[0]} if row else {}


def container_running(name):
    return bool(subprocess.run(['docker', 'ps', '-q', '--filter', 'name=^' + name + '$'],
                               text=True, stdout=subprocess.PIPE).stdout.strip())


def read_settings():
    """Existing portal.env values become the defaults, so a rerun keeps the current configuration."""
    settings = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding='utf-8').splitlines():
            match = ENV_ASSIGNMENT.fullmatch(line)
            if match:
                raw = (match.group(2) or '').strip()
                quoted = re.fullmatch(r'''(['"])(.*?)\1\s*(?:#.*)?''', raw)
                settings[match.group(1)] = quoted.group(2) if quoted else re.split(r'\s+#', raw, maxsplit=1)[0].rstrip()
    return settings


# --- Steps ---------------------------------------------------------------------------------------------

def check_docker():
    if platform.system() != 'Linux':
        raise InstallError('The portal runs on Linux only. Run this installer on the Linux portal server.')
    if not shutil.which('docker'):
        raise InstallError('Docker was not found. Install Docker Engine and the Compose plugin, then run this again.')
    compose = subprocess.run(['docker', 'compose', 'version'], text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if compose.returncode != 0:
        raise InstallError('The Docker Compose plugin was not found ("docker compose version" failed).')
    info(compose.stdout.strip())


def collect(args, previous):
    interactive = not args.yes and sys.stdin.isatty()
    if interactive:
        step('Configuration (press Enter to keep the value shown)')
    default_mode = 'local' if previous and 'PORTAL_PUBLIC_ORIGIN' not in previous else 'remote'
    mode = args.mode or ask('Mode (remote = behind the HTTPS reverse proxy, local = browser on this server)',
                            default_mode, mode_value, interactive)
    portal_port = args.portal_port or ask('Portal port on 127.0.0.1', previous.get('PORTAL_PORT', 8080), port, interactive)
    settings = {'PORTAL_PORT': str(portal_port)}
    if mode == 'remote':
        origin = args.public_origin or ask('Public portal URL',
                                           previous.get('PORTAL_PUBLIC_ORIGIN'), https_origin, interactive)
        settings['PORTAL_PUBLIC_ORIGIN'] = origin
        domain = getattr(args, 'gateway_public_domain', None)
        if domain is not None:
            settings['GATEWAY_PUBLIC_DOMAIN'] = domain
    api_default = previous.get('GATEWAY_API_PORT', 8081 if mode == 'remote' else 0)
    api_port = args.api_port if args.api_port is not None else ask(
        'Provisioning API port on 127.0.0.1 (0 = off)', api_default, optional_port, interactive)
    if api_port:
        if api_port == portal_port:
            raise InstallError('The API port must differ from the portal port.')
        settings['GATEWAY_API_PORT'] = str(api_port)
    mfa_default = previous.get('PORTAL_REQUIRE_MFA', 'true') == 'true'
    require_mfa = args.require_mfa if args.require_mfa is not None else \
        ask_yes('Require two-step verification for all users', mfa_default, interactive)
    # Written either way, so a rerun keeps an administrator's "no" instead of falling back to the default.
    settings['PORTAL_REQUIRE_MFA'] = 'true' if require_mfa else 'false'
    return mode, settings


def collect_enrollment(args, settings, interactive, previous):
    """Returns the enrollment plan, or None when enrollment is left as it is."""
    if args.enrollment is False:
        return None
    status = enrollment_status(previous) or {}
    configured = status.get('configured')
    if configured and not args.reconfigure_enrollment:
        info('Gateway enrollment is already configured in the portal and is kept. Change it under Enrollment → Settings,')
        info('or rerun with --reconfigure-enrollment.')
        return None
    if interactive:
        step('Gateway enrollment (press Enter to keep the value shown)')
    if args.enrollment is None and not ask_yes('Configure gateway enrollment now', True, interactive):
        return None
    origin_host = urlsplit(settings.get('PORTAL_PUBLIC_ORIGIN', '')).hostname
    try:
        ip_default = ipv4_value(origin_host)
    except argparse.ArgumentTypeError:
        ip_default = primary_ipv4()
    listen_ip = args.enrollment_ip or ask('Enrollment listen IP (gateways connect to it)', ip_default, ipv4_value, interactive)
    reserved = {int(settings['PORTAL_PORT']), int(settings.get('GATEWAY_API_PORT', 0)),
                int(previous.get('GATEWAY_ADDRESS_PORT') or 0)}
    if settings.get('PORTAL_PUBLIC_ORIGIN'):
        reserved.add(HTTPS_PORT)
    default_port = status.get('enrollmentPort') or DEFAULT_ENROLLMENT_PORT
    while True:
        enroll_port = args.enrollment_port or ask('Enrollment HTTPS port', default_port, port, interactive)
        if enroll_port not in reserved:
            break
        if not interactive or args.enrollment_port:
            raise InstallError('Port ' + str(enroll_port) + ' is already used by the portal. Choose another enrollment port.')
        print('    port ' + str(enroll_port) + ' is already used by the portal (ports in use: ' +
              ', '.join(str(number) for number in sorted(reserved) if number) + ')')
    while True:
        first, last = args.tunnel_ports or ask('Gateway tunnel port range (3 ports per gateway)', '20000-32000',
                                               port_range, interactive)
        clash = [number for number in reserved | {enroll_port} if number and first <= number <= last]
        if not clash:
            break
        if not interactive:
            raise InstallError('The tunnel port range must not contain port ' + str(clash[0]) + '.')
        print('    the range must not contain port ' + str(clash[0]))
    try:
        low, high = (int(part) for part in Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
        if first <= high and last >= low:
            info('Warning: ' + str(first) + '-' + str(last) + ' overlaps the ephemeral port range ' + str(low) + '-' +
                 str(high) + '; outgoing connections may occupy tunnel ports.')
    except (OSError, ValueError):
        pass
    global_enrollment = args.global_enrollment if args.global_enrollment is not None else \
        ask_yes('Enable global reusable enrollment', True, interactive)
    interface = args.gateway_interface or ask('Gateway interface for the identity (its MAC address)', 'Mgmt',
                                              interface_value, interactive)
    relay_setup = args.relay_setup if args.relay_setup is not None else \
        ask_yes('Set up the SSH relay on this server (account "' + TUNNEL_USER + '")', True, interactive)
    # Gateways connect to this address, so it must be reachable from them (never loopback).
    relay_target = TUNNEL_USER + '@' + listen_ip if relay_setup else (args.relay_account or ask(
        'Relay account gateways and the portal connect to (user@host)', None, relay_account, interactive))
    firewall, allowed = False, []
    if relay_setup:
        firewall = args.relay_firewall if args.relay_firewall is not None else \
            ask_yes('Restrict new loopback connections to the tunnel ports (firewall)', True, interactive)
        if firewall:
            default_users = os.environ.get('SUDO_USER', '') if os.environ.get('SUDO_USER') not in (None, 'root') else ''
            allowed = args.firewall_allow_users if args.firewall_allow_users is not None else \
                ask('Additional accounts allowed to reach the tunnel ports (comma-separated, - for none)',
                    default_users or '-', lambda value: [] if value.strip() == '-' else user_list(value), interactive)
    return {
        'listen_ip': listen_ip, 'port': enroll_port, 'port_start': first, 'port_end': last,
        'global': global_enrollment, 'interface': interface, 'relay_setup': relay_setup, 'relay_target': relay_target,
        'firewall': firewall, 'allowed_users': allowed, 'force': bool(configured),
        'current_tls': current_enrollment_tls(previous) if configured else None,
        'listener_disabled': previous.get('GATEWAY_ENROLLMENT_DISABLED') == 'true'
    }


def write_settings(settings, dry_run):
    step('Writing settings to ' + str(ENV_FILE))
    if any(re.search(r'[\s"\'\\]', value) for value in settings.values()):
        raise InstallError('Settings must not contain spaces, quotes or backslashes.')
    if dry_run:
        info('[dry-run] ' + ' '.join(key + '=' + value for key, value in settings.items()))
        return
    # Keep administrator-managed Compose settings verbatim. The installer only owns the values it sets or clears.
    managed = settings.keys() | INSTALLER_REMOVABLE_SETTINGS
    previous = ENV_FILE.read_text(encoding='utf-8') if ENV_FILE.exists() else ''
    preserved = []
    for line in previous.removeprefix(ENV_HEADER).splitlines(keepends=True):
        assignment = ENV_ASSIGNMENT.fullmatch(line.rstrip('\r\n'))
        if not assignment or assignment.group(1) not in managed:
            preserved.append(line)
    content = ENV_HEADER + ''.join(key + '=' + value + '\n' for key, value in settings.items()) + ''.join(preserved)
    permissions = S_IMODE(ENV_FILE.stat().st_mode) if ENV_FILE.exists() else 0o644
    with tempfile.TemporaryDirectory(dir=ENV_FILE.parent) as work:
        candidate = Path(work) / ENV_FILE.name
        candidate.write_text(content, encoding='utf-8')
        os.chown(candidate, 0, 0)
        os.chmod(candidate, permissions)
        os.replace(candidate, ENV_FILE)


@contextmanager
def directory_fd(path):
    """Open every component of an absolute path without following symbolic links."""
    if not path.is_absolute() or '..' in path.parts:
        raise InstallError('Expected an absolute directory path: ' + str(path))
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(path.anchor, flags)
    try:
        for component in path.parts[1:]:
            try:
                child = os.open(component, flags, dir_fd=fd)
            except FileNotFoundError:
                raise
            except OSError as error:
                raise InstallError('Could not open directory without following links: ' + str(path)) from error
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def descriptor_path(fd):
    return Path('/proc/self/fd') / str(fd)


@contextmanager
def managed_directory(parent_fd, path, mode):
    with suppress(FileExistsError):
        os.mkdir(path.name, mode, dir_fd=parent_fd)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    except OSError as error:
        raise InstallError('Could not open directory without following links: ' + str(path)) from error
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def managed_entry(parent_fd, path, *, create=False, writable=False, directories=False):
    """Pin and validate the inode before opening it for file or metadata operations."""
    flags = os.O_RDWR if writable else os.O_RDONLY
    if create:
        try:
            fd = os.open(path.name, flags | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent_fd)
        except FileExistsError:
            pass
        else:
            try:
                yield fd, os.fstat(fd)
            finally:
                os.close(fd)
            return
    # O_PATH inspects a symlink, FIFO or device without following it or opening it for I/O.
    pinned = os.open(path.name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        state = os.fstat(pinned)
        if directories and S_ISDIR(state.st_mode):
            fd = os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=pinned)
        elif S_ISREG(state.st_mode) and state.st_nlink == 1:
            fd = os.open(descriptor_path(pinned), flags | os.O_NONBLOCK)
        else:
            expected = 'a directory or a regular file with one link' if directories else 'a regular file with one link'
            raise InstallError('Expected ' + expected + ': ' + str(path))
        try:
            state = os.fstat(fd)
            if S_ISREG(state.st_mode) and state.st_nlink != 1:
                raise InstallError('Expected a regular file with one link: ' + str(path))
            yield fd, state
        finally:
            os.close(fd)
    finally:
        os.close(pinned)


def apply_folder_permissions(fd, path, owner, group, directory_mode, file_mode, legacy_ca_inode=None):
    os.fchown(fd, owner, group)
    os.fchmod(fd, directory_mode)
    for name in os.listdir(fd):
        entry = path / name
        try:
            with managed_entry(fd, entry, directories=True) as (child_fd, state):
                if S_ISDIR(state.st_mode):
                    # A concurrent installer may still be using its private staging directory.
                    if entry.name.startswith('.gateway-install.') and state.st_uid == 0 and S_IMODE(state.st_mode) == 0o700:
                        continue
                    apply_folder_permissions(child_fd, entry, owner, group, directory_mode, file_mode, legacy_ca_inode)
                elif entry == ENROLL_CA_KEY or (state.st_dev, state.st_ino) == legacy_ca_inode:
                    os.fchown(child_fd, 0, 0)
                    os.fchmod(child_fd, 0o600)
                else:
                    os.fchown(child_fd, owner, group)
                    os.fchmod(child_fd, file_mode)
        except FileNotFoundError:
            # The running portal can remove transient files between listing and opening.
            continue


@contextmanager
def private_staging_directory(parent_fd, parent):
    """Keep staged data on the destination filesystem, inaccessible to the directory's writer."""
    name = '.gateway-install.' + secrets.token_hex(16)
    os.mkdir(name, 0o700, dir_fd=parent_fd)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
        try:
            state = os.fstat(fd)
            if state.st_uid != os.geteuid() or S_IMODE(state.st_mode) != 0o700:
                raise InstallError('Could not open a private staging directory in ' + str(parent))
            try:
                yield fd
            finally:
                for entry in os.listdir(fd):
                    os.unlink(entry, dir_fd=fd)
        finally:
            os.close(fd)
    finally:
        with suppress(FileNotFoundError):
            os.rmdir(name, dir_fd=parent_fd)


def replace_managed_file(parent_fd, path, content, owner, group, mode):
    with private_staging_directory(parent_fd, path.parent) as stage_fd:
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=stage_fd)
        with os.fdopen(fd, 'wb') as staged:
            staged.write(content)
            staged.flush()
            os.fchown(fd, owner, group)
            os.fchmod(fd, mode)
            os.fsync(fd)
        os.replace(path.name, path.name, src_dir_fd=stage_fd, dst_dir_fd=parent_fd)
        os.fsync(parent_fd)


def migrate_enrollment_ca_key(config_fd):
    legacy = LEGACY_ENROLL_CA_KEY
    try:
        with directory_fd(legacy.parent) as parent_fd:
            with managed_entry(parent_fd, legacy) as (fd, state):
                if state.st_uid != os.geteuid() or S_IMODE(state.st_mode) & 0o077:
                    raise InstallError('Refusing to migrate an enrollment CA key without private permissions: ' + str(legacy))
                with os.fdopen(fd, 'rb', closefd=False) as source:
                    key = source.read()
                try:
                    with managed_entry(config_fd, ENROLL_CA_KEY) as (key_fd, _):
                        with os.fdopen(key_fd, 'rb', closefd=False) as existing:
                            if existing.read() != key:
                                raise InstallError('The old and new enrollment CA keys differ. Resolve the conflict before upgrading.')
                except FileNotFoundError:
                    replace_managed_file(config_fd, ENROLL_CA_KEY, key, 0, 0, 0o600)
                identity = (state.st_dev, state.st_ino)
                with suppress(FileNotFoundError):
                    current = os.stat(legacy.name, dir_fd=parent_fd, follow_symlinks=False)
                    if (current.st_dev, current.st_ino) == identity:
                        os.unlink(legacy.name, dir_fd=parent_fd)
                # If the running portal moved the legacy file, pin its inode for the rest of the repair.
                return os.dup(fd) if os.fstat(fd).st_nlink else None
    except FileNotFoundError:
        return None


def prepare_folders(dry_run):
    step('Preparing folders')
    if dry_run:
        info('[dry-run] ' + str(DATA) + ': owner ' + str(CONTAINER_UID) + ', folders 0700, files 0600')
        info('[dry-run] ' + str(CONFIG) + ': owner root, group ' + str(CONTAINER_UID) + ', folders 0750, files 0640')
        return
    # Migrate the private issuer key before repairing ownership in the writable data tree.
    with ExitStack() as protected:
        legacy_ca_inode = None
        with directory_fd(CONFIG.parent) as parent_fd:
            with managed_directory(parent_fd, CONFIG, 0o750) as fd:
                os.fchown(fd, 0, CONTAINER_UID)
                os.fchmod(fd, 0o750)
                legacy_ca_fd = migrate_enrollment_ca_key(fd)
                if legacy_ca_fd is not None:
                    protected.callback(os.close, legacy_ca_fd)
                    state = os.fstat(legacy_ca_fd)
                    legacy_ca_inode = (state.st_dev, state.st_ino)
                apply_folder_permissions(fd, CONFIG, 0, CONTAINER_UID, 0o750, 0o640)
        with directory_fd(DATA.parent) as parent_fd:
            with managed_directory(parent_fd, DATA, 0o700) as fd:
                apply_folder_permissions(fd, DATA, CONTAINER_UID, CONTAINER_UID, 0o700, 0o600, legacy_ca_inode)
    info(str(DATA) + ' is private to the container account (UID ' + str(CONTAINER_UID) + ').')
    info('Enrollment TLS files are in ' + str(TLS_DIR) + ', the relay host key is in ' + str(CONFIG) + '.')


def openssl(arguments, *, pass_fds=()):
    result = subprocess.run(['openssl', *[str(part) for part in arguments]], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, pass_fds=pass_fds)
    if result.returncode != 0:
        raise InstallError('openssl failed: ' + (result.stderr.strip().splitlines() or ['unknown error'])[-1])
    return result.stdout


def enrollment_certificate_problem(certificate, key, address):
    try:
        start = openssl(['x509', '-in', certificate, '-noout', '-startdate']).partition('=')[2].strip()
        if ssl.cert_time_to_seconds(start) > time.time():
            return 'the certificate is not valid yet'
    except (InstallError, ValueError):
        return 'the certificate could not be read'
    try:
        openssl(['x509', '-in', certificate, '-noout', '-checkend', '0'])
    except InstallError:
        return 'the certificate has expired'
    try:
        openssl(['x509', '-in', certificate, '-noout', '-checkip', address])
    except InstallError:
        return 'the certificate needs an IP subject alternative name for ' + address
    try:
        cert_key = openssl(['x509', '-in', certificate, '-noout', '-pubkey'])
        if openssl(['pkey', '-in', key, '-passin', 'pass:', '-pubout']) != cert_key:
            return 'the private key does not match the certificate'
    except InstallError:
        return 'the private key could not be read'


def usable_private_key(key, *, pass_fds=()):
    if not key.is_file():
        return False
    try:
        openssl(['pkey', '-in', key, '-passin', 'pass:', '-noout', '-check'], pass_fds=pass_fds)
        return True
    except InstallError:
        return False


def installer_issued_certificate(certificate, ca_key):
    if not ENROLL_CA_CERT.is_file() or not ca_key.is_file():
        return False
    try:
        subject = openssl(['x509', '-in', ENROLL_CA_CERT, '-noout', '-subject', '-nameopt', 'RFC2253']).strip()
        if subject != 'subject=CN=' + ENROLL_CA_NAME:
            return False
        openssl(['verify', '-no_check_time', '-trusted', ENROLL_CA_CERT, certificate])
        return True
    except InstallError:
        return False


def prepare_enrollment_tls(plan, dry_run):
    """Validate the listener pair and renew installer-issued certificates with the existing CA."""
    step('Preparing the enrollment TLS files in ' + str(TLS_DIR))
    address = plan['listen_ip']
    current = plan.get('current_tls')
    certificate = enrollment_host_path(current['tlsCertFile']) if current else ENROLL_CERT
    key = enrollment_host_path(current['tlsKeyFile']) if current else ENROLL_KEY
    ca_key = ENROLL_CA_KEY if ENROLL_CA_KEY.exists() or ENROLL_CA_KEY.is_symlink() else LEGACY_ENROLL_CA_KEY
    default_paths = certificate == ENROLL_CERT and key == ENROLL_KEY
    if certificate.exists() != key.exists() or (not default_paths and not certificate.exists()):
        raise InstallError('Provide the enrollment certificate at ' + str(certificate) + ' and its private key at ' + str(key) + '.')
    if (certificate.exists() or not dry_run) and not shutil.which('openssl'):
        raise InstallError('Install openssl to verify or issue enrollment TLS certificates.')
    if certificate.exists():
        problem = enrollment_certificate_problem(certificate, key, address)
        if not problem:
            info('Keeping the existing enrollment certificate for ' + address + '.')
            return current or {'tlsCertFile': container_path(certificate), 'tlsKeyFile': container_path(key),
                               'enrollmentCaFile': container_path(ENROLL_CA_CERT) if ENROLL_CA_CERT.exists() else None}
        if not default_paths or not installer_issued_certificate(certificate, ca_key):
            raise InstallError('Cannot reuse enrollment TLS for ' + address + ' because ' + problem + '. Put a valid certificate '
                               'with this IP in its subject alternative names at ' + str(certificate) +
                               ' and its matching private key at ' + str(key) + ', then rerun the installer.')
    if not ENROLL_CA_CERT.exists() and ca_key.exists():
        raise InstallError(ENROLL_CA_KEY.name + ' exists without ' + ENROLL_CA_CERT.name + ' in ' + str(TLS_DIR) + '.')
    new_ca = not ENROLL_CA_CERT.exists()
    if not new_ca and not ca_key.exists():
        raise InstallError('Cannot issue ' + ENROLL_CERT.name + ': ' + ENROLL_CA_KEY.name + ' is missing. Put your own ' +
                           ENROLL_CERT.name + ' and ' + ENROLL_KEY.name + ' in ' + str(TLS_DIR) + ', or remove ' +
                           ENROLL_CA_CERT.name + ' to create a new CA (gateways then need new bundles).')
    if not new_ca:
        try:
            openssl(['x509', '-in', ENROLL_CA_CERT, '-noout', '-checkend', '0'])
        except InstallError as error:
            raise InstallError('The enrollment CA is expired or unreadable. Replace the CA and distribute new bundles, '
                               'or install your own enrollment certificate and matching private key.') from error
    names = 'IP:' + address
    paths = {'tlsCertFile': container_path(ENROLL_CERT), 'tlsKeyFile': container_path(ENROLL_KEY),
             'enrollmentCaFile': container_path(ENROLL_CA_CERT)}
    if dry_run:
        info('[dry-run] ' + ('create a private enrollment CA (10 years) and ' if new_ca else 'use the existing CA to issue ') +
             ENROLL_CERT.name + ' for ' + names + ' (825 days)')
        return paths
    issue_enrollment_tls(address, new_ca, ca_key)
    info(('Created a private enrollment CA and ' if new_ca else 'Issued ') + ENROLL_CERT.name + ' for ' + names + ' (825 days).')
    return paths


def issue_enrollment_tls(address, new_ca, ca_key):
    with directory_fd(DATA.parent) as parent_fd:
        with managed_directory(parent_fd, DATA, 0o700) as data_fd:
            with managed_directory(data_fd, TLS_DIR, 0o700) as tls_fd:
                write_enrollment_tls(address, new_ca, ca_key, tls_fd)


def write_enrollment_tls(address, new_ca, ca_key, tls_fd):
    old_umask = os.umask(0o077)
    try:
        with private_staging_directory(tls_fd, TLS_DIR) as work_fd, ExitStack() as keys:
            work = descriptor_path(work_fd)
            inherited = (work_fd,)
            ca_certificate = ENROLL_CA_CERT
            if new_ca:
                ca_certificate = work / ENROLL_CA_CERT.name
                ca_key = work / ENROLL_CA_KEY.name
                openssl(['req', '-x509', '-newkey', 'rsa:3072', '-sha256', '-days', '3650', '-nodes',
                         '-keyout', ca_key, '-out', ca_certificate, '-subj', '/CN=' + ENROLL_CA_NAME,
                         '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
                         '-addext', 'keyUsage=critical,keyCertSign,cRLSign'], pass_fds=inherited)
            else:
                cert_fd, _ = keys.enter_context(managed_entry(tls_fd, ENROLL_CA_CERT))
                ca_dir_fd = keys.enter_context(directory_fd(ca_key.parent))
                ca_fd, state = keys.enter_context(managed_entry(ca_dir_fd, ca_key))
                if state.st_uid != os.geteuid() or S_IMODE(state.st_mode) & 0o077:
                    raise InstallError('Refusing to sign with an enrollment CA key without private permissions: ' + str(ca_key))
                ca_certificate, ca_key = descriptor_path(cert_fd), descriptor_path(ca_fd)
                inherited += (cert_fd, ca_fd)
            extensions = work / 'server.ext'
            extensions.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n'
                                  'extendedKeyUsage=serverAuth\nsubjectAltName=IP:' + address + '\n', encoding='utf-8')
            request = work / 'server.csr'
            next_key = work / ENROLL_KEY.name
            next_certificate = work / ENROLL_CERT.name
            try:
                listener_key_fd, _ = keys.enter_context(managed_entry(tls_fd, ENROLL_KEY))
            except FileNotFoundError:
                old_key = False
            else:
                listener_key = descriptor_path(listener_key_fd)
                inherited += (listener_key_fd,)
                old_key = usable_private_key(listener_key, pass_fds=inherited)
            key_args = ['-key', listener_key, '-passin', 'pass:'] if old_key else [
                '-newkey', 'rsa:3072', '-nodes', '-keyout', next_key]
            openssl(['req', '-new', *key_args, '-out', request, '-subj', '/CN=' + address], pass_fds=inherited)
            openssl(['x509', '-req', '-in', request, '-CA', ca_certificate, '-CAkey', ca_key,
                     '-set_serial', '0x' + secrets.token_hex(16), '-days', '825', '-sha256', '-extfile', extensions,
                     '-out', next_certificate], pass_fds=inherited)
            openssl(['verify', '-verify_ip', address, '-purpose', 'sslserver', '-trusted', ca_certificate, next_certificate],
                    pass_fds=inherited)
            if new_ca:
                with directory_fd(CONFIG.parent) as parent_fd:
                    with managed_directory(parent_fd, CONFIG, 0o750) as config_fd:
                        os.fchown(config_fd, 0, CONTAINER_UID)
                        os.fchmod(config_fd, 0o750)
                        replace_managed_file(config_fd, ENROLL_CA_KEY, ca_key.read_bytes(), 0, 0, 0o600)
                os.replace(ca_certificate.name, ENROLL_CA_CERT.name, src_dir_fd=work_fd, dst_dir_fd=tls_fd)
            if not old_key:
                os.replace(next_key.name, ENROLL_KEY.name, src_dir_fd=work_fd, dst_dir_fd=tls_fd)
            os.replace(next_certificate.name, ENROLL_CERT.name, src_dir_fd=work_fd, dst_dir_fd=tls_fd)
    finally:
        os.umask(old_umask)


def run_checked(command, message):
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode != 0:
        raise InstallError(message + ': ' + (result.stderr.strip() or result.stdout.strip()))
    return result.stdout


def sshd_effective(user):
    return run_checked(['sshd', '-T', '-C', 'user=' + user + ',host=localhost,addr=127.0.0.1'],
                       'Could not read the sshd configuration')


@contextmanager
def relay_ssh_directory(account):
    home = Path(account.pw_dir)
    path = home / '.ssh'
    with directory_fd(home) as home_fd:
        with managed_directory(home_fd, path, 0o700) as fd:
            os.fchown(fd, account.pw_uid, account.pw_gid)
            os.fchmod(fd, 0o700)
            yield fd, path


def setup_relay(dry_run):
    """Local relay: the tunnel account, its sshd restrictions and the pinned host key (admin guide, section 4)."""
    step('Setting up the SSH relay account "' + TUNNEL_USER + '" on this server')
    dropin = ('# Gateway Access relay account, written by install-portal.py. Applies only to the tunnel account.\n'
              'Match User ' + TUNNEL_USER + '\n'
              '    PasswordAuthentication no\n'
              '    KbdInteractiveAuthentication no\n'
              '    GatewayPorts no\n'
              '    AllowStreamLocalForwarding no\n'
              '    AllowAgentForwarding no\n'
              '    X11Forwarding no\n'
              '    PermitTTY no\n'
              '    ClientAliveInterval 20\n'
              '    ClientAliveCountMax 3\n')
    if dry_run:
        info('[dry-run] create account ' + TUNNEL_USER + ' with ~/.ssh/authorized_keys (if missing)')
        info('[dry-run] write ' + str(SSHD_DROPIN) + ', check it with sshd -t and reload sshd')
        info('[dry-run] copy ' + str(SSH_HOST_KEY) + ' to ' + str(RELAY_HOST_KEY))
        return
    if not SSH_HOST_KEY.exists() or not shutil.which('sshd'):
        raise InstallError('OpenSSH server is not installed (' + str(SSH_HOST_KEY) + ' missing). Install openssh-server first.')
    try:
        account = pwd.getpwnam(TUNNEL_USER)
        info('Account ' + TUNNEL_USER + ' exists.')
    except KeyError:
        run_checked(['useradd', '--create-home', '--shell', '/bin/sh', TUNNEL_USER], 'Could not create ' + TUNNEL_USER)
        account = pwd.getpwnam(TUNNEL_USER)
        info('Created account ' + TUNNEL_USER + ' (no password; key sign-in only).')
    with relay_ssh_directory(account) as (ssh_fd, ssh_dir):
        with managed_entry(ssh_fd, ssh_dir / 'authorized_keys', create=True) as (key_fd, _):
            os.fchown(key_fd, account.pw_uid, account.pw_gid)
            os.fchmod(key_fd, 0o600)
    if not SSHD_DROPIN.exists() or SSHD_DROPIN.read_text(encoding='utf-8') != dropin:
        others = [user for user in (os.environ.get('SUDO_USER'), 'root') if user]
        before = {user: sshd_effective(user) for user in others}
        previous = SSHD_DROPIN.read_text(encoding='utf-8') if SSHD_DROPIN.exists() else None
        SSHD_DROPIN.parent.mkdir(exist_ok=True)
        SSHD_DROPIN.write_text(dropin, encoding='utf-8')
        os.chmod(SSHD_DROPIN, 0o644)
        check = subprocess.run(['sshd', '-t'], text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        effective = sshd_effective(TUNNEL_USER) if check.returncode == 0 else ''
        changed = [user for user in others if check.returncode == 0 and sshd_effective(user) != before[user]]
        if check.returncode != 0 or 'passwordauthentication no' not in effective or changed:
            if previous is None:
                SSHD_DROPIN.unlink()
            else:
                SSHD_DROPIN.write_text(previous, encoding='utf-8')
            raise InstallError('The sshd restriction for ' + TUNNEL_USER + ' could not be applied safely, so it was removed. ' +
                               (check.stderr.strip() or ('It changed settings for ' + ', '.join(changed) if changed else
                                'Check that /etc/ssh/sshd_config includes sshd_config.d/*.conf.')))
        reload = subprocess.run(['systemctl', 'reload-or-restart', 'ssh'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if reload.returncode != 0:
            subprocess.run(['systemctl', 'reload-or-restart', 'sshd'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        info('Wrote ' + str(SSHD_DROPIN) + ' (key sign-in only, no shells or extra forwarding) and reloaded sshd.')
    with directory_fd(CONFIG.parent) as parent_fd:
        with managed_directory(parent_fd, CONFIG, 0o750) as config_fd:
            replace_managed_file(config_fd, RELAY_HOST_KEY, SSH_HOST_KEY.read_bytes(), 0, CONTAINER_UID, 0o640)
    info('Pinned the relay host key: ' + str(RELAY_HOST_KEY))


def install_firewall(plan, dry_run):
    """Only the tunnel account, the portal container and the listed accounts may open loopback connections to the
    tunnel ports (admin guide, section 4). A systemd unit reapplies the rules at boot."""
    step('Restricting loopback connections to the tunnel ports ' + str(plan['port_start']) + '-' + str(plan['port_end']))
    users = [TUNNEL_USER, str(CONTAINER_UID), *[user for user in plan['allowed_users'] if user != TUNNEL_USER]]
    accepts = ''.join('    iptables -w -A "$CHAIN" -m owner --uid-owner ' + user + ' -j ACCEPT\n' for user in users)
    script = ('#!/bin/sh\n'
              '# Written by install-portal.py. Only these accounts may open new loopback connections to the gateway\n'
              '# tunnel ports: ' + ', '.join(users) + '. Usage: ' + FIREWALL_SCRIPT.name + ' start|stop\n'
              'set -eu\n'
              'CHAIN=' + FIREWALL_CHAIN + '\n'
              'PORTS=' + str(plan['port_start']) + ':' + str(plan['port_end']) + '\n'
              'remove_jumps() {\n'
              '    iptables -w -S OUTPUT | grep -e "-j $CHAIN\\$" | sed "s/^-A /-D /" | while read -r rule; do\n'
              '        iptables -w $rule\n'
              '    done\n'
              '}\n'
              'case "${1:-start}" in\n'
              'start)\n'
              '    iptables -w -N "$CHAIN" 2>/dev/null || iptables -w -F "$CHAIN"\n' +
              accepts +
              '    iptables -w -A "$CHAIN" -p tcp -j REJECT --reject-with tcp-reset\n'
              '    remove_jumps\n'
              '    iptables -w -I OUTPUT 1 -o lo -p tcp --syn --dport "$PORTS" -j "$CHAIN"\n'
              '    ;;\n'
              'stop)\n'
              '    remove_jumps\n'
              '    iptables -w -F "$CHAIN" 2>/dev/null || true\n'
              '    iptables -w -X "$CHAIN" 2>/dev/null || true\n'
              '    ;;\n'
              '*) echo "Usage: $0 start|stop" >&2; exit 2 ;;\n'
              'esac\n')
    unit = ('[Unit]\n'
            'Description=Gateway Access: restrict loopback connections to the gateway tunnel ports\n'
            'After=network-pre.target\n'
            'Wants=network-pre.target\n\n'
            '[Service]\n'
            'Type=oneshot\n'
            'RemainAfterExit=yes\n'
            'ExecStart=' + str(FIREWALL_SCRIPT) + ' start\n'
            'ExecStop=' + str(FIREWALL_SCRIPT) + ' stop\n\n'
            '[Install]\n'
            'WantedBy=multi-user.target\n')
    if dry_run:
        info('[dry-run] write ' + str(FIREWALL_SCRIPT) + ' and ' + str(FIREWALL_UNIT) + ', allowed: ' + ', '.join(users))
        return
    if not shutil.which('iptables'):
        raise InstallError('iptables was not found. Install it or rerun with --no-relay-firewall.')
    FIREWALL_SCRIPT.write_text(script, encoding='utf-8')
    os.chmod(FIREWALL_SCRIPT, 0o755)
    FIREWALL_UNIT.write_text(unit, encoding='utf-8')
    os.chmod(FIREWALL_UNIT, 0o644)
    run_checked(['systemctl', 'daemon-reload'], 'systemctl daemon-reload failed')
    run_checked(['systemctl', 'enable', FIREWALL_UNIT.name], 'Could not enable ' + FIREWALL_UNIT.name)
    run_checked(['systemctl', 'restart', FIREWALL_UNIT.name], 'Could not apply the tunnel port firewall')
    info('Allowed accounts: ' + ', '.join(users) + '. Others get "connection refused". SSH and other ports are not affected.')
    info('Rules are reapplied at boot by ' + FIREWALL_UNIT.name + '.')


def remove_browser_ports(dry_run):
    if not BROWSER_UNIT.exists():
        return
    step('Removing the legacy gateway browser port redirect')
    if dry_run:
        info('[dry-run] systemctl disable --now ' + BROWSER_UNIT.name)
        return
    run_checked(['systemctl', 'disable', '--now', BROWSER_UNIT.name], 'Could not stop the legacy gateway browser port redirect')
    BROWSER_UNIT.unlink()
    BROWSER_SCRIPT.unlink(missing_ok=True)
    run_checked(['systemctl', 'daemon-reload'], 'Could not reload systemd after removing the gateway browser port redirect')


def authorize_portal_key(public_key, server_ip):
    """Lets the portal sign in to the local relay from this server only. Gateway key lines are left untouched."""
    if not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]+={0,2} ' + PORTAL_KEY_COMMENT, public_key):
        raise InstallError('Unexpected portal relay key format.')
    # The portal connects to the relay's public address, so the source is that address (or loopback).
    entry = 'from="127.0.0.1,' + server_ip + '",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty ' + public_key
    account = pwd.getpwnam(TUNNEL_USER)
    with relay_ssh_directory(account) as (ssh_fd, ssh_dir):
        keys = ssh_dir / 'authorized_keys'
        # Same lock as the portal's relay key script, so concurrent gateway key updates are not lost.
        with managed_entry(ssh_fd, ssh_dir / '.gateway-enrollment.lock', create=True, writable=True) as (lock_fd, _):
            os.fchown(lock_fd, account.pw_uid, account.pw_gid)
            os.fchmod(lock_fd, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            try:
                with managed_entry(ssh_fd, keys) as (key_fd, _):
                    with os.fdopen(key_fd, encoding='utf-8', closefd=False) as existing:
                        lines = existing.read().splitlines()
            except FileNotFoundError:
                lines = []
            if entry in lines:
                return False
            lines = [line for line in lines if not (line.startswith('from=') and line.endswith(' ' + PORTAL_KEY_COMMENT))]
            lines.append(entry)
            replace_managed_file(ssh_fd, keys, ('\n'.join(lines) + '\n').encode('utf-8'),
                                 account.pw_uid, account.pw_gid, 0o600)
    return True


def finish_enrollment(plan, settings):
    step('Storing the enrollment settings in the portal')
    public_key = portal_node(['relay-key'])
    if plan['relay_setup']:
        if authorize_portal_key(public_key, plan['listen_ip']):
            info('Authorized the portal relay key for ' + TUNNEL_USER + ' (from this server only).')
    payload = {
        'force': plan['force'], 'listenHost': plan['listen_ip'], 'port': plan['port'],
        **plan['tls'],
        'automatic': {'enabled': plan['global'], 'interfaceName': plan['interface'],
                      'portStart': plan['port_start'], 'portEnd': plan['port_end']},
        'relay': {'platform': 'Linux', 'target': plan['relay_target'], 'hostPublicKeyFile': container_path(RELAY_HOST_KEY)}
    }
    # The portal is stopped while the settings change, because it keeps gateway relay bindings in memory.
    run(['docker', 'compose', 'stop', 'portal'], False, quiet=True)
    try:
        applied = subprocess.run(['docker', 'compose', 'run', '--rm', '--no-deps', '-T', 'portal', 'node',
                                  'Configure-Enrollment.js', 'apply'], cwd=PROJECT, text=True, input=json.dumps(payload),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    finally:
        run(['docker', 'compose', 'start', 'portal'], False, quiet=True)
    if applied.returncode != 0:
        raise InstallError(applied.stderr.strip() or 'Storing the enrollment settings failed.')
    result = json.loads(applied.stdout.strip().splitlines()[-1])
    info(result.get('message', ''))
    wait_for_portal(int(settings['PORTAL_PORT']))
    if not plan['listener_disabled']:
        wait_for_listener(plan['port'], 'enrollment listener', 'portal', plan['listen_ip'])
    if plan['relay_setup']:
        try:
            info(portal_node(['test-relay']))
        except InstallError as error:
            info('Warning: ' + str(error))
    else:
        info('Add this line to ~tunnel/.ssh/authorized_keys on the relay, restricted to the portal address:')
        info('  from="<portal IP>" ' + public_key)


def read_deployment_file(parent_fd, path):
    try:
        with managed_entry(parent_fd, path) as (fd, state):
            with os.fdopen(fd, encoding='utf-8', closefd=False) as file:
                return file.read(), state
    except FileNotFoundError:
        return '', None


def compose_env_value(key):
    with directory_fd(COMPOSE_ENV.parent) as parent_fd:
        contents, _ = read_deployment_file(parent_fd, COMPOSE_ENV)
    for line in contents.splitlines():
        if line.strip().startswith(key + '='):
            return line.strip()[len(key) + 1:]
    return None


def write_compose_env(mode, image, portal_port, dry_run):
    """Supply the proxy profile and its port, plus the portal image, to plain Compose commands."""
    with directory_fd(COMPOSE_ENV.parent) as parent_fd:
        contents, state = read_deployment_file(parent_fd, COMPOSE_ENV)
        managed = re.compile(r'^\s*(?:export[ \t]+)?(?:COMPOSE_PROFILES|PORTAL_IMAGE|PORTAL_PORT)\s*[:=]')
        lines = [line for line in contents.splitlines() if not managed.match(line)]
        if mode == 'remote':
            lines.append(PROXY_PROFILE_LINE)
            lines.append('PORTAL_PORT=' + portal_port)
        if image != 'local':
            lines.append('PORTAL_IMAGE=' + image)
        if dry_run:
            info('[dry-run] ' + str(COMPOSE_ENV) + ': ' +
                 (PROXY_PROFILE_LINE + ', PORTAL_PORT=' + portal_port if mode == 'remote' else 'no proxy profile') +
                 ('' if image == 'local' else ', PORTAL_IMAGE=' + image))
            return
        if lines:
            content = ('\n'.join(lines) + '\n').encode('utf-8')
            permissions = S_IMODE(state.st_mode) if state else 0o644
            replace_managed_file(parent_fd, COMPOSE_ENV, content, 0, 0, permissions)
        elif state:
            with suppress(FileNotFoundError):
                os.unlink(COMPOSE_ENV.name, dir_fd=parent_fd)


def migrate_proxy_environment(dry_run):
    """Update the shipped legacy proxy block in place without replacing a customized Compose file."""
    compose = PROJECT / 'docker-compose.yml'
    if compose.is_symlink():
        info('Review the proxy environment in the custom Compose symlink ' + str(compose) + '.')
        return
    with directory_fd(PROJECT) as parent_fd:
        contents, state = read_deployment_file(parent_fd, compose)
        proxy = re.search(r'(?m)^  proxy:[ \t]*\n(?:    [^\n]*\n|[ \t]*\n)*', contents)
        if not proxy:
            return
        block = proxy.group(0)
        previous = ('    env_file: portal.env\n'
                    '    environment:\n'
                    '      NGINX_ENVSUBST_FILTER: "^PORTAL_PORT$"\n')
        if block.count(previous) == 1:
            if dry_run:
                info('[dry-run] update the bundled nginx service to receive only its port and proxy settings')
                return
            updated = ('    environment:\n'
                       '      PORTAL_PORT: "${PORTAL_PORT:-8080}"\n'
                       '      NGINX_ENVSUBST_FILTER: "^PORTAL_PORT$"\n')
            contents = contents[:proxy.start()] + block.replace(previous, updated, 1) + contents[proxy.end():]
            replace_managed_file(parent_fd, compose, contents.encode('utf-8'), state.st_uid, state.st_gid,
                                 S_IMODE(state.st_mode))
            info('Updated the bundled nginx service to receive only its port and proxy settings.')
        elif re.search(r'(?m)^    env_file:', block):
            info('Review the custom proxy env_file in ' + str(compose) +
                 '. Pass only PORTAL_PORT and nginx settings to the proxy before exposing it.')


def certificate_names(settings):
    host = urlsplit(settings['PORTAL_PUBLIC_ORIGIN']).hostname
    try:
        portal_name = 'IP:' + str(ipaddress.ip_address(host))
    except ValueError:
        portal_name = 'DNS:' + host
    names = [portal_name]
    if settings.get('GATEWAY_PUBLIC_DOMAIN'):
        names.append('DNS:*.' + settings['GATEWAY_PUBLIC_DOMAIN'])
    return host, names


def prepare_certificate(settings, dry_run, gateway_domain_requested=False):
    """Creates a self-signed certificate for the proxy unless the administrator already put one in ./certs."""
    step('Preparing the HTTPS certificate in ' + str(CERTS))
    host, names = certificate_names(settings)
    if CERT_FILE.exists() != KEY_FILE.exists():
        raise InstallError('Put both ' + CERT_FILE.name + ' and ' + KEY_FILE.name + ' in ' + str(CERTS) + ', or neither.')
    if CERT_FILE.exists():
        if len(names) > 1:
            extensions = run(['openssl', 'x509', '-in', CERT_FILE, '-noout', '-ext', 'subjectAltName'],
                             dry_run, quiet=True).stdout or ''
            public_names = re.split(r'[,\s]+', extensions)
            if not dry_run and names[1].lower() not in (name.lower() for name in public_names):
                message = 'Put a proxy certificate covering the portal and ' + names[1][4:] + ' in ' + str(CERTS) + '.'
                if gateway_domain_requested:
                    raise InstallError(message)
                info('Remote gateway certificate needs updating. ' + message)
        info('Keeping the existing certificate ' + str(CERT_FILE) + '.')
    else:
        command = ['openssl', 'req', '-x509', '-newkey', 'rsa:3072', '-sha256', '-days', '825', '-nodes',
                   '-keyout', KEY_FILE, '-out', CERT_FILE, '-subj', '/CN=' + host,
                   '-addext', 'subjectAltName=' + ','.join(names),
                   '-addext', 'extendedKeyUsage=serverAuth']
        if not dry_run:
            if not shutil.which('openssl'):
                raise InstallError('openssl was not found. Install it, or put your own certificate in ' + str(CERTS) + '.')
            CERTS.mkdir(exist_ok=True)
            os.chown(CERTS, 0, 0)
            os.chmod(CERTS, 0o755)
            old_umask = os.umask(0o077)
            try:
                run(command, dry_run, quiet=True)
            finally:
                os.umask(old_umask)
        else:
            run(command, dry_run)
        info('Created a self-signed certificate for ' + ', '.join(names) + ' (valid 825 days).')
    if dry_run:
        return
    # nginx reads both files as root before it drops privileges, so the key stays private to root.
    os.chown(CERT_FILE, 0, 0)
    os.chmod(CERT_FILE, 0o644)
    os.chown(KEY_FILE, 0, 0)
    os.chmod(KEY_FILE, 0o600)
    fingerprint = subprocess.run(['openssl', 'x509', '-in', str(CERT_FILE), '-noout', '-fingerprint', '-sha256'],
                                 text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.strip()
    if fingerprint:
        info('Certificate ' + fingerprint)
    info('To use your own certificate, replace ' + CERT_FILE.name + ' (full chain) and ' + KEY_FILE.name +
         ', then run: docker compose restart proxy')


def prepare_deployment_files(image, dry_run):
    """Restore missing Compose and nginx files from the same image the installer will run."""
    missing = [name for name in DEPLOYMENT_FILES if not (PROJECT / name).is_file()]
    if not missing:
        return False
    if image == 'local':
        raise InstallError('Project files are missing: ' + ', '.join(missing) + '. Restore them or pass --image.')
    for name in missing:
        target = PROJECT / name
        if target.exists() or target.is_symlink():
            raise InstallError('Expected a deployment file at ' + str(target) + '.')

    step('Preparing deployment files from ' + image)
    if dry_run:
        info('[dry-run] pull the image and create ' + ', '.join(missing))
        return True
    run(['docker', 'pull', '--', image], False)
    container = run(['docker', 'create', '--pull', 'never', '--', image], False, quiet=True).stdout.strip()
    try:
        with tempfile.TemporaryDirectory(dir=PROJECT) as work:
            staged = Path(work)
            for name in missing:
                candidate = staged / name
                candidate.parent.mkdir(parents=True, exist_ok=True)
                try:
                    run(['docker', 'cp', container + ':/app/deploy/' + name, candidate], False, quiet=True)
                except InstallError as error:
                    raise InstallError('Could not extract ' + name + ' from ' + image + '. Use an image with '
                                       'standalone installer support or copy the deployment files from its release.') from error
                if candidate.is_symlink() or not candidate.is_file():
                    raise InstallError('The deployment file ' + name + ' in ' + image + ' must be a regular file.')
                candidate.chmod(0o644)
            for name in missing:
                target = PROJECT / name
                target.parent.mkdir(parents=True, exist_ok=True)
                try:
                    os.link(staged / name, target)
                except FileExistsError:
                    if not target.is_file():
                        raise InstallError('Expected a deployment file at ' + str(target) + '.')
    finally:
        cleanup = run(['docker', 'rm', '--volumes', container], False, check=False, quiet=True)
        if cleanup.returncode:
            info('Could not remove the temporary Docker container ' + container + '.')
    return True


def start(mode, image, dry_run, portal_image_pulled=False):
    if image == 'local':
        step('Building the image and starting the containers')
        run(['docker', 'compose', 'build', '--pull'], dry_run)
        if mode == 'remote':
            run(['docker', 'compose', 'pull', '--ignore-buildable', '--quiet'], dry_run)
    elif not portal_image_pulled:
        step('Pulling ' + image + ' and starting the containers')
        # Registry credentials come from "docker login" on this host.
        run(['docker', 'compose', 'pull', '--quiet'], dry_run)
    else:
        step('Starting the containers')
        if mode == 'remote':
            run(['docker', 'compose', 'pull', '--quiet', 'proxy'], dry_run)
    if mode != 'remote' and (dry_run or container_running(PROXY_CONTAINER_NAME)):
        run(['docker', 'compose', '--profile', 'proxy', 'rm', '--stop', '--force', 'proxy'], dry_run)
    run(['docker', 'compose', 'up', '-d', '--remove-orphans'] + ([] if image == 'local' else ['--no-build']), dry_run)
    if mode == 'remote':
        # The nginx configuration is a bind mount rendered at start-up, so changes need a restart.
        run(['docker', 'compose', 'restart', 'proxy'], dry_run, quiet=True)


def wait_for_listener(number, what, service, host='127.0.0.1'):
    step('Waiting for the ' + what + ' on ' + host + ':' + str(number))
    deadline = time.time() + 60
    while not port_in_use(number, host):
        if time.time() > deadline:
            raise InstallError('The ' + what + ' did not start within 60 seconds. Check: docker compose logs ' + service)
        time.sleep(1)
    info('The ' + what + ' is listening.')


def wait_for_portal(portal_port):
    wait_for_listener(portal_port, 'portal', 'portal')
    token = DATA / 'setup-token.txt'
    for _ in range(20):
        if token.exists():
            return token
        time.sleep(0.5)
    return None


def publish_image(image, dry_run):
    """Builds the portal image once from this folder and pushes it, so portal servers pull instead of building."""
    if image == 'local' or '@' in image:
        raise InstallError('Publish with a tag, for example registry.example.com/gateway-access-portal:1.5.0.')
    step('Building ' + image + ' from ' + str(PROJECT))
    run(['docker', 'build', '--pull', '--label', 'org.opencontainers.image.title=Gateway Access portal',
         '--label', 'org.opencontainers.image.created=' + time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
         '-t', image, '.'], dry_run)
    step('Pushing ' + image + ' (registry credentials come from "docker login")')
    run(['docker', 'push', image], dry_run)
    if dry_run:
        step('Dry run complete. Nothing was built or pushed.')
        return
    repository = image.rsplit(':', 1)[0]
    digests = subprocess.run(['docker', 'image', 'inspect', '--format', '{{json .RepoDigests}}', image],
                             text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.strip()
    pinned = next((entry for entry in json.loads(digests or '[]') if entry.split('@', 1)[0] == repository), None)
    step('Published')
    info('Tag:    ' + image)
    if pinned:
        info('Digest: ' + pinned)
    info('Install or upgrade portal servers with (the digest pins exactly this build):')
    info('  sudo python3 install-portal.py --image ' + (pinned or image) + ' --yes')


def parse_args():
    parser = argparse.ArgumentParser(description='Install or upgrade the Gateway Access portal container on Linux.')
    parser.add_argument('--mode', type=mode_value, help='remote (behind an HTTPS reverse proxy, default) or local')
    parser.add_argument('--portal-port', type=port, help='portal listener on 127.0.0.1 (default 8080)')
    parser.add_argument('--public-origin', type=https_origin, help='remote mode: portal URL, e.g. https://portal.example.com')
    parser.add_argument('--gateway-public-domain', type=gateway_public_domain,
                        help='remote gateway wildcard DNS suffix from the Public Suffix List; pass an empty value to clear')
    parser.add_argument('--api-port', type=optional_port, help='loopback provisioning API port, 0 = off (remote default 8081)')
    parser.add_argument('--require-mfa', action=argparse.BooleanOptionalAction, default=None,
                        help='require two-step verification for all users (default: yes)')
    enrollment = parser.add_argument_group('gateway enrollment (configured once; later changes in the portal UI)')
    enrollment.add_argument('--enrollment', action=argparse.BooleanOptionalAction, default=None,
                            help='configure gateway enrollment now (default: yes, unless already configured)')
    enrollment.add_argument('--reconfigure-enrollment', action='store_true',
                            help='overwrite enrollment settings that already exist in the portal')
    enrollment.add_argument('--enrollment-ip', type=ipv4_value, help='server IPv4 address gateways enroll at')
    enrollment.add_argument('--enrollment-port', type=port,
                            help='enrollment HTTPS port (first-install default ' + str(DEFAULT_ENROLLMENT_PORT) + ')')
    enrollment.add_argument('--tunnel-ports', type=port_range, help='gateway tunnel port range (default 20000-32000)')
    enrollment.add_argument('--global-enrollment', action=argparse.BooleanOptionalAction, default=None,
                            help='enable global reusable enrollment (default: yes)')
    enrollment.add_argument('--gateway-interface', type=interface_value,
                            help='gateway interface whose MAC address forms the gateway ID (default Mgmt)')
    enrollment.add_argument('--relay-setup', action=argparse.BooleanOptionalAction, default=None,
                            help='set up the relay account "tunnel" on this server (default: yes)')
    enrollment.add_argument('--relay-account', type=relay_account,
                            help='with --no-relay-setup: relay account on another server, e.g. tunnel@relay.example.com')
    enrollment.add_argument('--relay-firewall', action=argparse.BooleanOptionalAction, default=None,
                            help='restrict loopback connections to the tunnel ports (default: yes)')
    enrollment.add_argument('--firewall-allow-users', type=lambda value: [] if value.strip() == '-' else user_list(value),
                            help='extra accounts allowed to reach the tunnel ports, comma-separated, - for none '
                                 '(default: the sudo user)')
    images = parser.add_argument_group('portal image')
    images.add_argument('--image', type=image_value,
                        help='install or upgrade from a prebuilt registry image (tag or @sha256 digest), including '
                             'deployment files on a fresh host. "local" builds from source. Kept in .env for later runs.')
    images.add_argument('--publish-image', type=image_value, metavar='IMAGE',
                        help='build the portal image from this folder, push it to the registry and print its digest; '
                             'installs nothing')
    parser.add_argument('--dry-run', action='store_true', help='show the plan without changing anything')
    parser.add_argument('--yes', action='store_true', help='do not ask; use the given options, portal.env and defaults')
    return parser.parse_args()


def main():
    args = parse_args()
    print('Gateway Access portal installer (Docker)')
    check_docker()
    if args.publish_image:
        return publish_image(args.publish_image, args.dry_run)
    if not args.dry_run and os.geteuid() != 0:
        raise InstallError('Run this as root (sudo) so it can set ownership of the data and config folders.')
    previous = read_settings()
    image = args.image or compose_env_value('PORTAL_IMAGE') or 'local'
    if image == 'local' and not (PROJECT / 'Dockerfile').is_file():
        raise InstallError('Local image builds need the project source. Copy it here or use --image with a published image.')
    mode, settings = collect(args, previous)
    proxy_settings = dict(settings)
    if mode == 'remote' and 'GATEWAY_PUBLIC_DOMAIN' not in settings:
        try:
            proxy_settings['GATEWAY_PUBLIC_DOMAIN'] = gateway_public_domain(previous.get('GATEWAY_PUBLIC_DOMAIN', ''))
        except argparse.ArgumentTypeError:
            info('The existing GATEWAY_PUBLIC_DOMAIN is invalid. Configure a public suffix for wildcard gateway hostnames.')
    plan = collect_enrollment(args, settings, not args.yes and sys.stdin.isatty(), previous)

    step('Plan')
    info(('Upgrade' if previous else 'Install') + ' in ' + str(PROJECT) + ' (the data folder is kept)')
    info('Mode: ' + mode + ' | ' + ', '.join(key + '=' + value for key, value in settings.items()))
    info('Portal image: ' + ('built from this folder' if image == 'local' else image + ' (pulled from the registry)'))
    if mode == 'remote':
        info('HTTPS reverse proxy container on port ' + str(HTTPS_PORT) + ', certificate in ' + str(CERTS) +
             (' (existing)' if CERT_FILE.exists() else ' (self-signed, created now)'))
        if proxy_settings.get('GATEWAY_PUBLIC_DOMAIN'):
            info('Gateway web UIs use separate hostnames under ' + proxy_settings['GATEWAY_PUBLIC_DOMAIN'] + '.')
    if plan:
        info('Enrollment: https://' + plan['listen_ip'] + ':' + str(plan['port']) + ', TLS in ' + str(TLS_DIR) +
             ', tunnel ports ' + str(plan['port_start']) + '-' + str(plan['port_end']) + ', global enrollment ' +
             ('on' if plan['global'] else 'off') + ' (interface ' + plan['interface'] + ')')
        info('Relay: ' + plan['relay_target'] + (' set up on this server' if plan['relay_setup'] else ' (not set up here)') +
             ('; tunnel port firewall allows ' + ', '.join([TUNNEL_USER, 'portal', *plan['allowed_users']])
              if plan['firewall'] else ''))
    if not args.dry_run and not args.yes and sys.stdin.isatty() and not ask_yes('Continue', True):
        raise InstallError('Cancelled.')
    if not args.dry_run and not container_running(CONTAINER_NAME) and port_in_use(int(settings['PORTAL_PORT'])):
        raise InstallError('Port ' + settings['PORTAL_PORT'] + ' on 127.0.0.1 is already used by another program.')
    if not args.dry_run and mode == 'remote' and not container_running(PROXY_CONTAINER_NAME) and port_in_use(HTTPS_PORT):
        raise InstallError('Port ' + str(HTTPS_PORT) + ' is already used by another program (for example a web server '
                           'on the host). Stop it or remove its HTTPS site, then run this again.')
    if plan and not args.dry_run and not container_running(CONTAINER_NAME) and port_in_use(plan['port'], plan['listen_ip']):
        raise InstallError('Port ' + str(plan['port']) + ' on ' + plan['listen_ip'] + ' is already used by another program.')

    portal_image_pulled = prepare_deployment_files(image, args.dry_run)
    migrate_proxy_environment(args.dry_run)
    if mode == 'remote':
        prepare_certificate(proxy_settings, args.dry_run, bool(settings.get('GATEWAY_PUBLIC_DOMAIN')))
    if plan:
        plan['tls'] = prepare_enrollment_tls(plan, args.dry_run)
    write_settings(settings, args.dry_run)
    write_compose_env(mode, image, settings['PORTAL_PORT'], args.dry_run)
    # Compose gives shell variables precedence over .env. Use the same port for both services.
    os.environ['PORTAL_PORT'] = settings['PORTAL_PORT']
    if plan:
        if plan['relay_setup']:
            setup_relay(args.dry_run)
            if plan['firewall']:
                install_firewall(plan, args.dry_run)
    prepare_folders(args.dry_run)
    start(mode, image, args.dry_run, portal_image_pulled)
    if args.dry_run:
        remove_browser_ports(True)
        step('Dry run complete. Nothing was changed.')
        return
    token = wait_for_portal(int(settings['PORTAL_PORT']))
    if mode == 'remote':
        wait_for_listener(HTTPS_PORT, 'HTTPS proxy', 'proxy')
    if plan:
        finish_enrollment(plan, settings)
    remove_browser_ports(False)

    step('Next steps')
    url = settings.get('PORTAL_PUBLIC_ORIGIN', 'http://localhost:' + settings['PORTAL_PORT'])
    if mode == 'remote':
        info('The portal answers through the HTTPS proxy container at ' + url + '.')
        info('Open TCP ' + str(HTTPS_PORT) + ' to staff networks for the portal and isolated gateway web UIs.')
        info('A self-signed certificate shows a browser warning until you replace it (docs/admin/admin-guide.md, section 6).')
    if token:
        info('1. Read the one-time setup token:  sudo cat ' + str(token))
        info('2. Open ' + url + ', enter the token and create the admin password. The token file is then deleted.')
    else:
        info('Initial setup is already complete. Open ' + url + ' and sign in.')
    if plan and plan['listener_disabled']:
        info('Enrollment settings were saved. The listener remains disabled by GATEWAY_ENROLLMENT_DISABLED in portal.env.')
    elif plan:
        info('Enrollment is ready at https://' + plan['listen_ip'] + ':' + str(plan['port']) + '. Open Enrollment → Global bundle,')
        info('generate a bundle with that URL and give it to the deployment team. Open TCP ' + str(plan['port']) +
             ' and 22 from the gateways.')
        info('To use your own enrollment certificate, replace ' + str(ENROLL_CERT) + ' and ' + ENROLL_KEY.name +
             ', then run: docker compose restart portal')
    else:
        info('Enrollment: Enrollment → Settings in the portal (docs/admin/admin-guide.md, sections 4 and 5).')
    info('Logs: docker compose logs -f portal   Status: docker compose ps')


if __name__ == '__main__':
    try:
        main()
    except InstallError as error:
        print('\nERROR: ' + str(error), file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print('\nCancelled.', file=sys.stderr)
        sys.exit(130)
