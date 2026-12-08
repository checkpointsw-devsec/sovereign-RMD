"""Verify the Docker build context and every image layer using a synthetic installation."""

import json
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from uuid import uuid4


PROJECT = Path(__file__).resolve().parents[1]
APP_FILES = ('package.json', 'package-lock.json', 'server.js', 'Configure-Enrollment.js',
             'Generate-GatewayBootstrap.js', 'Import-Enrollment.js', 'public/portal.css', 'gateway/connector.sh',
             'gateway/gateway-enrollment.sh', 'gateway/gateway-bootstrap.sh.in')
DEPLOY_FILES = ('docker-compose.yml', 'proxy/nginx.conf', 'proxy/templates/portal.conf.template')
VIEW_LAYOUT = 'lib/views/layout.html'
VIEW_FILES = tuple(sorted({VIEW_LAYOUT} | {source.relative_to(PROJECT).as_posix()
                                          for pattern in ('lib/views/*.js', 'lib/views/*.html')
                                          for source in PROJECT.glob(pattern)}))
PRIVATE_FILES = ('data/portal.sqlite3', 'data/enrollment.key', 'data/bundles/device-enroll.sh',
                 'data/tls/enrollment.key', 'config/private.pem', 'certs/portal.key', 'portal.env',
                 '.env', '.env.local', '.git/config', 'node_modules/private.js', 'device-enroll.sh',
                 'gateway/device-enroll.sh', 'public/local-admin-notes.txt',
                 'lib/private.key', 'lib/browser/private.pem', 'lib/views/private.pem', 'lib/data/private.js', 'local-admin-notes.txt',
                 'docker-compose.override.yml', 'proxy/private.conf', 'proxy/templates/private.conf.template')


def build_context(destination, sentinel):
    sources = [PROJECT / name for name in (*APP_FILES, *VIEW_FILES, *DEPLOY_FILES, 'Dockerfile', '.dockerignore')]
    sources.extend(PROJECT.glob('lib/*.js'))
    sources.extend(PROJECT.glob('lib/browser/*.js'))
    for source in sources:
        target = destination / source.relative_to(PROJECT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    for name in PRIVATE_FILES:
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(sentinel)


def verify_images(archive, images, sentinel):
    deployment_contents = {name: (PROJECT / name).read_bytes() for name in DEPLOY_FILES}
    with tarfile.open(archive, 'r') as saved:
        manifest = json.load(saved.extractfile('manifest.json'))
        for image, (app_prefix, deploy_prefix) in images.items():
            entry = next(item for item in manifest if image in item['RepoTags'])
            expected_deployment = {f'{deploy_prefix}/{name}': contents for name, contents in deployment_contents.items()}
            paths = set()
            for name in entry['Layers']:
                with tarfile.open(fileobj=saved.extractfile(name), mode='r|*') as layer:
                    for member in layer:
                        if not member.isfile():
                            continue
                        path = member.name.lstrip('./')
                        paths.add(path)
                        expected = expected_deployment.get(path)
                        if expected is None and member.size != len(sentinel):
                            continue
                        contents = layer.extractfile(member).read()
                        if contents == sentinel:
                            raise AssertionError(f'Private build sentinel found in {image} at {member.name}')
                        if expected is not None and contents != expected:
                            raise AssertionError(f'Deployment file differs from source in {image} at {member.name}')
            expected_paths = {f'{app_prefix}/{name}' for name in (*APP_FILES, *VIEW_FILES, 'lib/server.js', 'lib/browser/terminal.js')}
            missing = (expected_paths | expected_deployment.keys()) - paths
            if missing:
                raise AssertionError(f'Expected files missing from {image}: {sorted(missing)}')


def main():
    suffix = uuid4().hex
    images = {f'gateway-portal-packaging-test:{suffix}': ('app', 'app/deploy'),
              f'gateway-portal-context-test:{suffix}': ('context', 'context')}
    image, context_image = images
    sentinel = ('gateway-portal-packaging-sentinel-' + suffix).encode('ascii')
    built = []
    with tempfile.TemporaryDirectory() as work:
        context = Path(work) / 'context'
        archive = Path(work) / 'images.tar'
        build_context(context, sentinel)
        try:
            subprocess.run(['docker', 'build', '--tag', image, context], check=True)
            built.append(image)
            # A second build copies the entire filtered context, independently of the application's COPY allowlist.
            subprocess.run(['docker', 'build', '--file', '-', '--tag', context_image, context], check=True,
                           input='FROM scratch\nCOPY . /context/\n', text=True)
            built.append(context_image)
            subprocess.run(['docker', 'image', 'save', '--output', archive, image, context_image], check=True)
            verify_images(archive, images, sentinel)
        finally:
            if built:
                subprocess.run(['docker', 'image', 'rm', *built], check=False)
    print('Private build sentinels are absent from the Docker context and all portal image layers.')


if __name__ == '__main__':
    main()
