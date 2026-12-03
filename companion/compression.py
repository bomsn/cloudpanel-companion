"""Nginx compresses text in transit, never images, so Cloudflare can optimise them.

CloudPanel's nginx.conf lists image/png, image/gif and image/jpeg in `gzip_types` and
`brotli_types`. Those formats are already compressed, so gzip or brotli saves almost
nothing on them, and a compressed image body stops Cloudflare's image optimisation
(Polish, including WebP for browsers that accept it): it answers every such image with
`cf-polished: format_not_supported` and serves the full original.

This module owns one thing in nginx.conf: the raster image types in those two
directives. It removes them and leaves every other type, line and setting as CloudPanel
wrote it. CloudPanel does not regenerate nginx.conf, and the setting is server-wide, so
it is changed there once rather than in each site's vhost. A change is tested with
`nginx -t` before the graceful reload, and the previous file is restored if Nginx
refuses it.
"""
from pathlib import Path
import re
import subprocess
from .operations import write_private

NGINX_CONF = Path('/etc/nginx/nginx.conf')
NGINX = '/usr/sbin/nginx'
SYSTEMCTL = '/usr/bin/systemctl'
# Formats that carry their own compression. image/svg+xml is text and stays compressed.
IMAGE_TYPES = ('image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/avif')
DIRECTIVE = re.compile(r'^(\s*(?:gzip_types|brotli_types)\s+)([^;#]*)(;.*)$', flags=re.M)


def without_images(text):
    """nginx.conf with the raster image types taken out of `gzip_types` and `brotli_types`.

    A directive that would be left empty keeps its types, since Nginx requires at least
    one; nothing else in the file changes."""
    def strip(match):
        kept = [value for value in match[2].split() if value not in IMAGE_TYPES]
        return match[1] + ' '.join(kept) + match[3] if kept else match[0]
    return DIRECTIVE.sub(strip, text)


def ready():
    try:
        text = NGINX_CONF.read_text()
    except OSError:
        return False
    return without_images(text) == text


def install():
    original = NGINX_CONF.read_text()
    wanted = without_images(original)
    if wanted == original:
        return 'Images were already left uncompressed.'
    mode = NGINX_CONF.stat().st_mode & 0o777
    write_private(NGINX_CONF, wanted, mode)
    test = subprocess.run([NGINX, '-t'], capture_output=True, text=True, timeout=60)
    if test.returncode:
        write_private(NGINX_CONF, original, mode)
        raise ValueError('Nginx refused the change, so nginx.conf was restored: ' + test.stderr.strip()[-300:])
    subprocess.run([SYSTEMCTL, 'reload', 'nginx'], check=True, capture_output=True, timeout=60)
    return 'Nginx now compresses text only; images reach Cloudflare as they are, so it can optimise them.'
