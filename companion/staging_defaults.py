"""Destinations a staging copy may reach unless the operator switches their group off.

Each group is routine, read-mostly traffic that changes nothing outside staging: update
and translation checks, package downloads and licence checks. Mail, payments, webhooks,
the Cloudflare API, marketing services and search indexing are deliberately absent; they
stay blocked until the operator approves a destination for them.

Paths include their subpaths, as for operator-approved destinations.
"""

SAFE_GROUPS = {
    'wordpress': {
        'title': 'WordPress.org',
        'summary': 'Update checks, plugin and theme downloads, translations and the dashboard news.',
        'icon': 'refresh-cw',
        'rules': [
            {'host': 'api.wordpress.org', 'path': '/', 'methods': ['GET', 'POST']},
            {'host': 'downloads.wordpress.org', 'path': '/', 'methods': ['GET']},
            {'host': 'wordpress.org', 'path': '/news/feed', 'methods': ['GET']},
            {'host': 'planet.wordpress.org', 'path': '/feed', 'methods': ['GET']},
            {'host': 'translate.wordpress.com', 'path': '/', 'methods': ['GET', 'POST']},
        ],
    },
    'vendors': {
        'title': 'Plugin updates, licences and data',
        'summary': 'Update and licence checks for paid plugins from Freemius, WooCommerce.com, Elementor, ACF, '
                   'YITH, Crocoblock and WebAppick, and the place lists Carticy Store Locator downloads.',
        'icon': 'package',
        'rules': [
            {'host': 'api.freemius.com', 'path': '/', 'methods': ['GET', 'POST', 'PUT']},
            {'host': 'wp.freemius.com', 'path': '/', 'methods': ['GET', 'POST']},
            {'host': 'woocommerce.com', 'path': '/', 'methods': ['GET', 'POST']},
            # WooCommerce's in-dashboard extension and marketplace lookups; read-only.
            {'host': 'public-api.wordpress.com', 'path': '/wpcom/v2', 'methods': ['GET']},
            {'host': 'my.elementor.com', 'path': '/', 'methods': ['GET', 'POST']},
            {'host': 'connect.advancedcustomfields.com', 'path': '/', 'methods': ['GET', 'POST']},
            {'host': 'update.yithemes.com', 'path': '/', 'methods': ['GET', 'POST']},
            {'host': 'api.crocoblock.com', 'path': '/', 'methods': ['GET', 'POST']},
            {'host': 'webappick.com', 'path': '/wp-json', 'methods': ['GET', 'POST']},
            # Public, read-only country place lists for visitor search by town or postcode.
            {'host': 'downloads.carticy.com', 'path': '/store-locator/places', 'methods': ['GET']},
        ],
    },
}


def safe_rules(groups, forbidden):
    """The destinations of the switched-on groups, without the live website or staging itself."""
    return [dict(rule, methods=sorted(rule['methods'])) for key, group in SAFE_GROUPS.items() if groups.get(key)
            for rule in group['rules'] if rule['host'] not in forbidden]
