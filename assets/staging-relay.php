<?php
/** Bounded client for the separately isolated staging transport. */
final class CloudPanelCompanionStagingRelay
{
    /** @var array<string, true> Destinations already reported during this PHP request. */
    private static array $reported = [];

    /** @var array<string, string> Display names of sources found during this PHP request. */
    private static array $labels = [];
    /** @param float $timeout Seconds to wait for the relay; a report waits briefly, a test request longer. */
    private static function call(array $request, float $timeout = 20.0): array
    {
        $connection = self::send($request, $timeout);
        try {
            return self::response($connection);
        } finally {
            fclose($connection);
        }
    }

    /** @return resource The relay connection, with the request sent. */
    private static function send(array $request, float $timeout)
    {
        $path = defined('CLOUDPANEL_COMPANION_STAGING_RELAY') ? CLOUDPANEL_COMPANION_STAGING_RELAY : '';
        if (!is_string($path) || !preg_match('~^/run/cloudpanel-companion-relay/[a-z][a-z0-9-]{2,30}/transport\.sock$~D', $path)) {
            throw new RuntimeException('Staging transport is not configured.');
        }
        $encoded = json_encode($request, JSON_THROW_ON_ERROR) . "\n";
        if (strlen($encoded) > 1048576) {
            throw new RuntimeException('The staging test request exceeds the size limit.');
        }
        $connection = @stream_socket_client('unix://' . $path, $errno, $error, min(2.0, $timeout));
        if (!$connection) {
            throw new RuntimeException('Staging transport is unavailable.');
        }
        try {
            stream_set_timeout($connection, (int) $timeout, (int) (fmod($timeout, 1.0) * 1000000));
            $offset = 0;
            while ($offset < strlen($encoded)) {
                $written = fwrite($connection, substr($encoded, $offset));
                if ($written === false || $written === 0) {
                    throw new RuntimeException('Staging transport could not receive this request.');
                }
                $offset += $written;
            }
            return $connection;
        } catch (Throwable $error) {
            fclose($connection);
            throw $error;
        }
    }

    /** The relay's answer: one JSON line. */
    private static function response($connection): array
    {
        $raw = fgets($connection, 4194306);
        if (!is_string($raw) || strlen($raw) > 4194304 || !str_ends_with($raw, "\n")) {
            throw new RuntimeException('Staging transport returned an invalid response.');
        }
        $response = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        if (is_string($response['redirect'] ?? null)) {
            throw new CloudPanelCompanionStagingRedirect($response['redirect']);
        }
        if (($response['ok'] ?? false) !== true || !is_array($response['result'] ?? null)) {
            throw new RuntimeException('This test request was blocked or could not complete.');
        }
        return $response['result'];
    }

    /**
     * Stream a download into $filename. The relay answers with the response's status and
     * headers, then the body in frames of an 8-digit hexadecimal length and that many bytes,
     * ending with a zero-length frame. Without that end frame the download is incomplete.
     */
    private static function download(array $request, string $filename): array
    {
        // The relay follows permitted redirects before it answers.
        $connection = self::send($request, 75.0);
        try {
            return self::receive($connection, $filename);
        } finally {
            fclose($connection);
        }
    }

    /** @param resource $connection The relay's answer to a download request. */
    private static function receive($connection, string $filename): array
    {
        $result = self::response($connection);
        $file = @fopen($filename, 'wb');
        if (!$file) {
            throw new RuntimeException('The download file could not be written.');
        }
        try {
            stream_set_timeout($connection, 30);
            while (($length = hexdec(self::frame($connection, 8, true))) > 0) {
                if ($length > 65536 || fwrite($file, self::frame($connection, $length)) !== $length) {
                    throw new RuntimeException('The download could not be written.');
                }
            }
        } finally {
            fclose($file);
        }
        return $result;
    }

    private static function frame($connection, int $length, bool $header = false): string
    {
        $data = '';
        while (strlen($data) < $length) {
            $chunk = fread($connection, $length - strlen($data));
            if (!is_string($chunk) || $chunk === '') {
                throw new RuntimeException('The download stopped before it was complete.');
            }
            $data .= $chunk;
        }
        if ($header && !preg_match('/^[0-9a-f]{8}$/D', $data)) {
            throw new RuntimeException('Staging transport returned an invalid download.');
        }
        return $data;
    }

    public static function http(string $url, array $arguments): array|WP_Error
    {
        $method = strtoupper((string) ($arguments['method'] ?? 'GET'));
        try {
            $stream = !empty($arguments['stream']);
            // WordPress picks this file name itself only after this filter has run.
            $filename = $stream ? ((string) ($arguments['filename'] ?? '') ?: get_temp_dir() . basename($url)) : null;
            $request = self::request($url, $method, $arguments);
            if ($stream) {
                $result = self::download($request + ['download' => true], $filename);
                $body = '';
            } else {
                // The relay ends the request at the caller's timeout (capped at 30 s); this only
                // bounds a relay that stopped answering.
                $result = self::call($request, 40.0);
                $body = base64_decode($result['body'], true);
                if (!is_string($body)) {
                    throw new RuntimeException('Invalid staging response body.');
                }
            }
            return self::wordpressResponse($result, $body, $url, $filename);
        } catch (CloudPanelCompanionStagingRedirect $redirect) {
            self::blocked('http', 'GET', $redirect->target);
            return new WP_Error('companion_staging_network_blocked', 'This download was redirected to a destination that is not enabled in staging controls.');
        } catch (Throwable) {
            self::blocked('failed', $method, $url);
            return new WP_Error('companion_staging_transport', 'The approved staging request could not complete. Check the staging controls and endpoint.');
        }
    }

    /**
     * The relay's answer in the shape wp_remote_request() returns. As in WordPress, a header
     * sent once is a string and a repeated one (Set-Cookie, Link) is a list of its values.
     */
    private static function wordpressResponse(array $result, string $body, string $url, ?string $filename): array
    {
        $values = [];
        $cookies = [];
        foreach ($result['headers'] as [$name, $value]) {
            $key = strtolower($name);
            if ($key === 'set-cookie') {
                $cookies[] = new WP_Http_Cookie($value, $url);
            }
            $values[$key][] = $value;
        }
        $headers = array_map(static fn(array $list) => count($list) === 1 ? $list[0] : $list, $values);
        return ['headers' => new \WpOrg\Requests\Utility\CaseInsensitiveDictionary($headers),
            'body' => $body, 'response' => ['code' => (int) $result['status'], 'message' => $result['reason']],
            'cookies' => $cookies, 'filename' => $filename];
    }

    /**
     * The relay request for WordPress's HTTP arguments, built the way WordPress itself would
     * send them: GET and HEAD arguments in the query string, the user agent and cookies as
     * headers, and the caller's timeout for the relay to honour.
     */
    private static function request(string $url, string $method, array $arguments): array
    {
        $headers = self::headers($arguments);
        $given = array_map(static fn($name) => strtolower((string) $name), array_keys($headers));
        $body = $arguments['body'] ?? '';
        if (is_array($body) || is_object($body)) {
            $query = http_build_query($body, '', '&');
            if ($method === 'GET' || $method === 'HEAD') {
                // WordPress sends GET and HEAD arguments in the query string, never a body.
                $url .= $query === '' ? '' : (str_contains($url, '?') ? '&' : '?') . $query;
                $body = '';
            } else {
                $body = $query;
                if (!in_array('content-type', $given, true)) {
                    $headers['Content-Type'] = 'application/x-www-form-urlencoded';
                }
            }
        }
        if (!is_string($body)) {
            throw new RuntimeException('Unsupported staging request body.');
        }
        if (!in_array('user-agent', $given, true) && is_string($arguments['user-agent'] ?? null) && $arguments['user-agent'] !== '') {
            $headers['User-Agent'] = $arguments['user-agent'];
        }
        if (!in_array('cookie', $given, true) && ($cookie = self::cookieHeader($arguments['cookies'] ?? [])) !== '') {
            $headers['Cookie'] = $cookie;
        }
        return ['operation' => 'http', 'url' => $url, 'method' => $method, 'headers' => (object) $headers,
            'body' => base64_encode($body), 'timeout' => (float) ($arguments['timeout'] ?? 5)];
    }

    /**
     * The caller's headers as WordPress's cURL transport sends them. A header given an empty
     * value is left out, as cURL does: SDKs set `Expect:` that way to turn off 100-continue,
     * and servers answer a literally empty Expect header with 417.
     *
     * @return array<string, string>
     */
    private static function headers(array $arguments): array
    {
        $headers = $arguments['headers'] ?? [];
        if (is_object($headers) && method_exists($headers, 'getAll')) {
            $headers = $headers->getAll();
        }
        if (!is_array($headers)) {
            throw new RuntimeException('Use structured request headers for staging tests.');
        }
        $sent = [];
        foreach ($headers as $name => $value) {
            if (!is_scalar($value)) {
                throw new RuntimeException('Unsupported staging request header.');
            }
            if ((string) $value !== '') {
                $sent[(string) $name] = (string) $value;
            }
        }
        return $sent;
    }

    /** WordPress's `cookies` argument (WP_Http_Cookie objects or name => value pairs) as a Cookie header. */
    private static function cookieHeader($cookies): string
    {
        if (!is_array($cookies)) {
            return '';
        }
        $pairs = [];
        foreach ($cookies as $name => $cookie) {
            if ($cookie instanceof WP_Http_Cookie) {
                $pairs[] = $cookie->getHeaderValue();
            } elseif (is_scalar($cookie)) {
                $pairs[] = $name . '=' . $cookie;
            }
        }
        return implode('; ', $pairs);
    }

    /**
     * Report a request the staging controls refused, or an allowed one that failed in the relay
     * (kind 'failed'), so the operator can see what each plugin tries to reach and allow it. Reporting must never change what WordPress sees, so every
     * failure is silent, and each destination is sent once per PHP request.
     */
    public static function blocked(string $kind, string $method, string $url): void
    {
        try {
            $entry = self::blockedEntry($kind, $method, $url);
            if ($entry === null) {
                return;
            }
            $key = implode('|', $entry);
            if (isset(self::$reported[$key])) {
                return;
            }
            self::$reported[$key] = true;
            // A report never holds the page long.
            self::call(['operation' => 'blocked', 'entry' => $entry], 1.0);
        } catch (Throwable) {
            return;
        }
    }

    /**
     * What a report says: the source, method, scheme, host and at most the first two path
     * segments. Never a query string, body, header or credential.
     *
     * @return array<string, string>|null Null for an address that is not http or https.
     */
    public static function blockedEntry(string $kind, string $method, string $url): ?array
    {
        $parts = parse_url($url);
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = strtolower((string) ($parts['host'] ?? ''));
        if (!in_array($scheme, ['http', 'https'], true) || $host === '') {
            return null;
        }
        if (isset($parts['port']) && (int) $parts['port'] !== ($scheme === 'https' ? 443 : 80)) {
            $host .= ':' . (int) $parts['port'];
        }
        $segments = [];
        foreach (explode('/', (string) ($parts['path'] ?? '/')) as $segment) {
            if ($segment === '') {
                continue;
            }
            if ($segment === '.' || $segment === '..' || !preg_match('~^[A-Za-z0-9._\~!$&\'()*+,;=:@-]+$~D', $segment)) {
                break;
            }
            $segments[] = $segment;
            if (count($segments) === 2) {
                break;
            }
        }
        [$sourceType, $source, $label] = self::source();
        return ['kind' => $kind, 'source_type' => $sourceType, 'source' => $source, 'label' => $label,
            'method' => strtoupper(substr($method, 0, 10)), 'scheme' => $scheme, 'host' => $host,
            'path' => '/' . implode('/', $segments)];
    }

    /**
     * The plugin, theme or must-use plugin closest to the request in the call stack. WordPress
     * itself and these staging safeguards are skipped; a request made only by WordPress is
     * attributed to it.
     *
     * @return array{0: string, 1: string, 2: string} Type, folder or file slug, display name.
     */
    private static function source(): array
    {
        $own = array_map('wp_normalize_path', [__FILE__, __DIR__ . '/staging-policy.php', __DIR__ . '/000-companion-staging.php']);
        $roots = ['plugin' => WP_PLUGIN_DIR, 'mu-plugin' => WPMU_PLUGIN_DIR, 'theme' => get_theme_root()];
        foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 60) as $frame) {
            $file = wp_normalize_path((string) ($frame['file'] ?? ''));
            if ($file === '' || in_array($file, $own, true)) {
                continue;
            }
            foreach ($roots as $type => $root) {
                $root = trailingslashit(wp_normalize_path($root));
                if (!str_starts_with($file, $root)) {
                    continue;
                }
                $first = explode('/', substr($file, strlen($root)), 2)[0];
                $slug = $type === 'mu-plugin' ? preg_replace('/\.php$/', '', $first) : $first;
                if (!preg_match('/^[A-Za-z0-9._-]{1,100}$/D', $slug)) {
                    continue 2;
                }
                return [$type, $slug, self::label($type, $slug, $root . $first)];
            }
        }
        return ['core', 'wordpress', 'WordPress'];
    }

    private static function label(string $type, string $slug, string $path): string
    {
        $key = $type . ':' . $slug;
        if (!isset(self::$labels[$key])) {
            $name = '';
            if ($type === 'theme') {
                $name = (string) wp_get_theme($slug)->get('Name');
            } elseif ($type === 'mu-plugin') {
                $name = (string) (get_file_data($path, ['Name' => 'Plugin Name'])['Name'] ?? '');
            } else {
                if (!function_exists('get_plugins')) {
                    require_once ABSPATH . 'wp-admin/includes/plugin.php';
                }
                $plugin = current(get_plugins('/' . $slug));
                $name = is_array($plugin) ? (string) ($plugin['Name'] ?? '') : '';
            }
            $name = trim(preg_replace('/[\x00-\x1F\x7F]+/', ' ', wp_strip_all_tags($name)));
            self::$labels[$key] = $name !== '' ? mb_substr($name, 0, 100) : $slug;
        }
        return self::$labels[$key];
    }

    public static function mail(array $attributes): bool
    {
        try {
            if (!empty($attributes['attachments'])) {
                throw new RuntimeException('Email attachments are not supported in capture mode.');
            }
            $recipients = [];
            foreach ((array) ($attributes['to'] ?? []) as $line) {
                $recipients = array_merge($recipients, explode(',', $line));
            }
            $headers = $attributes['headers'] ?? [];
            $headers = is_array($headers) ? $headers : preg_split('/\r?\n/', (string) $headers);
            foreach ($headers as $header) {
                if (preg_match('/^\s*(?:cc|bcc)\s*:(.*)$/i', $header, $match)) {
                    $recipients = array_merge($recipients, explode(',', $match[1]));
                }
            }
            $result = self::call(['operation' => 'mail', 'recipients' => array_map('trim', $recipients),
                'subject' => (string) ($attributes['subject'] ?? ''), 'body' => (string) ($attributes['message'] ?? '')]);
            return ($result['captured'] ?? false) === true;
        } catch (Throwable) {
            return false;
        }
    }
}

/** A download the relay refused because it redirected to an address staging may not reach. */
final class CloudPanelCompanionStagingRedirect extends RuntimeException
{
    public function __construct(public string $target)
    {
        parent::__construct('The download was redirected to a destination that is not enabled.');
    }
}
