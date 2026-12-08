<?php
/** What the relay is asked to send for WordPress's HTTP arguments: what WordPress itself would send. */
define('ABSPATH', sys_get_temp_dir() . '/');
define('WP_PLUGIN_DIR', ABSPATH . 'plugins');
define('WPMU_PLUGIN_DIR', ABSPATH . 'mu-plugins');

final class WP_Error { public function __construct(public string $code = '', public string $message = '') {} }
/** WordPress's cookie, reduced to what the relay uses: built from name/value or a Set-Cookie line. */
final class WP_Http_Cookie
{
    public string $name;
    public string $value;
    public function __construct(string|array $data, public string $url = '')
    {
        [$this->name, $this->value] = is_array($data) ? [$data['name'], $data['value']] : explode('=', explode(';', $data)[0], 2);
    }
    public function getHeaderValue(): string { return $this->name . '=' . $this->value; }
}
final class HeaderDictionary { public function __construct(public array $data = []) {} }
class_alias(HeaderDictionary::class, 'WpOrg\Requests\Utility\CaseInsensitiveDictionary');
function wp_normalize_path($path) { return str_replace('\\', '/', $path); }
function trailingslashit($path) { return rtrim($path, '/') . '/'; }
function get_theme_root() { return ABSPATH . 'themes'; }
function get_temp_dir() { return sys_get_temp_dir() . '/'; }

require dirname(__DIR__) . '/assets/staging-relay.php';

function expect(bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$build = new ReflectionMethod(CloudPanelCompanionStagingRelay::class, 'request');
$build->setAccessible(true);
$request = static fn(string $url, string $method, array $arguments): array => $build->invoke(null, $url, $method, $arguments);

// The Freemius SDK's API call: `Expect:` set empty to turn off 100-continue, as cURL reads it.
$sent = $request('https://api.freemius.com/v1/plugins/1/plans.json', 'GET', [
    'headers' => ['Expect' => '', 'Authorization' => 'FS 1:pk:signature', 'Date' => 'Sat, 28 Nov 2026 21:00:00 +0000'],
    'user-agent' => 'Freemius/WordPress-SDK/2.0; https://stg.example.com', 'timeout' => 60]);
$headers = (array) $sent['headers'];
expect(!array_key_exists('Expect', $headers), 'An empty header is left out, as cURL does');
expect($headers['Authorization'] === 'FS 1:pk:signature' && isset($headers['Date']), 'Signed headers pass unchanged');
expect($headers['User-Agent'] === 'Freemius/WordPress-SDK/2.0; https://stg.example.com', 'The user-agent argument becomes the header');
expect($sent['timeout'] === 60.0, 'The caller timeout goes to the relay, which caps it');

// GET and HEAD arguments go in the query string; other methods send a form body.
$sent = $request('https://update.example.com/check.php?slug=a', 'GET', ['body' => ['version' => '1.0', 'licence' => 'x y']]);
expect($sent['url'] === 'https://update.example.com/check.php?slug=a&version=1.0&licence=x+y' && $sent['body'] === '', 'GET arguments join the query');
$sent = $request('https://update.example.com/check.php', 'HEAD', ['body' => ['a' => '1']]);
expect($sent['url'] === 'https://update.example.com/check.php?a=1', 'HEAD arguments form the query');
$sent = $request('https://update.example.com/check.php', 'POST', ['body' => ['a' => '1']]);
expect(base64_decode($sent['body']) === 'a=1' && $sent['url'] === 'https://update.example.com/check.php', 'POST arguments are a form body');
expect(((array) $sent['headers'])['Content-Type'] === 'application/x-www-form-urlencoded', 'A form body says so');
$sent = $request('https://update.example.com/check.php', 'POST', ['body' => '{"a":1}', 'headers' => ['content-type' => 'application/json']]);
expect(base64_decode($sent['body']) === '{"a":1}' && !isset(((array) $sent['headers'])['Content-Type']), 'A string body and its type are kept');
expect($sent['timeout'] === 5.0, "Without a timeout, WordPress's 5 seconds");

// Cookies and explicit headers.
$sent = $request('https://api.example.com/', 'GET', ['cookies' => [new WP_Http_Cookie(['name' => 'session', 'value' => 'abc']), 'lang' => 'en'], 'headers' => ['X-Count' => 3]]);
expect(((array) $sent['headers'])['Cookie'] === 'session=abc; lang=en', 'Cookies become one Cookie header');
expect(((array) $sent['headers'])['X-Count'] === '3', 'Header values are sent as text');
$sent = $request('https://api.example.com/', 'GET', ['user-agent' => 'WordPress/7.1', 'headers' => ['user-agent' => 'Vendor/2', 'Cookie' => 'a=1'],
    'cookies' => ['b' => '2']]);
$headers = (array) $sent['headers'];
expect($headers['user-agent'] === 'Vendor/2' && !isset($headers['User-Agent']) && $headers['Cookie'] === 'a=1', 'Explicit headers win');

$failed = false;
try {
    $request('https://api.example.com/', 'GET', ['headers' => ['X-List' => ['a', 'b']]]);
} catch (RuntimeException $error) {
    $failed = true;
}
expect($failed, 'A header that is not text is refused');

// The relay's answer in wp_remote_request()'s shape.
$convert = new ReflectionMethod(CloudPanelCompanionStagingRelay::class, 'wordpressResponse');
$convert->setAccessible(true);
$response = $convert->invoke(null, ['status' => 200, 'reason' => 'OK', 'headers' => [
    ['Content-Type', 'application/json'], ['Set-Cookie', 'a=1; Path=/'], ['Link', '<https://x/1>; rel="next"'], ['Set-Cookie', 'b=2']]],
    '{}', 'https://api.example.com/', null);
$headers = $response['headers']->data;
expect($headers['content-type'] === 'application/json', 'A header sent once is a string');
expect($headers['set-cookie'] === ['a=1; Path=/', 'b=2'], 'A repeated header is a list, as WordPress returns it');
expect(array_map(static fn($cookie) => $cookie->getHeaderValue(), $response['cookies']) === ['a=1', 'b=2'], 'Each Set-Cookie is a cookie');
expect($response['response'] === ['code' => 200, 'message' => 'OK'] && $response['body'] === '{}', 'Status and body');
echo "PASS: relay requests and responses match WordPress: empty headers left out, query for GET/HEAD, user agent, cookies, timeout, repeated headers\n";
