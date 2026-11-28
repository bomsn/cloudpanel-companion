<?php
/** Downloads through the relay: the framed stream is written to the file WordPress chose. */
define('ABSPATH', sys_get_temp_dir() . '/');
define('WP_PLUGIN_DIR', ABSPATH . 'plugins');
define('WPMU_PLUGIN_DIR', ABSPATH . 'mu-plugins');

final class WP_Error { public function __construct(public string $code = '', public string $message = '') {} }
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

/** A relay answer as the relay sends it: a JSON line, then the body frames. */
function answer(array $response, array $blocks, bool $complete = true) {
    $stream = fopen('php://temp', 'w+b');
    fwrite($stream, json_encode($response) . "\n");
    foreach ($blocks as $block) {
        fwrite($stream, sprintf('%08x', strlen($block)) . $block);
    }
    if ($complete) {
        fwrite($stream, '00000000');
    }
    rewind($stream);
    return $stream;
}

$receive = new ReflectionMethod(CloudPanelCompanionStagingRelay::class, 'receive');
$receive->setAccessible(true);
$file = tempnam(sys_get_temp_dir(), 'companion-download-');
$header = ['ok' => true, 'result' => ['status' => 200, 'reason' => 'OK', 'headers' => [['Content-Type', 'application/zip']],
    'url' => 'https://downloads.wordpress.org/plugin/example.zip']];
try {
    $package = random_bytes(65536) . random_bytes(1000);
    $result = $receive->invoke(null, answer($header, [substr($package, 0, 65536), substr($package, 65536)]), $file);
    expect($result['status'] === 200 && file_get_contents($file) === $package, 'Frames written to the file in order');

    $failed = false;
    try {
        $receive->invoke(null, answer($header, ['partial'], false), $file);
    } catch (RuntimeException $error) {
        $failed = true;
    }
    expect($failed, 'A stream without its end frame fails');

    $target = '';
    try {
        $receive->invoke(null, answer(['ok' => false, 'error' => 'refused', 'redirect' => 'https://cdn.example.com/package.zip'], [], false), $file);
    } catch (CloudPanelCompanionStagingRedirect $redirect) {
        $target = $redirect->target;
    }
    expect($target === 'https://cdn.example.com/package.zip', 'A refused redirect names its target');

    $failed = false;
    try {
        $receive->invoke(null, answer($header, [str_repeat('x', 10)], false), $file);
    } catch (RuntimeException $error) {
        $failed = true;
    }
    expect($failed, 'A stream that stops mid-way fails');

    // No relay on this machine: a download fails as a WordPress error, never an exception.
    $error = CloudPanelCompanionStagingRelay::http('https://downloads.wordpress.org/plugin/example.zip',
        ['method' => 'GET', 'stream' => true, 'filename' => $file, 'headers' => []]);
    expect($error instanceof WP_Error && $error->code === 'companion_staging_transport', 'Unavailable relay is a WordPress error');
    echo "PASS: downloads are written frame by frame, incomplete streams fail, refused redirects name their target\n";
} finally {
    @unlink($file);
}
