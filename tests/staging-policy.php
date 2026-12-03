<?php
require dirname(__DIR__) . '/assets/staging-policy.php';

function expect(bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
}
$off = new CloudPanelCompanionStagingPolicy();
expect(!$off->allowsMail(['to' => 'test@example.com']), 'Mail defaults off');
expect(!$off->allowsHttp('https://example.com/api', 'GET'), 'HTTP defaults off');
expect(!$off->webhooksEnabled(), 'Webhooks default off');
$on = new CloudPanelCompanionStagingPolicy([
    'mail_enabled' => true, 'mail_recipients' => ['test@example.com'],
    'http_enabled' => true, 'http_rules' => [['host' => 'example.com', 'path' => '/api', 'methods' => ['GET']]],
]);
expect($on->allowsMail(['to' => 'Tester <test@example.com>']), 'Approved test recipient');
expect(!$on->allowsMail(['to' => 'test@example.com', 'headers' => 'Bcc: customer@example.com']), 'Unapproved Bcc blocked');
expect(!$on->allowsMail(['to' => 'test@example.com,customer@example.com']), 'Mixed recipient list blocked');
expect($on->allowsHttp('https://example.com/api/items', 'GET'), 'Approved read');
foreach (['https://example.com/api/items/../live', 'https://example.com/api/%2e%2e/live',
          'https://example.com/api-other', 'https://other.example.com/api',
          'https://user:pass@example.com/api', 'http://example.com/api'] as $url) {
    expect(!$on->allowsHttp($url, 'GET'), 'Unapproved URL blocked');
}
expect(!$on->allowsHttp('https://example.com/api', 'POST'), 'Unapproved write blocked');
$webhooks = new CloudPanelCompanionStagingPolicy([
    'webhooks_enabled' => true,
    'webhook_rules' => [['host' => 'test.example.com', 'path' => '/hook', 'methods' => ['POST']]],
]);
expect($webhooks->allowsHttp('https://test.example.com/hook', 'POST'), 'Webhook target independent of general HTTP');
expect(!$webhooks->allowsHttp('https://example.com/api', 'GET'), 'Webhook permission does not enable general HTTP');
$defaults = new CloudPanelCompanionStagingPolicy([
    'http_enabled' => false, 'http_rules' => [['host' => 'example.com', 'path' => '/api', 'methods' => ['GET']]],
    'safe_rules' => [['host' => 'api.wordpress.org', 'path' => '/', 'methods' => ['GET', 'POST']],
                     ['host' => 'wordpress.org', 'path' => '/news/feed', 'methods' => ['GET']], ['host' => 'broken'], 'invalid'],
]);
expect(count($defaults->safeRules()) === 2, 'Malformed default rules are ignored');
expect($defaults->allowsHttp('https://api.wordpress.org/plugins/update-check/1.1/', 'POST'), 'Default group allowed while tests are off');
expect($defaults->allowsHttp('https://wordpress.org/news/feed/', 'GET'), 'Default path allowed');
expect(!$defaults->allowsHttp('https://wordpress.org/plugins/', 'GET'), 'Only the default path');
expect(!$defaults->allowsHttp('https://api.wordpress.org/../x', 'GET'), 'Dot segments still refused');
expect(!$defaults->allowsHttp('https://example.com/api', 'GET'), 'Switched-off test rules stay off');
expect(!$off->allowsHttp('https://api.wordpress.org/', 'GET'), 'No policy file allows nothing');
expect($defaults->allowsHttp('https://wordpress.org/news/feed/', 'HEAD'), 'HEAD reads where GET is allowed');
expect(!$webhooks->allowsHttp('https://test.example.com/hook', 'HEAD'), 'HEAD needs GET, not another method');
function home_url(string $path = ''): string { return 'https://stg.example.com' . $path; }
$tasks = new CloudPanelCompanionStagingPolicy(['tasks_enabled' => true]);
expect($tasks->allowsHttp('https://stg.example.com/wp-admin/admin-ajax.php?action=queue', 'POST'), 'Own address while tasks run');
expect(!$tasks->allowsHttp('https://stg.example.com/x', 'TRACE'), 'Own address only with relay methods');
expect(!$tasks->allowsHttp('https://live.example.com/', 'GET'), 'Other addresses still need a rule');
expect(!$off->allowsHttp('https://stg.example.com/wp-admin/admin-ajax.php', 'POST'), 'Own address waits while tasks are off');
echo "PASS: staging defaults, recipient controls, Bcc, destination/method limits, separate webhooks, default groups, HEAD and staging's own address\n";
