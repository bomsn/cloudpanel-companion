<?php
/** Staging permissions. Invalid or missing policy always denies external work. */
final class CloudPanelCompanionStagingPolicy
{
    /** The methods the relay sends, as companion/relay.py METHODS. */
    private const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'];

    public function __construct(private array $settings = []) {}

    public static function load(): self
    {
        $path = defined('CLOUDPANEL_COMPANION_STAGING_POLICY') ? CLOUDPANEL_COMPANION_STAGING_POLICY : '';
        if (!is_string($path) || !preg_match('~^/etc/cloudpanel-companion/sites/[a-z0-9-]+\.json$~D', $path) ||
            is_link($path) || !is_file($path) || realpath($path) !== $path ||
            fileowner($path) !== 0 || (fileperms($path) & 0022) !== 0 || filesize($path) > 65536) {
            return new self();
        }
        $data = json_decode((string) file_get_contents($path), true);
        return new self(is_array($data) ? $data : []);
    }

    /** Scheduled tasks run from the server (companion-staging-tasks) while this is on. */
    public function tasksEnabled(): bool
    {
        return ($this->settings['tasks_enabled'] ?? false) === true;
    }

    public function webhooksEnabled(): bool
    {
        return ($this->settings['webhooks_enabled'] ?? false) === true;
    }

    public function mailEnabled(): bool
    {
        return ($this->settings['mail_enabled'] ?? false) === true && is_array($this->settings['mail_recipients'] ?? null);
    }

    /** @return string[] The approved test addresses, while test email capture is on. */
    public function mailRecipients(): array
    {
        return $this->mailEnabled() ? array_values(array_filter($this->settings['mail_recipients'], 'is_string')) : [];
    }

    /** @return array<int, array{host: string, path: string, methods: array}> Allowed outside requests, while switched on. */
    public function httpRules(): array
    {
        return ($this->settings['http_enabled'] ?? false) === true ? $this->rules('http_rules') : [];
    }

    /** @return array<int, array{host: string, path: string, methods: array}> Allowed webhook targets, while switched on. */
    public function webhookRules(): array
    {
        return ($this->settings['webhooks_enabled'] ?? false) === true ? $this->rules('webhook_rules') : [];
    }

    /** @return array<int, array{host: string, path: string, methods: array}> Allowed by default: the groups left on. */
    public function safeRules(): array
    {
        return $this->rules('safe_rules');
    }

    private function rules(string $key): array
    {
        if (!is_array($this->settings[$key] ?? null)) {
            return [];
        }
        return array_values(array_filter($this->settings[$key], static fn ($rule): bool =>
            is_array($rule) && is_string($rule['host'] ?? null) && is_string($rule['path'] ?? null) && is_array($rule['methods'] ?? null)));
    }

    public function allowsHttp(string $url, string $method): bool
    {
        if (preg_match('/[\x00-\x20\x7f]/', $url)) {
            return false;
        }
        $parts = parse_url($url);
        if (!$parts || strtolower($parts['scheme'] ?? '') !== 'https' ||
            isset($parts['user']) || isset($parts['pass']) || isset($parts['fragment']) ||
            ($parts['port'] ?? 443) !== 443 || empty($parts['host'])) {
            return false;
        }
        $host = strtolower($parts['host']);
        $path = $parts['path'] ?? '/';
        // Encoded separators and dot segments can defeat a path allowlist when
        // the receiving server normalizes them. Require unambiguous paths.
        if (str_contains($path, '%') || str_contains($path, '\\') || preg_match('~(?:^|/)\.{1,2}(?:/|$)~', $path)) {
            return false;
        }
        $method = strtoupper($method);
        // Staging's own address (a plugin starting its background queue) is served on this
        // server, while scheduled tasks are on: the switch that governs background work.
        if ($host === $this->ownHost()) {
            return $this->tasksEnabled() && in_array($method, self::METHODS, true);
        }
        foreach (array_merge($this->httpRules(), $this->webhookRules(), $this->safeRules()) as $rule) {
            $prefix = rtrim($rule['path'], '/');
            // HEAD reads what GET reads, without the body; WP-CLI checks a package this way.
            $allowed = in_array($method, $rule['methods'], true) || ($method === 'HEAD' && in_array('GET', $rule['methods'], true));
            if ($rule['host'] === $host && str_starts_with($rule['path'], '/') && $allowed &&
                ($path === $prefix || str_starts_with($path, $prefix . '/'))) {
                return true;
            }
        }
        return false;
    }

    /** Staging's own hostname, as WordPress addresses it. */
    private function ownHost(): string
    {
        return function_exists('home_url') ? strtolower((string) parse_url(home_url('/'), PHP_URL_HOST)) : '';
    }

    public function allowsMail(array $attributes): bool
    {
        if (!$this->mailEnabled()) {
            return false;
        }
        $recipients = (array) ($attributes['to'] ?? []);
        $headers = $attributes['headers'] ?? [];
        $headers = is_array($headers) ? $headers : preg_split('/\r?\n/', (string) $headers);
        foreach ($headers as $header) {
            if (!is_string($header) || str_contains($header, "\r") || str_contains($header, "\n")) {
                return false;
            }
            if (preg_match('/^\s*(?:cc|bcc)\s*:(.*)$/i', (string) $header, $match)) {
                $recipients[] = $match[1];
            }
        }
        if (!$recipients) {
            return false;
        }
        foreach ($recipients as $line) {
            if (!is_string($line) || str_contains($line, "\r") || str_contains($line, "\n")) {
                return false;
            }
            foreach (explode(',', $line) as $recipient) {
                $recipient = trim($recipient);
                if (preg_match('/^[^<>]*<([^<>]+)>$/D', $recipient, $match)) {
                    $recipient = trim($match[1]);
                }
                if (!filter_var($recipient, FILTER_VALIDATE_EMAIL) ||
                    !in_array(strtolower($recipient), $this->settings['mail_recipients'], true)) {
                    return false;
                }
            }
        }
        return true;
    }
}
