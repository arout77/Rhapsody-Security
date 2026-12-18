<?php

declare(strict_types=1);

namespace Arout\RhapsodySecurity\Dast;

use GuzzleHttp\Client;

/**
 * Decides whether a target may be scanned. Active scanners send attack traffic;
 * pointing one at a site you don't control is illegal in most places, so the
 * rule is closed by default:
 *
 *  1. Loopback (localhost, *.localhost, 127.0.0.0/8, ::1) is always allowed.
 *  2. Anything else must prove control: serve the token from
 *     verificationToken() at /.well-known/rhapsody-security.txt on that host.
 *     The token is an HMAC of the host under your APP_KEY, so it can't be
 *     guessed or reused for another host or another app.
 */
final class ScopeGuard
{
    public const WELL_KNOWN = '/.well-known/rhapsody-security.txt';

    /**
     * @param \Closure(string): ?string|null $fetch Test seam: fetches a URL body, or null on failure
     */
    public function __construct(private readonly string $appKey, private readonly ?\Closure $fetch = null)
    {
    }

    /**
     * @throws ScopeException when the target is not allowed
     * @return array{scheme: string, host: string, port: ?int, base: string}
     */
    public function assertAllowed(string $url): array
    {
        $parts = parse_url($url);
        if ($parts === false || ! isset($parts['scheme'], $parts['host'])) {
            throw new ScopeException("\"{$url}\" is not a valid URL (expected http://host or https://host).");
        }

        $scheme = strtolower($parts['scheme']);
        if (! in_array($scheme, ['http', 'https'], true)) {
            throw new ScopeException('Only http and https targets are supported.');
        }
        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new ScopeException('Targets with credentials in the URL are not allowed.');
        }

        $host = strtolower(trim($parts['host'], '[]'));
        $port = $parts['port'] ?? null;
        $base = $scheme . '://' . (str_contains($host, ':') ? "[{$host}]" : $host) . ($port !== null ? ":{$port}" : '');

        if (! self::isLoopback($host) && ! $this->verified($scheme, $host, $port)) {
            throw new ScopeException(
                "{$host} is not localhost and its ownership is not verified.\n"
                . "Serve this exact text at {$base}" . self::WELL_KNOWN . ":\n  " . $this->verificationToken($host) . "\n"
                . 'then run the command again. Only scan sites you own or have written permission to test.'
            );
        }

        return ['scheme' => $scheme, 'host' => $host, 'port' => $port, 'base' => $base];
    }

    public function verificationToken(string $host): string
    {
        return substr(hash_hmac('sha256', 'rhapsody-security-dast:' . strtolower($host), $this->appKey), 0, 40);
    }

    public static function isLoopback(string $host): bool
    {
        $host = strtolower(trim($host, '[]'));
        if ($host === 'localhost' || str_ends_with($host, '.localhost') || $host === '::1') {
            return true;
        }

        return filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false && str_starts_with($host, '127.');
    }

    private function verified(string $scheme, string $host, ?int $port): bool
    {
        $url  = $scheme . '://' . (str_contains($host, ':') ? "[{$host}]" : $host) . ($port !== null ? ":{$port}" : '') . self::WELL_KNOWN;
        $body = $this->fetch !== null ? ($this->fetch)($url) : $this->httpGet($url);

        return $body !== null && hash_equals($this->verificationToken($host), trim($body));
    }

    private function httpGet(string $url): ?string
    {
        try {
            // No redirects: a redirect could hand the proof to a different host.
            $response = (new Client(['timeout' => 8, 'allow_redirects' => false, 'http_errors' => false]))->get($url);

            return $response->getStatusCode() === 200 ? (string) $response->getBody() : null;
        } catch (\Throwable) {
            return null;
        }
    }
}
