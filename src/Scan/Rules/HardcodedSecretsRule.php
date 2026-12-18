<?php

declare(strict_types=1);

namespace Arout\RhapsodySecurity\Scan\Rules;

use Arout\RhapsodySecurity\Scan\Rule;
use Arout\RhapsodySecurity\Scan\ScanFile;
use Rhapsody\Core\Security\Finding;
use Rhapsody\Core\Security\Severity;

final class HardcodedSecretsRule implements Rule
{
    /** Provider key formats: a match is almost certainly a real credential. */
    private const KNOWN = [
        'Stripe live key'       => '/\b[sr]k_live_[0-9a-zA-Z]{16,}\b/',
        'Stripe webhook secret' => '/\bwhsec_[0-9a-zA-Z]{16,}\b/',
        'Google API key'        => '/\bAIza[0-9A-Za-z_\-]{35}\b/',
        'AWS access key id'     => '/\bAKIA[0-9A-Z]{16}\b/',
        'GitHub token'          => '/\bgh[pousr]_[A-Za-z0-9]{36,}\b/',
        'Slack token'           => '/\bxox[baprs]-[0-9A-Za-z\-]{10,}\b/',
        'Private key'           => '/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/',
    ];

    private const NAMED = '/[\'"]?([A-Za-z0-9_\-]*(?:password|passwd|secret|api_?key|token|private_?key)[A-Za-z0-9_\-]*)[\'"]?\s*(?:=>|=|:)\s*([\'"])([^\'"\r\n]{8,})\2/i';

    public function check(ScanFile $file): array
    {
        if (in_array($file->extension, ['twig', 'md'], true) || str_contains($file->relative, '.example')) {
            return [];
        }

        $findings = [];

        foreach (self::KNOWN as $label => $pattern) {
            if (preg_match_all($pattern, $file->contents, $matches, PREG_OFFSET_CAPTURE) > 0) {
                foreach ($matches[0] as [, $offset]) {
                    $findings[] = $this->finding($file, (int) $offset, Severity::Fail, "{$label} committed in source");
                }
            }
        }

        if (preg_match_all(self::NAMED, $file->contents, $matches, PREG_OFFSET_CAPTURE | PREG_SET_ORDER) > 0) {
            foreach ($matches as $m) {
                $name  = $m[1][0];
                $value = $m[3][0];
                if ($this->looksLikePlaceholder($value, $file->line($file->lineOfOffset((int) $m[0][1])))) {
                    continue;
                }
                $findings[] = $this->finding($file, (int) $m[0][1], Severity::Warn, "\"{$name}\" is assigned a literal value");
            }
        }

        return $findings;
    }

    private function looksLikePlaceholder(string $value, string $line): bool
    {
        if (preg_match('/^(your|change|example|replace|xxx|test|dummy|secret$|password$|<|\{\{|\$|%|\*+$)/i', $value) === 1) {
            return true;
        }
        if (str_contains($line, 'Env::') || str_contains($line, 'getenv(') || str_contains($line, '$_ENV') || str_contains($value, '|')) {
            return true;
        }
        // Looks like a field name, class, path or message rather than a credential.
        if (preg_match('/\s/', $value) === 1 || str_contains($value, '/') || str_contains($value, '\\')) {
            return true;
        }

        return ! (strlen($value) >= 12 || (preg_match('/\d/', $value) === 1 && preg_match('/[a-z]/i', $value) === 1));
    }

    private function finding(ScanFile $file, int $offset, Severity $severity, string $title): Finding
    {
        return new Finding(
            'secrets.hardcoded',
            $severity,
            $title,
            'Anything in source control is readable by everyone with repo access and stays in git history.',
            'Move it to .env, read it with Env::string(\'NAME\') (via config/config.php), rotate the exposed value, and keep .env out of git.',
            $file->relative,
            $file->lineOfOffset($offset),
        );
    }
}
