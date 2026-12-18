<?php

declare(strict_types=1);

namespace Arout\RhapsodySecurity\Dast;

use Rhapsody\Core\Security\Finding;
use Rhapsody\Core\Security\Severity;
use Symfony\Component\Process\Process;

/**
 * Wraps ProjectDiscovery Nuclei (template-based scanner). Install from
 * https://github.com/projectdiscovery/nuclei and keep its templates updated.
 */
final class NucleiRunner implements DastRunner
{
    public function __construct(private readonly string $binary = 'nuclei')
    {
    }

    public function name(): string
    {
        return 'nuclei';
    }

    public function available(): bool
    {
        try {
            $p = new Process([$this->binary, '-version'], null, null, null, 15);
            $p->run();

            return $p->isSuccessful() || str_contains($p->getErrorOutput() . $p->getOutput(), 'Nuclei');
        } catch (\Throwable) {
            return false;
        }
    }

    public function run(string $target, int $timeoutSeconds): array
    {
        $process = new Process([
            $this->binary, '-u', $target, '-jsonl', '-silent', '-duc',
            '-severity', 'low,medium,high,critical', '-rate-limit', '25', '-timeout', '10',
        ], null, null, null, $timeoutSeconds);
        $process->run();

        $findings = [];
        foreach (preg_split('/\R/', $process->getOutput()) ?: [] as $line) {
            $row = json_decode(trim($line), true);
            if (! is_array($row)) {
                continue;
            }
            $info = is_array($row['info'] ?? null) ? $row['info'] : [];
            $name = is_string($info['name'] ?? null) ? $info['name'] : (is_string($row['template-id'] ?? null) ? $row['template-id'] : 'Nuclei finding');

            $findings[] = new Finding(
                'dast.nuclei.' . (is_string($row['template-id'] ?? null) ? $row['template-id'] : 'unknown'),
                self::severity(is_string($info['severity'] ?? null) ? $info['severity'] : 'info'),
                $name,
                is_string($info['description'] ?? null) ? $info['description'] : '',
                is_string($info['remediation'] ?? null) ? $info['remediation'] : 'See the template reference for remediation.',
                is_string($row['matched-at'] ?? null) ? $row['matched-at'] : null,
            );
        }

        return $findings;
    }

    private static function severity(string $nuclei): Severity
    {
        return match (strtolower($nuclei)) {
            'critical', 'high' => Severity::Fail,
            'medium', 'low'    => Severity::Warn,
            default            => Severity::Info,
        };
    }
}
