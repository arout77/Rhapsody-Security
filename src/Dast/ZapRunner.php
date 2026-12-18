<?php

declare(strict_types=1);

namespace Arout\RhapsodySecurity\Dast;

use Rhapsody\Core\Security\Finding;
use Rhapsody\Core\Security\Severity;
use Symfony\Component\Process\Process;

/**
 * Wraps the OWASP ZAP baseline scan (spider plus passive rules, no attack
 * payloads). Needs zap-baseline.py from a ZAP install on PATH, or pass --zap-bin.
 */
final class ZapRunner implements DastRunner
{
    public function __construct(private readonly string $binary = 'zap-baseline.py')
    {
    }

    public function name(): string
    {
        return 'zap';
    }

    public function available(): bool
    {
        try {
            $p = new Process([$this->binary, '-h'], null, null, null, 20);
            $p->run();

            return $p->getExitCode() !== 127 && ($p->getOutput() . $p->getErrorOutput()) !== '';
        } catch (\Throwable) {
            return false;
        }
    }

    public function run(string $target, int $timeoutSeconds): array
    {
        $report = tempnam(sys_get_temp_dir(), 'zap');
        if ($report === false) {
            return [new Finding('dast.zap.error', Severity::Fail, 'Could not create a temp file for the ZAP report')];
        }

        try {
            // -I: don't fail the exit code on warnings; findings are read from the JSON report.
            $process = new Process([$this->binary, '-t', $target, '-J', $report, '-I'], null, null, null, $timeoutSeconds);
            $process->run();

            $decoded = json_decode((string) file_get_contents($report), true);
        } finally {
            @unlink($report);
        }

        if (! is_array($decoded) || ! is_array($decoded['site'] ?? null)) {
            return [new Finding('dast.zap.error', Severity::Fail, 'ZAP produced no report', trim($process->getErrorOutput()))];
        }

        $findings = [];
        foreach ($decoded['site'] as $site) {
            $alerts = is_array($site) && is_array($site['alerts'] ?? null) ? $site['alerts'] : [];
            foreach ($alerts as $alert) {
                if (! is_array($alert)) {
                    continue;
                }
                $instances = is_array($alert['instances'] ?? null) ? $alert['instances'] : [];
                $first     = is_array($instances[0] ?? null) ? $instances[0] : [];

                $findings[] = new Finding(
                    'dast.zap.' . (is_string($alert['pluginid'] ?? null) ? $alert['pluginid'] : 'unknown'),
                    self::severity((string) ($alert['riskcode'] ?? '0')),
                    is_string($alert['name'] ?? null) ? $alert['name'] : 'ZAP alert',
                    strip_tags(is_string($alert['desc'] ?? null) ? $alert['desc'] : ''),
                    strip_tags(is_string($alert['solution'] ?? null) ? $alert['solution'] : ''),
                    is_string($first['uri'] ?? null) ? $first['uri'] : null,
                );
            }
        }

        return $findings;
    }

    private static function severity(string $riskCode): Severity
    {
        return match ($riskCode) {
            '3'     => Severity::Fail,
            '2', '1' => Severity::Warn,
            default => Severity::Info,
        };
    }
}
