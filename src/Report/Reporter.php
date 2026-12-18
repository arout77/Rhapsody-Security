<?php

declare(strict_types=1);

namespace Arout\RhapsodySecurity\Report;

use Rhapsody\Core\Security\Finding;
use Rhapsody\Core\Security\Severity;

/**
 * Renders findings as JSON or a single self-contained HTML page.
 */
final class Reporter
{
    /**
     * @param list<Finding>        $findings
     * @param array<string, mixed> $meta
     */
    public static function json(array $findings, array $meta = []): string
    {
        return (string) json_encode([
            'meta'     => $meta + ['generated_at' => gmdate('c')],
            'summary'  => self::summary($findings),
            'findings' => array_map(static fn(Finding $f): array => $f->toArray(), self::sorted($findings)),
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    /**
     * @param list<Finding>        $findings
     * @param array<string, mixed> $meta
     */
    public static function html(array $findings, array $meta = []): string
    {
        $e       = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $summary = self::summary($findings);
        $title   = $e(is_string($meta['title'] ?? null) ? $meta['title'] : 'Rhapsody security report');

        $rows = '';
        foreach (self::sorted($findings) as $f) {
            $where = $f->file !== null ? $e($f->file . ($f->line !== null ? ':' . $f->line : '')) : '';
            $rows .= '<tr class="' . $e($f->severity->value) . '"><td><span class="badge">' . $e($f->severity->value) . '</span></td>'
                . '<td><strong>' . $e($f->title) . '</strong><br><code>' . $e($f->id) . '</code>'
                . ($f->detail !== '' ? '<p>' . $e($f->detail) . '</p>' : '')
                . ($f->fix !== '' ? '<p class="fix"><b>Fix:</b> ' . $e($f->fix) . '</p>' : '')
                . '</td><td><code>' . $where . '</code></td></tr>';
        }

        $counts = '';
        foreach ($summary as $name => $count) {
            $counts .= '<span class="count ' . $e($name) . '">' . $e($name) . ': ' . $count . '</span> ';
        }

        return '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>' . $title . '</title>'
            . '<style>body{font:15px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:70rem;padding:0 1rem;color:#1b1f24}'
            . 'table{border-collapse:collapse;width:100%}td{border-top:1px solid #d8dee4;padding:.6rem;vertical-align:top}'
            . '.badge{font-size:.75rem;text-transform:uppercase;padding:.15rem .5rem;border-radius:1rem;background:#eaeef2}'
            . '.fail .badge{background:#ffd8d3;color:#82071e}.warn .badge{background:#fff1c2;color:#633c01}.info .badge{background:#ddf4ff;color:#0a3069}'
            . '.count{margin-right:1rem}.fix{color:#1a7f37}code{background:#f6f8fa;padding:.1rem .3rem;border-radius:.25rem}</style></head><body>'
            . '<h1>' . $title . '</h1><p>' . $e((string) ($meta['subtitle'] ?? '')) . ' Generated ' . $e(gmdate('Y-m-d H:i') . ' UTC') . '</p>'
            . '<p>' . $counts . '</p><table>' . ($rows !== '' ? $rows : '<tr><td>No findings.</td></tr>') . '</table></body></html>';
    }

    /**
     * @param list<Finding> $findings
     * @return array<string, int>
     */
    private static function summary(array $findings): array
    {
        $counts = [Severity::Fail->value => 0, Severity::Warn->value => 0, Severity::Info->value => 0];
        foreach ($findings as $f) {
            if (isset($counts[$f->severity->value])) {
                $counts[$f->severity->value]++;
            }
        }

        return $counts;
    }

    /**
     * @param list<Finding> $findings
     * @return list<Finding>
     */
    private static function sorted(array $findings): array
    {
        $rank = [Severity::Fail->value => 0, Severity::Warn->value => 1, Severity::Info->value => 2, Severity::Pass->value => 3];
        usort($findings, static fn(Finding $a, Finding $b): int => $rank[$a->severity->value] <=> $rank[$b->severity->value]);

        return $findings;
    }
}
