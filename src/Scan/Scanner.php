<?php

declare(strict_types=1);

namespace Arout\RhapsodySecurity\Scan;

use Arout\RhapsodySecurity\Scan\Rules\HardcodedSecretsRule;
use Arout\RhapsodySecurity\Scan\Rules\MassAssignmentRule;
use Arout\RhapsodySecurity\Scan\Rules\RawSqlRule;
use Arout\RhapsodySecurity\Scan\Rules\TwigRule;
use Rhapsody\Core\Security\Finding;
use Rhapsody\Core\Security\Introspector;

/**
 * Walks the project, runs every rule over every file, then drops findings the
 * developer has suppressed with `rhapsody-security-ignore[: rule.id, ...]`
 * on the same or the previous line (PHP comment or Twig {# #} comment).
 */
final class Scanner
{
    private const EXTENSIONS   = ['php', 'twig', 'js', 'jsx', 'ts', 'tsx', 'yaml', 'yml'];
    private const SKIP_DIRS    = ['vendor', 'node_modules', 'storage', '.git', 'build', 'cache', 'tests', 'proxies'];
    private const MAX_BYTES    = 1_000_000;

    /** @var list<Rule> */
    private array $rules;

    /**
     * @param list<Rule>|null $rules
     */
    public function __construct(private readonly string $root, ?array $rules = null)
    {
        $this->rules = $rules ?? [
            new RawSqlRule(),
            new TwigRule(),
            new MassAssignmentRule(),
            new HardcodedSecretsRule(),
        ];
    }

    /**
     * @return list<Finding>
     */
    public function scan(?Introspector $introspector = null): array
    {
        $findings = [];

        foreach ($this->files() as $file) {
            foreach ($this->rules as $rule) {
                foreach ($rule->check($file) as $finding) {
                    if (! $this->suppressed($file, $finding)) {
                        $findings[] = $finding;
                    }
                }
            }
        }

        if ($introspector !== null) {
            array_push($findings, ...(new RouteRule())->check($introspector));
        }

        return $findings;
    }

    /**
     * @return \Generator<ScanFile>
     */
    private function files(): \Generator
    {
        $root = rtrim($this->root, '/\\');
        if (! is_dir($root)) {
            return;
        }

        $iterator = new \RecursiveIteratorIterator(new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
            static fn(\SplFileInfo $item): bool => ! ($item->isDir() && in_array($item->getFilename(), self::SKIP_DIRS, true)),
        ));

        foreach ($iterator as $item) {
            if (! $item instanceof \SplFileInfo || ! $item->isFile() || $item->getSize() > self::MAX_BYTES) {
                continue;
            }

            $extension = strtolower($item->getExtension());
            if (! in_array($extension, self::EXTENSIONS, true) || str_ends_with($item->getFilename(), '.min.js')) {
                continue;
            }

            $contents = file_get_contents($item->getPathname());
            if ($contents === false) {
                continue;
            }

            $relative = ltrim(str_replace('\\', '/', substr($item->getPathname(), strlen($root))), '/');

            yield new ScanFile($item->getPathname(), $relative, $extension, $contents);
        }
    }

    private function suppressed(ScanFile $file, Finding $finding): bool
    {
        if ($finding->line === null) {
            return false;
        }

        foreach ([$finding->line, $finding->line - 1] as $number) {
            if ($number < 1) {
                continue;
            }
            $line = $file->line($number);
            if (preg_match('/rhapsody-security-ignore(?::\s*([\w.,\-\s]+))?/', $line, $m) !== 1) {
                continue;
            }
            $ids = isset($m[1]) ? array_filter(array_map('trim', explode(',', $m[1]))) : [];
            if ($ids === [] || in_array($finding->id, $ids, true)) {
                return true;
            }
        }

        return false;
    }
}
