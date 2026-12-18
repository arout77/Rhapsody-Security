<?php

declare(strict_types=1);

namespace Arout\RhapsodySecurity\Scan;

use PhpParser\Error;
use PhpParser\Node\Stmt;
use PhpParser\ParserFactory;

/**
 * One file under analysis. The PHP AST is parsed lazily and at most once.
 */
final class ScanFile
{
    /** @var list<Stmt>|null */
    private ?array $ast = null;
    private bool $parsed = false;

    public function __construct(
        public readonly string $path,
        public readonly string $relative,
        public readonly string $extension,
        public readonly string $contents,
    ) {
    }

    /**
     * @return list<Stmt>|null null when the file isn't PHP or doesn't parse
     */
    public function ast(): ?array
    {
        if ($this->parsed) {
            return $this->ast;
        }
        $this->parsed = true;

        if ($this->extension !== 'php') {
            return null;
        }

        try {
            $parsed    = (new ParserFactory())->createForNewestSupportedVersion()->parse($this->contents);
            $this->ast = $parsed === null ? null : array_values($parsed);
        } catch (Error) {
            $this->ast = null;
        }

        return $this->ast;
    }

    /**
     * The line text (1-based), for suppression comments and snippets.
     */
    public function line(int $number): string
    {
        $lines = preg_split('/\R/', $this->contents) ?: [];

        return $lines[$number - 1] ?? '';
    }

    public function lineOfOffset(int $offset): int
    {
        return substr_count(substr($this->contents, 0, $offset), "\n") + 1;
    }
}
