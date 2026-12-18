<?php

declare(strict_types=1);

namespace Arout\RhapsodySecurity\Dast;

use Rhapsody\Core\Security\Finding;

interface DastRunner
{
    public function name(): string;

    /**
     * Whether the tool is installed and runnable.
     */
    public function available(): bool;

    /**
     * @return list<Finding>
     */
    public function run(string $target, int $timeoutSeconds): array;
}
