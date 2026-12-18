<?php

declare(strict_types=1);

namespace Arout\RhapsodySecurity\Scan;

use Rhapsody\Core\Security\Finding;

interface Rule
{
    /**
     * @return list<Finding>
     */
    public function check(ScanFile $file): array;
}
