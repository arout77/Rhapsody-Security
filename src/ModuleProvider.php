<?php

declare(strict_types=1);

namespace Arout\RhapsodySecurity;

use Rhapsody\Core\Modules\Contracts\ModuleServiceProviderInterface;
use Rhapsody\Core\Modules\ModuleContext;

/**
 * This package is developer tooling: it requests no permissions and registers
 * nothing at runtime. Its CLI commands are discovered from composer.json
 * (extra.rhapsody.commands), so it works with `composer require --dev` and
 * never needs to be activated with module:install.
 */
final class ModuleProvider implements ModuleServiceProviderInterface
{
    public function boot(ModuleContext $context): void
    {
    }

    public function install(ModuleContext $context): void
    {
    }

    public function uninstall(ModuleContext $context): void
    {
    }
}
