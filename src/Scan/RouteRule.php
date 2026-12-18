<?php

declare(strict_types=1);

namespace Arout\RhapsodySecurity\Scan;

use Rhapsody\Core\Security\Finding;
use Rhapsody\Core\Security\Introspector;
use Rhapsody\Core\Security\Severity;

/**
 * Checks that need the running app's route table instead of a source file.
 */
final class RouteRule
{
    /**
     * @return list<Finding>
     */
    public function check(Introspector $introspector): array
    {
        $findings = [];
        $csrf     = $introspector->csrfExemptions();

        foreach ($introspector->routes() as $route) {
            if (! in_array($route['method'], ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
                continue;
            }

            $path = $route['path'];

            foreach ($csrf['always'] as $pattern) {
                if (Introspector::pathMatches($pattern, $path) && ! str_contains(strtolower($route['handler']), 'webhook')) {
                    $findings[] = new Finding(
                        'csrf.exempt-route',
                        Severity::Warn,
                        "{$route['method']} {$path} is exempt from CSRF but is not a webhook",
                        "Handler {$route['handler']} accepts cross-site form posts.",
                        "Remove \"{$pattern}\" from VerifyCsrfTokenMiddleware::\$except, or verify a signature in the handler.",
                    );
                }
            }

            if (str_starts_with(ltrim($path, '/'), 'api/') && $route['middleware'] === []) {
                $findings[] = new Finding(
                    'auth.open-write-route',
                    Severity::Fail,
                    "{$route['method']} {$path} changes state with no middleware",
                    "Handler {$route['handler']} is reachable by anyone, and CSRF does not apply without a session.",
                    "Add ->middleware('auth') (or 'admin'), or check an API key in the handler.",
                );
            }
        }

        return $findings;
    }
}
