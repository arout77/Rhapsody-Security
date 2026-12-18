<?php

declare(strict_types=1);

namespace Arout\RhapsodySecurity\Scan\Rules;

use Arout\RhapsodySecurity\Scan\Rule;
use Arout\RhapsodySecurity\Scan\ScanFile;
use Rhapsody\Core\Security\Finding;
use Rhapsody\Core\Security\Severity;

/**
 * Template checks: |raw on unvetted output, autoescape turned off, and POST
 * forms with no CSRF field.
 */
final class TwigRule implements Rule
{
    /** Output the framework builds itself and has already escaped. */
    private const SAFE_RAW = [
        'csrf_field(', 'schema_markup', 'captcha_form', 'pagination.render', 'pagination.renderjumpmenu',
        'vite_assets(', 'react_component(', 'react_', 'source(', 'meta_tags', 'flash_html',
    ];

    private const USER_CONTENT_NAME = '/\b(body|content|comment|bio|message|description|html|text|post|title|name|review)\b/i';

    public function check(ScanFile $file): array
    {
        if ($file->extension !== 'twig') {
            return [];
        }

        $findings = [];

        if (preg_match_all('/\{\{-?\s*([^{}]+?)\s*\|\s*raw\b/', $file->contents, $matches, PREG_OFFSET_CAPTURE) > 0) {
            foreach ($matches[1] as [$expression, $offset]) {
                $normalized = strtolower($expression);
                foreach (self::SAFE_RAW as $safe) {
                    if (str_contains($normalized, $safe)) {
                        continue 2;
                    }
                }

                $userish    = preg_match(self::USER_CONTENT_NAME, $expression) === 1;
                $findings[] = new Finding(
                    'xss.twig-raw',
                    $userish ? Severity::Fail : Severity::Warn,
                    "Output \"{$expression}\" is rendered with |raw",
                    '|raw turns off Twig auto-escaping. If any part of this value can come from a user, it is stored or reflected XSS.',
                    'Remove |raw so Twig escapes it. If the value must contain HTML, sanitize it on the server (an allow-list sanitizer such as HTMLPurifier) before it reaches the template, '
                    . 'and add `{# rhapsody-security-ignore: xss.twig-raw #}` on the line above once it is vetted.',
                    $file->relative,
                    $file->lineOfOffset((int) $offset),
                );
            }
        }

        if (preg_match_all('/\{%-?\s*autoescape\s+(false|[\'"]?false[\'"]?)\s*-?%\}/i', $file->contents, $matches, PREG_OFFSET_CAPTURE) > 0) {
            foreach ($matches[0] as [, $offset]) {
                $findings[] = new Finding(
                    'xss.autoescape-off',
                    Severity::Fail,
                    'Twig auto-escaping is switched off for a block',
                    'Everything inside the block is output unescaped.',
                    'Delete the {% autoescape false %} wrapper and escape-by-default; use |raw only on individual, vetted values.',
                    $file->relative,
                    $file->lineOfOffset((int) $offset),
                );
            }
        }

        if (preg_match_all('/<form\b([^>]*)>(.*?)<\/form>/is', $file->contents, $forms, PREG_OFFSET_CAPTURE | PREG_SET_ORDER) > 0) {
            foreach ($forms as $form) {
                $attributes = $form[1][0];
                if (preg_match('/\bmethod\s*=\s*["\']?(post|put|patch|delete)\b/i', $attributes) !== 1) {
                    continue;
                }
                if (preg_match('/csrf_field|csrf_token|name\s*=\s*["\']_token["\']/i', $form[2][0]) === 1) {
                    continue;
                }

                $findings[] = new Finding(
                    'csrf.missing-field',
                    Severity::Fail,
                    'POST form without a CSRF token',
                    'VerifyCsrfTokenMiddleware rejects this form with a 419, or, if the route is exempt, accepts forged submissions.',
                    "Add {{ csrf_field()|raw }} inside the <form>.",
                    $file->relative,
                    $file->lineOfOffset((int) $form[0][1]),
                );
            }
        }

        return $findings;
    }
}
