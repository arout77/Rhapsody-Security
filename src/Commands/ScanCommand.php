<?php

declare(strict_types=1);

namespace Arout\RhapsodySecurity\Commands;

use Arout\RhapsodySecurity\Report\Reporter;
use Arout\RhapsodySecurity\Scan\Scanner;
use Rhapsody\Core\Contracts\ContainerInterface;
use Rhapsody\Core\Helpers\Path;
use Rhapsody\Core\Security\Finding;
use Rhapsody\Core\Security\Introspector;
use Rhapsody\Core\Security\Severity;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(
    name: 'security:scan',
    description: 'Static security analysis of this app: SQL injection, XSS (|raw), missing CSRF, mass assignment, hardcoded secrets. Each finding has a file, line and a Rhapsody-specific fix.',
)]
final class ScanCommand extends Command
{
    public function __construct(private readonly ContainerInterface $container)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addOption('format', 'f', InputOption::VALUE_REQUIRED, 'text, json or html', 'text')
            ->addOption('output', 'o', InputOption::VALUE_REQUIRED, 'Write the report to this file instead of stdout')
            ->addOption('fail-on', null, InputOption::VALUE_REQUIRED, 'Exit non-zero at this severity: fail (default), warn or none', 'fail')
            ->addOption('path', null, InputOption::VALUE_REQUIRED, 'Directory to scan (default: the project root)');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $path = $input->getOption('path');
        $root = is_string($path) && $path !== '' ? $path : Path::root();

        $config = $this->container->has('config') ? $this->container->get('config') : [];
        /** @var array<string, mixed> $config */
        $config = is_array($config) ? $config : [];

        $findings = (new Scanner($root))->scan(new Introspector($config));

        $format = (string) $input->getOption('format');
        $meta   = ['title' => 'Rhapsody security scan', 'subtitle' => $root];
        $body   = match ($format) {
            'json'  => Reporter::json($findings, $meta),
            'html'  => Reporter::html($findings, $meta),
            default => $this->text($findings),
        };

        $file = $input->getOption('output');
        if (is_string($file) && $file !== '') {
            file_put_contents($file, $body);
            $output->writeln("Report written to {$file}");
        } else {
            $output->writeln($body);
        }

        $failOn = (string) $input->getOption('fail-on');
        $worst  = array_map(static fn(Finding $f): Severity => $f->severity, $findings);

        $failed = ($failOn === 'warn' && (in_array(Severity::Warn, $worst, true) || in_array(Severity::Fail, $worst, true)))
            || ($failOn !== 'none' && in_array(Severity::Fail, $worst, true));

        return $failed ? Command::FAILURE : Command::SUCCESS;
    }

    /**
     * @param list<Finding> $findings
     */
    private function text(array $findings): string
    {
        if ($findings === []) {
            return '<info>No findings.</info>';
        }

        $label = [
            Severity::Fail->value => '<error>FAIL</error>',
            Severity::Warn->value => '<comment>WARN</comment>',
            Severity::Info->value => 'INFO',
            Severity::Pass->value => 'PASS',
        ];
        $rank = [Severity::Fail->value => 0, Severity::Warn->value => 1, Severity::Info->value => 2, Severity::Pass->value => 3];
        usort($findings, static fn(Finding $a, Finding $b): int => $rank[$a->severity->value] <=> $rank[$b->severity->value]);

        $lines = [];
        foreach ($findings as $f) {
            $where   = $f->file !== null ? $f->file . ($f->line !== null ? ':' . $f->line : '') : '';
            $lines[] = sprintf('%s  %s  [%s]%s', $label[$f->severity->value], $f->title, $f->id, $where !== '' ? "\n      {$where}" : '');
            if ($f->detail !== '') {
                $lines[] = '      ' . $f->detail;
            }
            if ($f->fix !== '') {
                $lines[] = '      Fix: ' . $f->fix;
            }
            $lines[] = '';
        }

        $lines[] = count($findings) . ' finding(s). Suppress a reviewed one with a `rhapsody-security-ignore: <rule-id>` comment on the line above.';

        return implode("\n", $lines);
    }
}
