<?php

declare(strict_types=1);

namespace Arout\RhapsodySecurity\Commands;

use Arout\RhapsodySecurity\Dast\DastRunner;
use Arout\RhapsodySecurity\Dast\NucleiRunner;
use Arout\RhapsodySecurity\Dast\ScopeException;
use Arout\RhapsodySecurity\Dast\ScopeGuard;
use Arout\RhapsodySecurity\Dast\ZapRunner;
use Arout\RhapsodySecurity\Report\Reporter;
use Rhapsody\Core\Security\Severity;
use Rhapsody\Core\Support\Env;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(
    name: 'security:dast',
    description: 'Run Nuclei or OWASP ZAP against a running copy of the app. Only localhost, or a domain you have verified, is allowed.',
)]
final class DastCommand extends Command
{
    protected function configure(): void
    {
        $this
            ->addOption('target', 't', InputOption::VALUE_REQUIRED, 'Base URL to scan, e.g. http://localhost:8080')
            ->addOption('tool', null, InputOption::VALUE_REQUIRED, 'nuclei (default) or zap', 'nuclei')
            ->addOption('bin', null, InputOption::VALUE_REQUIRED, 'Path to the scanner executable if it is not on PATH')
            ->addOption('timeout', null, InputOption::VALUE_REQUIRED, 'Seconds before the scan is stopped', '1800')
            ->addOption('format', 'f', InputOption::VALUE_REQUIRED, 'text, json or html', 'text')
            ->addOption('output', 'o', InputOption::VALUE_REQUIRED, 'Write the report to this file')
            ->addOption('show-token', null, InputOption::VALUE_NONE, 'Print the ownership token for --target and exit');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $target = $input->getOption('target');
        if (! is_string($target) || $target === '') {
            $output->writeln('<error>--target is required, e.g. --target=http://localhost:8080</error>');

            return Command::INVALID;
        }

        $appKey = Env::string('APP_KEY');
        if ($appKey === '') {
            $output->writeln('<error>APP_KEY is not set; it is used to derive the ownership token.</error>');

            return Command::FAILURE;
        }

        $guard = new ScopeGuard($appKey);

        if ($input->getOption('show-token')) {
            $host = parse_url($target, PHP_URL_HOST);
            if (! is_string($host)) {
                $output->writeln('<error>Could not read a host from --target.</error>');

                return Command::INVALID;
            }
            $output->writeln("Serve this text at {$target}" . ScopeGuard::WELL_KNOWN . ':');
            $output->writeln($guard->verificationToken($host));

            return Command::SUCCESS;
        }

        try {
            $scope = $guard->assertAllowed($target);
        } catch (ScopeException $e) {
            $output->writeln('<error>Refusing to scan: ' . $e->getMessage() . '</error>');

            return Command::FAILURE;
        }

        $bin    = $input->getOption('bin');
        $bin    = is_string($bin) && $bin !== '' ? $bin : null;
        $tool   = (string) $input->getOption('tool');
        $runner = match ($tool) {
            'zap'    => new ZapRunner($bin ?? 'zap-baseline.py'),
            'nuclei' => new NucleiRunner($bin ?? 'nuclei'),
            default  => null,
        };

        if (! $runner instanceof DastRunner) {
            $output->writeln("<error>Unknown --tool \"{$tool}\". Use nuclei or zap.</error>");

            return Command::INVALID;
        }

        if (! $runner->available()) {
            $output->writeln("<error>{$runner->name()} was not found. Install it and put it on PATH, or pass --bin.</error>");

            return Command::FAILURE;
        }

        $output->writeln("Scanning {$scope['base']} with {$runner->name()} (this can take a while)...");
        $findings = $runner->run($scope['base'], max(60, (int) $input->getOption('timeout')));

        $meta   = ['title' => 'Rhapsody DAST report', 'subtitle' => $scope['base'] . ' via ' . $runner->name(), 'tool' => $runner->name(), 'target' => $scope['base']];
        $format = (string) $input->getOption('format');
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

        foreach ($findings as $f) {
            if ($f->severity === Severity::Fail) {
                return Command::FAILURE;
            }
        }

        return Command::SUCCESS;
    }

    /**
     * @param list<\Rhapsody\Core\Security\Finding> $findings
     */
    private function text(array $findings): string
    {
        if ($findings === []) {
            return '<info>No findings.</info>';
        }

        $lines = [];
        foreach ($findings as $f) {
            $lines[] = sprintf('%s  %s%s', strtoupper($f->severity->value), $f->title, $f->file !== null ? "  ({$f->file})" : '');
            if ($f->fix !== '') {
                $lines[] = '      Fix: ' . $f->fix;
            }
        }

        return implode("\n", $lines);
    }
}
