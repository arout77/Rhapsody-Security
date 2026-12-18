<?php

declare(strict_types=1);

namespace Arout\RhapsodySecurity\Scan\Rules;

use Arout\RhapsodySecurity\Scan\Rule;
use Arout\RhapsodySecurity\Scan\ScanFile;
use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\NodeFinder;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;
use Rhapsody\Core\Security\Finding;
use Rhapsody\Core\Security\Severity;

/**
 * SQL built by concatenation or interpolation and passed to a query method.
 * Tracks one level of assignment ($sql = "..." . $x; $db->query($sql)) within a function.
 */
final class RawSqlRule implements Rule
{
    private const SINKS = [
        'query', 'exec', 'prepare', 'executequery', 'executestatement', 'createquery',
        'createnativequery', 'fetchallassociative', 'fetchassociative', 'fetchone',
        'fetchfirstcolumn', 'where', 'andwhere', 'orwhere', 'having',
    ];

    public function check(ScanFile $file): array
    {
        $ast = $file->ast();
        if ($ast === null) {
            return [];
        }

        $visitor = new class($this, $file) extends NodeVisitorAbstract {
            /** @var list<array<string, 'high'|'low'>> */
            private array $scopes = [[]];

            /** @var list<Finding> */
            public array $findings = [];

            public function __construct(private readonly RawSqlRule $rule, private readonly ScanFile $file)
            {
            }

            public function enterNode(Node $node): null
            {
                if ($node instanceof Node\FunctionLike) {
                    $this->scopes[] = [];

                    return null;
                }

                if ($node instanceof Expr\Assign && $node->var instanceof Expr\Variable && is_string($node->var->name)) {
                    $level = $this->rule->dynamicLevel($node->expr, $this->current());
                    if ($level !== null) {
                        $this->scopes[array_key_last($this->scopes)][$node->var->name] = $level;
                    }
                } elseif ($node instanceof Expr\AssignOp\Concat && $node->var instanceof Expr\Variable && is_string($node->var->name)) {
                    $level = $this->rule->dynamicLevel($node->expr, $this->current());
                    if ($level !== null) {
                        $this->scopes[array_key_last($this->scopes)][$node->var->name] = $level;
                    }
                }

                if (($node instanceof Expr\MethodCall || $node instanceof Expr\StaticCall)
                    && $node->name instanceof Node\Identifier
                    && $this->rule->isSink($node->name->toString())
                    && isset($node->args[0])
                    && $node->args[0] instanceof Node\Arg
                ) {
                    $level = $this->rule->dynamicLevel($node->args[0]->value, $this->current());
                    if ($level !== null) {
                        $this->findings[] = $this->rule->finding($this->file, $node->getStartLine(), $node->name->toString(), $level);
                    }
                }

                return null;
            }

            public function leaveNode(Node $node): null
            {
                if ($node instanceof Node\FunctionLike) {
                    array_pop($this->scopes);
                }

                return null;
            }

            /**
             * @return array<string, 'high'|'low'>
             */
            private function current(): array
            {
                return $this->scopes[array_key_last($this->scopes)];
            }
        };

        $traverser = new NodeTraverser();
        $traverser->addVisitor($visitor);
        $traverser->traverse($ast);

        return $visitor->findings;
    }

    public function isSink(string $method): bool
    {
        return in_array(strtolower($method), self::SINKS, true);
    }

    /**
     * 'high' = request/variable data reaches the SQL text; 'low' = only
     * $this->property or constants (a table name from the model itself);
     * null = a literal, or not dynamic.
     *
     * @param array<string, 'high'|'low'> $tainted
     * @return 'high'|'low'|null
     */
    public function dynamicLevel(Expr $expr, array $tainted): ?string
    {
        if ($expr instanceof Expr\Variable && is_string($expr->name)) {
            return $tainted[$expr->name] ?? null;
        }

        $isBuilt = $expr instanceof Expr\BinaryOp\Concat
            || $expr instanceof Node\Scalar\InterpolatedString
            || ($expr instanceof Expr\FuncCall && $expr->name instanceof Node\Name
                && in_array(strtolower($expr->name->toString()), ['sprintf', 'implode', 'vsprintf'], true));

        if (! $isBuilt) {
            return null;
        }

        $level  = null;
        $finder = new NodeFinder();
        foreach ($finder->find($expr, static fn(Node $n): bool => $n instanceof Expr\Variable
            || $n instanceof Expr\PropertyFetch
            || $n instanceof Expr\MethodCall
            || $n instanceof Expr\StaticCall
            || $n instanceof Expr\ArrayDimFetch
            || $n instanceof Expr\FuncCall) as $leaf) {
            if ($leaf instanceof Expr\Variable) {
                if ($leaf->name === 'this') {
                    continue;
                }
                $inherited = is_string($leaf->name) ? ($tainted[$leaf->name] ?? 'high') : 'high';
                $level     = ($level === 'high' || $inherited === 'high') ? 'high' : 'low';
            } elseif ($leaf instanceof Expr\PropertyFetch && $leaf->var instanceof Expr\Variable && $leaf->var->name === 'this') {
                $level ??= 'low';
            } elseif ($leaf instanceof Expr\FuncCall && $leaf->name instanceof Node\Name
                && in_array(strtolower($leaf->name->toString()), ['sprintf', 'implode', 'vsprintf'], true)) {
                continue;
            } else {
                $level = 'high';
            }
        }

        return $level;
    }

    /**
     * @param 'high'|'low' $level
     */
    public function finding(ScanFile $file, int $line, string $method, string $level): Finding
    {
        return new Finding(
            'sqli.dynamic-query',
            $level === 'high' ? Severity::Fail : Severity::Warn,
            "SQL built from a variable and passed to {$method}()",
            $level === 'high'
                ? 'A value that can come from the request is concatenated or interpolated into the SQL text, which allows SQL injection.'
                : 'Only model properties or constants are interpolated. Safe if they never hold user input, but easy to break later.',
            'Bind values instead: $stmt = $this->db->prepare(\'SELECT * FROM users WHERE id = :id\'); $stmt->execute([\':id\' => $id]); '
            . 'With Doctrine use ->setParameter(\'id\', $id). Identifiers (table/column names) cannot be bound: check them against a fixed allow-list.',
            $file->relative,
            $line,
        );
    }
}
