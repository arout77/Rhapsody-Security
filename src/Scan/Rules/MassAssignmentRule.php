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
 * Request data copied wholesale onto a model/entity, or privilege fields set
 * from request input. Lets a user submit fields you never put on the form
 * (is_admin, role, user_id).
 */
final class MassAssignmentRule implements Rule
{
    public const BULK_SINKS = ['create', 'update', 'fill', 'forcefill', 'hydrate', 'fromarray', 'insert', 'populate', 'setvalues'];
    public const PRIVILEGE_SETTERS = ['setisadmin', 'setadmin', 'setrole', 'setroles', 'setpermissions', 'setisverified', 'setemailverified', 'setissuperuser'];
    private const SUPERGLOBALS = ['_POST', '_GET', '_REQUEST'];

    public function check(ScanFile $file): array
    {
        $ast = $file->ast();
        if ($ast === null) {
            return [];
        }

        $visitor = new class($this, $file) extends NodeVisitorAbstract {
            /** @var list<Finding> */
            public array $findings = [];

            public function __construct(private readonly MassAssignmentRule $rule, private readonly ScanFile $file)
            {
            }

            public function enterNode(Node $node): null
            {
                if (($node instanceof Expr\MethodCall || $node instanceof Expr\StaticCall) && $node->name instanceof Node\Identifier) {
                    $name = strtolower($node->name->toString());

                    foreach ($node->args as $arg) {
                        if (! $arg instanceof Node\Arg) {
                            continue;
                        }
                        if (in_array($name, MassAssignmentRule::BULK_SINKS, true)
                            && $this->rule->isWholeRequest($arg->value)) {
                            $this->findings[] = $this->rule->bulk($this->file, $node->getStartLine(), $node->name->toString());
                        }
                    }

                    if (in_array($name, MassAssignmentRule::PRIVILEGE_SETTERS, true)
                        && isset($node->args[0]) && $node->args[0] instanceof Node\Arg
                        && $this->rule->touchesRequest($node->args[0]->value)) {
                        $this->findings[] = $this->rule->privilege($this->file, $node->getStartLine(), $node->name->toString());
                    }
                }

                if ($node instanceof Node\Stmt\Foreach_ && $this->rule->isWholeRequest($node->expr)) {
                    $finder = new NodeFinder();
                    $dynamic = $finder->findFirst($node->stmts, static fn(Node $n): bool => $n instanceof Expr\Assign
                        && $n->var instanceof Expr\PropertyFetch
                        && ! $n->var->name instanceof Node\Identifier);
                    if ($dynamic !== null) {
                        $this->findings[] = $this->rule->loop($this->file, $node->getStartLine());
                    }
                }

                return null;
            }
        };

        $traverser = new NodeTraverser();
        $traverser->addVisitor($visitor);
        $traverser->traverse($ast);

        return $visitor->findings;
    }

    /**
     * $request->all(), $request->getBody() with no key, $_POST, $_REQUEST, $_GET.
     */
    public function isWholeRequest(Expr $expr): bool
    {
        if ($expr instanceof Expr\Variable && is_string($expr->name) && in_array($expr->name, self::SUPERGLOBALS, true)) {
            return true;
        }

        return $expr instanceof Expr\MethodCall
            && $expr->var instanceof Expr\Variable
            && $expr->var->name === 'request'
            && $expr->name instanceof Node\Identifier
            && in_array(strtolower($expr->name->toString()), ['all', 'getbody', 'post'], true)
            && $expr->args === [];
    }

    public function touchesRequest(Expr $expr): bool
    {
        return (new NodeFinder())->findFirst($expr, static fn(Node $n): bool => $n instanceof Expr\Variable
            && is_string($n->name)
            && ($n->name === 'request' || in_array($n->name, self::SUPERGLOBALS, true))) !== null;
    }

    public function bulk(ScanFile $file, int $line, string $method): Finding
    {
        return new Finding(
            'mass-assignment.bulk',
            Severity::Fail,
            "The whole request is passed to {$method}()",
            'A user can add fields to the request (is_admin, role, user_id) and have them stored.',
            'Pick the fields you accept: $this->users->create($request->only([\'name\', \'email\'])) or read each with $request->string(\'name\'). '
            . 'Validate first with Validator, and set privileged fields in code, never from input.',
            $file->relative,
            $line,
        );
    }

    public function loop(ScanFile $file, int $line): Finding
    {
        return new Finding(
            'mass-assignment.loop',
            Severity::Fail,
            'Request keys are copied onto an object in a loop',
            'foreach ($request->all() as $key => $value) { $model->$key = $value; } lets the client choose which properties to set.',
            'Assign named fields explicitly, or loop over a fixed allow-list: foreach ([\'name\', \'email\'] as $field) { ... }.',
            $file->relative,
            $line,
        );
    }

    public function privilege(ScanFile $file, int $line, string $method): Finding
    {
        return new Finding(
            'mass-assignment.privilege',
            Severity::Warn,
            "{$method}() is set from request input",
            'Roles and admin flags should be decided by server-side logic, not by a submitted value.',
            'Set it from a fixed value or an authorization check, and require the admin middleware on the route.',
            $file->relative,
            $line,
        );
    }
}
