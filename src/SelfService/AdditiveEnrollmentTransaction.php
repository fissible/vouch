<?php

declare(strict_types=1);

namespace Fissible\Vouch\SelfService;

use Closure;
use Fissible\Vouch\Factors\EnrollmentResult;
use Illuminate\Database\Connection;
use Illuminate\Database\DatabaseTransactionsManager;
use ReflectionException;
use ReflectionProperty;
use Throwable;

/**
 * Observes one enrollment without replacing the host's transaction bookkeeping.
 *
 * Laravel calls the manager's commit() AFTER PDO accepts COMMIT, but BEFORE
 * callbacks run. TransactionCommitted is too late: an earlier host callback
 * can throw first. Neither a savepoint nor a rollback notification following
 * a failed COMMIT proves that the root write committed.
 *
 * @internal
 */
final class AdditiveEnrollmentTransaction extends DatabaseTransactionsManager
{
    public WriteDisposition $disposition = WriteDisposition::Indeterminate;

    public ?Throwable $postCommitFailure = null;

    private ?int $enrollmentLevel = null;

    private bool $observing = true;

    private bool $bodyCompleted = false;

    private bool $commitEventPending = false;

    private function __construct(
        private readonly Connection $enrolling,
        private readonly DatabaseTransactionsManager $delegate,
    ) {}

    public static function forConnection(Connection $connection): ?self
    {
        // Laravel exposes a setter but no getter. Read the actual connection's
        // manager, not the container binding: hosts can install their own, with
        // pending transactions and callbacks that must survive this scope.
        try {
            $manager = (new ReflectionProperty(Connection::class, 'transactionsManager'))->getValue($connection);
        } catch (ReflectionException) {
            return null;
        }

        if (! $manager instanceof DatabaseTransactionsManager) {
            return null;
        }

        return new self($connection, $manager);
    }

    /** @param Closure(): EnrollmentResult $enroll */
    public function run(Closure $enroll): EnrollmentResult
    {
        $events = $this->enrolling->getEventDispatcher();
        $this->enrolling->setTransactionManager($this);
        if ($events !== null) {
            $this->enrolling->setEventDispatcher(new EnrollmentTransactionEvents($events, $this->enrolling, $this));
        }

        try {
            // Only transaction()'s return value hands enrollment material to
            // the caller. A failed COMMIT must never expose a closure result.
            return $this->enrolling->transaction(function () use ($enroll): EnrollmentResult {
                $this->enrolling->afterRollBack(function (): void {
                    if (! $this->bodyCompleted && $this->observing) {
                        $this->disposition = WriteDisposition::NotCommitted;
                    }
                });

                $result = $enroll();
                $this->bodyCompleted = true;

                return $result;
            });
        } finally {
            $this->observing = false;
            $this->enrolling->setTransactionManager($this->delegate);
            if ($events !== null) {
                $this->enrolling->setEventDispatcher($events);
            }
        }
    }

    public function begin($connection, $level)
    {
        if ($this->observing && $connection === $this->enrolling->getName() && $this->enrollmentLevel === null) {
            $this->enrollmentLevel = $level;
        }

        $this->delegate->begin($connection, $level);
    }

    public function commit($connection, $levelBeingCommitted, $newTransactionLevel)
    {
        if (! $this->observing
            || $connection !== $this->enrolling->getName()
            || $levelBeingCommitted !== $this->enrollmentLevel
            || $newTransactionLevel !== 0) {
            return $this->delegate->commit($connection, $levelBeingCommitted, $newTransactionLevel);
        }

        // These are the lifecycle hook's arguments, not a later observation
        // of transactionLevel(). Host callbacks can start unrelated work now.
        $this->disposition = WriteDisposition::Committed;
        $this->observing = false;

        try {
            return $this->delegate->commit($connection, $levelBeingCommitted, $newTransactionLevel);
        } catch (Throwable $throwable) {
            // Let transaction() return its result after a proven commit. The
            // service reports this failure within the failure collector's
            // scope. Remaining callbacks stay unfinished, just as in Laravel.
            $this->postCommitFailure = $throwable;

            return [];
        } finally {
            // Set this only after callbacks finish: callbacks may themselves
            // commit other transactions on this connection.
            $this->commitEventPending = true;
        }
    }

    /**
     * @template TReturn
     * @param Closure(): TReturn $dispatch
     * @return TReturn|null
     */
    public function dispatchCommitted(Closure $dispatch): mixed
    {
        if (! $this->commitEventPending) {
            return $dispatch();
        }

        $this->commitEventPending = false;

        // Laravel never dispatches TransactionCommitted if a callback threw.
        if ($this->postCommitFailure !== null) {
            return null;
        }

        try {
            return $dispatch();
        } catch (Throwable $throwable) {
            $this->postCommitFailure = $throwable;

            return null;
        }
    }

    public function rollback($connection, $newTransactionLevel)
    {
        $this->delegate->rollback($connection, $newTransactionLevel);
    }

    public function stageTransactions($connection, $levelBeingCommitted)
    {
        $this->delegate->stageTransactions($connection, $levelBeingCommitted);
    }

    public function addCallback($callback)
    {
        $this->delegate->addCallback($callback);
    }

    public function addCallbackForRollback($callback)
    {
        $this->delegate->addCallbackForRollback($callback);
    }

    public function callbackApplicableTransactions()
    {
        return $this->delegate->callbackApplicableTransactions();
    }

    public function afterCommitCallbacksShouldBeExecuted($level)
    {
        return $this->delegate->afterCommitCallbacksShouldBeExecuted($level);
    }

    public function getPendingTransactions()
    {
        return $this->delegate->getPendingTransactions();
    }

    public function getCommittedTransactions()
    {
        return $this->delegate->getCommittedTransactions();
    }
}
