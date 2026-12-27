<?php

declare(strict_types=1);

namespace Fissible\Vouch\SelfService;

use Closure;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Connection;
use Illuminate\Database\Events\TransactionCommitted;

/** @internal A connection-local scope; host listeners remain on their dispatcher. */
final readonly class EnrollmentTransactionEvents implements Dispatcher
{
    public function __construct(
        private Dispatcher $delegate,
        private Connection $enrolling,
        private AdditiveEnrollmentTransaction $transaction,
    ) {}

    /** @return array<mixed>|null */
    public function dispatch($event, $payload = [], $halt = false)
    {
        if ($event instanceof TransactionCommitted && $event->connection === $this->enrolling) {
            return $this->transaction->dispatchCommitted(fn () => $this->delegate->dispatch($event, $payload, $halt));
        }

        return $this->delegate->dispatch($event, $payload, $halt);
    }

    /**
     * @param Closure|string|array<mixed> $events
     * @param Closure|string|array<mixed>|null $listener
     */
    public function listen($events, $listener = null)
    {
        $this->delegate->listen($events, $listener);
    }

    public function hasListeners($eventName)
    {
        return $this->delegate->hasListeners($eventName);
    }

    public function subscribe($subscriber)
    {
        $this->delegate->subscribe($subscriber);
    }

    public function until($event, $payload = [])
    {
        return $this->delegate->until($event, $payload);
    }

    /** @param array<mixed> $payload */
    public function push($event, $payload = [])
    {
        $this->delegate->push($event, $payload);
    }

    public function flush($event)
    {
        $this->delegate->flush($event);
    }

    public function forget($event)
    {
        $this->delegate->forget($event);
    }

    public function forgetPushed()
    {
        $this->delegate->forgetPushed();
    }
}
