<?php

declare(strict_types=1);

namespace Fissible\Vouch\SelfService;

/** What the enrolling connection's transaction lifecycle established. */
enum WriteDisposition: string
{
    case Committed = 'committed';
    case NotCommitted = 'not_committed';
    case Indeterminate = 'indeterminate';
}
