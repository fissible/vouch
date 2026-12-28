<?php

declare(strict_types=1);

namespace Fissible\Vouch\SelfService;

use Fissible\Vouch\Credentials\CredentialCleanupStep;
use Fissible\Vouch\Credentials\CredentialDriverFailureIdentity;
use Fissible\Vouch\Secrets\OneTimeSecret;

/**
 * What a credential change produced.
 *
 * Enrollment material cannot be retrieved later. Keep the driver's original
 * OneTimeSecret instances so the caller can reveal them once into the response,
 * without putting plaintext in a session, log, event, or queued payload.
 *
 * writeDisposition is measured only by additive addFactor(); null means this
 * path does not report it. A nested success is Indeterminate because its caller
 * owns the commit, and its secrets must not be disclosed before that commit.
 * A failed Indeterminate result withholds secrets; a confirmed commit retains
 * them even when post-commit work failed.
 */
final readonly class SelfServiceResult
{
    /**
     * @param list<OneTimeSecret> $secrets
     * @param list<CredentialDriverFailureIdentity> $driverFailures
     * @param list<CredentialCleanupStep> $cleanupFailures
     */
    public function __construct(
        public SelfServiceOutcome $outcome,
        public array $secrets = [],
        public array $driverFailures = [],
        public array $cleanupFailures = [],
        public ?WriteDisposition $writeDisposition = null,
    ) {}
}
