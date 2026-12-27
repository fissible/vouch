<?php

declare(strict_types=1);

namespace Fissible\Vouch\Credentials;

/**
 * Unfinished cleanup after a credential mutation or commit attempt.
 *
 * SiblingRevocation means sibling sessions may still be live; EvidenceCleanup
 * means the current session's assurance may still include the removed credential.
 * PostCommitWork means additive enrollment did not finish its post-commit work;
 * consult writeDisposition to distinguish a confirmed commit from uncertainty.
 * Values deliberately carry no diagnostic: the original throwable is reported
 * separately so exception details do not reach callers through the result.
 */
enum CredentialCleanupStep: string
{
    case SiblingRevocation = 'sibling_revocation';
    case EvidenceCleanup = 'evidence_cleanup';
    case PostCommitWork = 'post_commit_work';
}
