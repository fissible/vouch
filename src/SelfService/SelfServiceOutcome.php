<?php

declare(strict_types=1);

namespace Fissible\Vouch\SelfService;

/** The deliberately small, non-enumerating result vocabulary for credential changes. */
enum SelfServiceOutcome: string
{
    case Completed = 'completed';
    // Additive enrollment failed without proof that its write was rolled back.
    case StateMayHaveChanged = 'state_may_have_changed';
    case CredentialChangeFailed = 'credential_change_failed';
    case RecoveryRestricted = 'recovery_restricted';
    case StepUpRequired = 'step_up_required';
    case RequiredByPolicy = 'required_by_policy';
    case Refused = 'refused';
}
