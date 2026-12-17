<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

enum Verdict: string
{
    /** An access_control rule or an #[IsGranted] attribute requires more than anonymous access. */
    case Protected = 'protected';
    /** Only a check called in the controller body stands between an anonymous client and the route. */
    case BodyCheckOnly = 'body_check_only';
    /** Nothing requires authentication. */
    case Public = 'public';
    /** #[IsGranted] on a route that no firewall with security enabled covers: no token, so it always denies. */
    case Inconsistent = 'inconsistent';
    /** The probe could not be built or the controller could not be read: check it by hand. */
    case Unresolved = 'unresolved';
}
