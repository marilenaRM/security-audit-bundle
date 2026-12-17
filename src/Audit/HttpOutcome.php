<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Audit;

enum HttpOutcome: string
{
    /** 2xx: an anonymous client got the page. */
    case Reachable = 'reachable';
    /** 401, 403, or a redirect to the login page. */
    case Denied = 'denied';
    /** Anything else (other redirects, 404 for a made-up parameter, 405, 5xx, network error): proves nothing. */
    case Inconclusive = 'inconclusive';
}
