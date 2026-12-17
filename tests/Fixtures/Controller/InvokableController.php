<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Tests\Fixtures\Controller;

use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Http\Attribute\IsGranted;

#[IsGranted('ROLE_ADMIN')]
final class InvokableController
{
    public function __invoke(): Response
    {
        return new Response();
    }
}
