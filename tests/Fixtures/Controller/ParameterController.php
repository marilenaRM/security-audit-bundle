<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Tests\Fixtures\Controller;

use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Http\Attribute\IsGranted;

final class ParameterController
{
    public function open(): Response
    {
        return new Response('ok');
    }

    #[IsGranted('ROLE_USER')]
    public function granted(): Response
    {
        return new Response('ok');
    }

    #[IsGranted('PUBLIC_ACCESS')]
    public function publicAttribute(): Response
    {
        return new Response('ok');
    }
}
