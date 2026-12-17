<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Tests\Fixtures\Controller;

use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Only routed from Symfony 7.4, where #[IsGranted] gained its `methods` argument.
 */
final class CommentController
{
    #[IsGranted('ROLE_USER', methods: ['POST'])]
    public function __invoke(): Response
    {
        return new Response();
    }
}
