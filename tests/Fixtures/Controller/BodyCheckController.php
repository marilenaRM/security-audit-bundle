<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Tests\Fixtures\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;

final class BodyCheckController extends AbstractController
{
    public function commentedOut(): Response
    {
        // $this->denyAccessUnlessGranted('ROLE_ADMIN');
        /* $this->isGranted('ROLE_ADMIN'); */
        $denyAccessUnlessGranted = 'not a call';

        return new Response($denyAccessUnlessGranted);
    }

    public function houseGuard(): Response
    {
        $user = $this?->getUser();

        return new Response((string) $user?->getUserIdentifier());
    }

    public function nextMethodChecks(): Response
    {
        return new Response();
    }

    public function checks(): Response
    {
        $this->denyAccessUnlessGranted('ROLE_ADMIN');

        return new Response();
    }
}
