<?php

declare(strict_types=1);

namespace MarilenaRM\SecurityAuditBundle\Tests\Fixtures\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Http\Attribute\IsGranted;

final class AppController extends AbstractController
{
    public function adminDashboard(): Response
    {
        return new Response();
    }

    public function account(): Response
    {
        return new Response();
    }

    public function deleteAccount(): Response
    {
        return new Response();
    }

    #[IsGranted('ROLE_USER')]
    public function editProfile(): Response
    {
        return new Response();
    }

    public function report(): Response
    {
        // A call in a comment is ignored: $this->denyAccessUnlessGranted('ROLE_X');
        $this->denyAccessUnlessGranted('ROLE_REPORTER');

        return new Response();
    }

    public function contact(): Response
    {
        return new Response();
    }

    #[IsGranted('ROLE_USER')]
    public function asset(): Response
    {
        return new Response();
    }

    #[IsGranted('ROLE_USER', methods: ['POST'])]
    public function comment(): Response
    {
        return new Response();
    }

    public function item(): Response
    {
        return new Response();
    }
}
