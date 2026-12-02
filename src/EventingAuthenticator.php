<?php

declare(strict_types=1);

namespace Componenta\Auth;

use Componenta\Auth\Event\AuthenticationAttempted;
use Componenta\Auth\Event\AuthenticationDenied;
use Componenta\Auth\Event\AuthenticationSucceeded;
use Componenta\Auth\Event\EventDispatcher;
use Componenta\Clock\Clock;
use Componenta\Identity\IdentityInterface;
use Psr\Clock\ClockInterface;

final readonly class EventingAuthenticator implements AuthenticatorInterface
{
    public function __construct(
        private AuthenticatorInterface $authenticator,
        private EventDispatcher $dispatcher,
        private ClockInterface $clock = new Clock(),
    ) {}

    #[\Override]
    public function attempt(
        #[\SensitiveParameter]
        object $payload,
        #[\SensitiveParameter]
        ContextInterface $context,
    ): AuthenticationResult {
        $payloadType = $payload::class;
        $this->observe($payloadType);

        $result = $this->authenticator->attempt($payload, $context);
        $this->observe($payloadType, $result);

        return $result;
    }

    private function observe(string $payloadType, ?AuthenticationResult $result = null): void
    {
        try {
            $event = match (true) {
                $result === null => new AuthenticationAttempted(
                    $payloadType,
                    $this->clock->now(),
                ),
                $result->subject instanceof IdentityInterface => new AuthenticationSucceeded(
                    $result->subject->uuid,
                    $payloadType,
                    $this->clock->now(),
                ),
                default => new AuthenticationDenied(
                    $result->subject,
                    $payloadType,
                    $this->clock->now(),
                ),
            };
        } catch (\Throwable) {
            // Preparing audit metadata is part of best-effort observation.
            return;
        }

        $this->dispatcher->dispatchObservers($event);
    }
}
