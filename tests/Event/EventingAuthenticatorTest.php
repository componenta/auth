<?php

declare(strict_types=1);

namespace Componenta\Auth\Tests\Event;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\AuthenticationGuardInterface;
use Componenta\Auth\AuthenticationResult;
use Componenta\Auth\AuthenticatorInterface;
use Componenta\Auth\Context;
use Componenta\Auth\Denied\DeniedReason;
use Componenta\Auth\Event\AuthenticationAttempted;
use Componenta\Auth\Event\AuthenticationDenied;
use Componenta\Auth\Event\AuthenticationSucceeded;
use Componenta\Auth\Event\EventDispatcher;
use Componenta\Auth\Event\EventInterface;
use Componenta\Auth\Event\EventListenerInterface;
use Componenta\Auth\Event\EventListenerProviderInterface;
use Componenta\Auth\EventingAuthenticator;
use Componenta\Auth\GuardedAuthenticator;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidInterface;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;

final class EventingAuthenticatorTest extends TestCase
{
    public function testGenericEventsContainMetadataButNotCredentialOrIdentityObject(): void
    {
        $identity = new EventingIdentityFixture();
        $inner = $this->createStub(AuthenticatorInterface::class);
        $inner->method('attempt')->willReturn(new AuthenticationResult(
            $identity,
            evidence: new AuthenticationEvidence(['test']),
        ));
        $listener = new EventCollectorFixture();
        $dispatcher = new EventDispatcher(new EventCollectorProviderFixture($listener));
        $payload = new EventCredentialFixture('secret');
        $clock = $this->createStub(ClockInterface::class);
        $clock->method('now')->willReturn(new DateTimeImmutable('@1000'));

        $result = (new EventingAuthenticator($inner, $dispatcher, $clock))
            ->attempt($payload, new Context());

        self::assertSame($identity, $result->subject);
        self::assertCount(2, $listener->collected);
        self::assertInstanceOf(AuthenticationAttempted::class, $listener->collected[0]);
        self::assertSame(EventCredentialFixture::class, $listener->collected[0]->payloadType);
        self::assertArrayNotHasKey(
            'payload',
            get_object_vars($listener->collected[0]),
        );

        $succeeded = $listener->collected[1];
        self::assertInstanceOf(AuthenticationSucceeded::class, $succeeded);
        self::assertTrue($succeeded->subjectId->equals($identity->uuid));
        $succeededProperties = get_object_vars($succeeded);
        self::assertArrayNotHasKey('user', $succeededProperties);
        self::assertArrayNotHasKey('identity', $succeededProperties);
        self::assertStringNotContainsString(
            'secret',
            serialize($listener->collected),
        );
    }
    public function testOuterEventingReportsTheFinalGuardDenial(): void
    {
        $inner = $this->createStub(AuthenticatorInterface::class);
        $inner->method('attempt')->willReturn(new AuthenticationResult(
            new EventingIdentityFixture(),
            evidence: new AuthenticationEvidence(['password']),
        ));
        $guard = $this->createStub(AuthenticationGuardInterface::class);
        $guard->method('check')->willReturn(new DeniedReason('account_disabled'));
        $listener = new EventCollectorFixture();
        $authenticator = new EventingAuthenticator(
            new GuardedAuthenticator($inner, $guard),
            new EventDispatcher(new EventCollectorProviderFixture($listener)),
        );

        $result = $authenticator->attempt(new EventCredentialFixture('secret'), new Context());

        self::assertInstanceOf(DeniedReason::class, $result->subject);
        self::assertCount(2, $listener->collected);
        self::assertInstanceOf(AuthenticationAttempted::class, $listener->collected[0]);
        self::assertInstanceOf(AuthenticationDenied::class, $listener->collected[1]);
        self::assertSame('account_disabled', $listener->collected[1]->reason->code);
    }

    /** @param class-string<EventInterface> $publishedEvent */
    #[DataProvider('unavailableObservationTimestamps')]
    public function testAnUnavailableObservationTimestampPreservesTheAuthenticationResult(
        int $failedRead,
        AuthenticationResult $expected,
        string $publishedEvent,
    ): void {
        $inner = $this->createStub(AuthenticatorInterface::class);
        $inner->method('attempt')->willReturn($expected);
        $listener = new EventCollectorFixture();
        $clock = $this->createStub(ClockInterface::class);
        $clockReads = 0;
        $clock->method('now')->willReturnCallback(static function () use (&$clockReads, $failedRead): DateTimeImmutable {
            if (++$clockReads === $failedRead) {
                throw new \RuntimeException('Observation timestamp unavailable');
            }

            return new DateTimeImmutable('@1000');
        });
        $authenticator = new EventingAuthenticator(
            $inner,
            new EventDispatcher(new EventCollectorProviderFixture($listener)),
            $clock,
        );

        $result = $authenticator->attempt(new \stdClass(), new Context());

        self::assertSame($expected, $result);
        self::assertCount(1, $listener->collected);
        self::assertInstanceOf($publishedEvent, $listener->collected[0]);
    }

    /** @return iterable<string, array{int, AuthenticationResult, class-string<EventInterface>}> */
    public static function unavailableObservationTimestamps(): iterable
    {
        $success = new AuthenticationResult(
            new EventingIdentityFixture(),
            evidence: new AuthenticationEvidence(['test']),
        );

        yield 'attempted event' => [1, $success, AuthenticationSucceeded::class];
        yield 'succeeded event' => [2, $success, AuthenticationAttempted::class];
        yield 'denied event' => [2, new AuthenticationResult(new DeniedReason('test_denial')), AuthenticationAttempted::class];
    }

    public function testAnAuthenticatorFailureStillPropagates(): void
    {
        $failure = new \RuntimeException('Authentication service unavailable');
        $inner = $this->createStub(AuthenticatorInterface::class);
        $inner->method('attempt')->willThrowException($failure);
        $listener = new EventCollectorFixture();
        $clock = $this->createStub(ClockInterface::class);
        $clock->method('now')->willReturn(new DateTimeImmutable('@1000'));
        $authenticator = new EventingAuthenticator(
            $inner,
            new EventDispatcher(new EventCollectorProviderFixture($listener)),
            $clock,
        );

        try {
            $authenticator->attempt(new \stdClass(), new Context());
            self::fail('Expected the original authentication exception.');
        } catch (\RuntimeException $actual) {
            self::assertSame($failure, $actual);
        }

        self::assertCount(1, $listener->collected);
        self::assertInstanceOf(AuthenticationAttempted::class, $listener->collected[0]);
    }
}

final readonly class EventCredentialFixture
{
    public function __construct(
        #[\SensitiveParameter]
        public string $secret,
    ) {}
}

final class EventingIdentityFixture implements IdentityInterface
{
    public UuidInterface $uuid {
        get => Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
    }
}

final class EventCollectorFixture implements EventListenerInterface
{
    public array $events {
        get => [AuthenticationAttempted::class, AuthenticationSucceeded::class, AuthenticationDenied::class];
    }

    /** @var list<EventInterface> */
    public array $collected = [];

    #[\Override]
    public function handleEvent(EventInterface $event): void
    {
        $this->collected[] = $event;
    }
}

final readonly class EventCollectorProviderFixture implements EventListenerProviderInterface
{
    public function __construct(private EventListenerInterface $listener) {}

    #[\Override]
    public function provideFor(EventInterface $event): iterable
    {
        yield $this->listener;
    }
}
