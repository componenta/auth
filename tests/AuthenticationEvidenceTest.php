<?php

declare(strict_types=1);

namespace Componenta\Auth\Tests;

use Componenta\Auth\AuthenticationEvidence;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AuthenticationEvidenceTest extends TestCase
{
    public function testReadsPreviouslyStoredEvidenceAndWritesTheCanonicalJson(): void
    {
        $evidence = AuthenticationEvidence::fromJson(
            '{"methods":{"1":"otp.email","4":"password","7":"otp.email"},"capabilities":["possession"],"extra":1}',
        );

        self::assertSame(['otp.email', 'password'], $evidence->methods);
        self::assertSame(['possession'], $evidence->capabilities);
        self::assertSame(
            '{"methods":["otp.email","password"],"capabilities":["possession"]}',
            json_encode($evidence, JSON_THROW_ON_ERROR),
        );
    }

    /** @return iterable<string, array{string}> */
    public static function invalidStoredEvidence(): iterable
    {
        yield 'null is not stored evidence' => ['null'];
        yield 'missing methods' => ['{"capabilities":[]}'];
        yield 'empty methods' => ['{"methods":[],"capabilities":[]}'];
        yield 'missing capabilities' => ['{"methods":["password"]}'];
        yield 'scalar capabilities' => ['{"methods":["password"],"capabilities":"knowledge"}'];
        yield 'mixed methods' => ['{"methods":["password",false],"capabilities":[]}'];
        yield 'mixed capabilities' => ['{"methods":["otp"],"capabilities":["possession",1]}'];
    }

    #[DataProvider('invalidStoredEvidence')]
    public function testRejectsInvalidStoredEvidenceWithoutDroppingValues(string $json): void
    {
        $this->expectException(\UnexpectedValueException::class);
        $this->expectExceptionMessage('Persisted authentication evidence is invalid.');

        AuthenticationEvidence::fromJson($json);
    }

    public function testMalformedJsonKeepsItsJsonException(): void
    {
        $this->expectException(\JsonException::class);

        AuthenticationEvidence::fromJson('{"methods":');
    }

    public function testStoredIdentifiersKeepTheirDomainValidationError(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Authentication evidence method identifier "bad name" is invalid.');

        AuthenticationEvidence::fromJson('{"methods":["bad name"],"capabilities":[]}');
    }

    public function testKeepsBoundedUniqueMethodsAndCapabilities(): void
    {
        $evidence = new AuthenticationEvidence(
            methods: ['otp.email', 'otp.email'],
            capabilities: ['possession', 'phishing_resistant', 'possession'],
        );

        self::assertSame(['otp.email'], $evidence->methods);
        self::assertSame(
            ['possession', 'phishing_resistant'],
            $evidence->capabilities,
        );
        self::assertTrue($evidence->hasMethod('otp.email'));
        self::assertTrue($evidence->hasCapability('phishing_resistant'));
        self::assertFalse($evidence->hasCapability('user_verified'));
    }

    public function testMergeCombinesEvidenceWithoutChangingInputs(): void
    {
        $initial = new AuthenticationEvidence(['password'], ['knowledge']);
        $proof = new AuthenticationEvidence(
            ['webauthn', 'password'],
            ['possession', 'knowledge'],
        );

        $combined = $initial->merge($proof);

        self::assertSame(['password', 'webauthn'], $combined->methods);
        self::assertSame(['knowledge', 'possession'], $combined->capabilities);
        self::assertSame(['password'], $initial->methods);
        self::assertSame(['knowledge'], $initial->capabilities);
        self::assertSame(['webauthn', 'password'], $proof->methods);
    }

    public function testRepeatedProofAtTheEvidenceLimitDoesNotOverflow(): void
    {
        $methods = array_map(static fn(int $i): string => 'method.' . $i, range(1, 16));
        $evidence = new AuthenticationEvidence($methods, ['possession']);

        $combined = $evidence->merge($evidence);

        self::assertSame($methods, $combined->methods);
        self::assertSame(['possession'], $combined->capabilities);
    }

    public function testMergeRejectsTooManyDistinctMethods(): void
    {
        $methods = array_map(static fn(int $i): string => 'method.' . $i, range(1, 16));
        $evidence = new AuthenticationEvidence($methods);

        $this->expectException(\InvalidArgumentException::class);

        $evidence->merge(new AuthenticationEvidence(['extra']));
    }

    public function testMergeRejectsTooManyDistinctCapabilities(): void
    {
        $capabilities = array_map(static fn(int $i): string => 'capability.' . $i, range(1, 16));
        $evidence = new AuthenticationEvidence(['password'], $capabilities);

        $this->expectException(\InvalidArgumentException::class);

        $evidence->merge(new AuthenticationEvidence(['password'], ['extra']));
    }

    public function testRequiresAtLeastOneMethod(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new AuthenticationEvidence([]);
    }

    public function testRejectsUnsafeIdentifiers(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new AuthenticationEvidence(['otp email']);
    }

    public function testUnknownEvidenceIsExplicit(): void
    {
        $evidence = AuthenticationEvidence::unknown();

        self::assertSame(['unknown'], $evidence->methods);
        self::assertSame([], $evidence->capabilities);
    }
    public function testMethodIdentifierAccepts128BytesAndRejects129(): void
    {
        $identifier = str_repeat('a', 128);
        self::assertSame([$identifier], (new AuthenticationEvidence([$identifier]))->methods);
        $this->expectException(\InvalidArgumentException::class);

        new AuthenticationEvidence([$identifier . 'a']);
    }

    public function testCapabilityIdentifierAccepts128BytesAndRejects129(): void
    {
        $identifier = str_repeat('a', 128);
        self::assertSame([$identifier], (new AuthenticationEvidence(['password'], [$identifier]))->capabilities);
        $this->expectException(\InvalidArgumentException::class);

        new AuthenticationEvidence(['password'], [$identifier . 'a']);
    }

}
