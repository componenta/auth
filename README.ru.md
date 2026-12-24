# Componenta Auth

Контракты и координация аутентификации для приложений Componenta на PHP 8.4+,
не зависящие от протокола передачи данных.

Ядро `componenta/auth` координирует аутентификацию. Конкретные
способы входа, HTTP, authentication sessions и persistence вынесены в отдельные
пакеты.

## Что остаётся в core

`componenta/auth` содержит:

- `AuthenticatorInterface` / `Authenticator`;
- упорядоченную цепочку `AuthenticationStrategyInterface`;
- immutable `ContextInterface` для данных конкретной попытки/request;
- `AuthenticationResult`;
- `AuthenticationEvidence`;
- `AuthenticationGuardInterface`;
- `AuthenticationStateInterface`;
- `AuthenticationAdmission` для проверки допуска через `Componenta\Identity\IdentityProviderInterface` и `AuthenticationGuardInterface`;
- общие denial-типы и lifecycle events.

Core не зависит от PSR HTTP, Componenta DI, Cycle Database, password/JWT
библиотек и SDK провайдеров.

## Пакеты

Устанавливаются только нужные возможности:

- `componenta/auth-http` — PSR-7/15/17 transport и middleware.
- `componenta/auth-app` — invocation-only `#[CurrentUser]`.
- `componenta/auth-session` — модель и lifecycle authentication session.
- `componenta/auth-session-database` — persistence через Cycle Database.
- `componenta/auth-session-http` — browser session, pre-auth transport и CSRF, привязанный к generation сессии.
- `componenta/auth-session-app` — invocation-only `#[CurrentSession]`.

Password, OTP, remember-me, magic-link, password-reset, JWT, WebAuthn, TOTP и
recovery codes должны находиться в собственных capability-пакетах.

`componenta/session` не относится к authentication sessions и не является
зависимостью этой архитектуры.

## AuthenticationResult

Denial терминален по умолчанию. Мягкий отказ должен быть отмечен явно через
`continueOnFailure: true`.

Успешная аутентификация всегда обязана передавать явный evidence:

```php
return new AuthenticationResult(
    subject: $identity,
    evidence: new AuthenticationEvidence(
        methods: ['webauthn'],
        capabilities: ['user_verified', 'phishing_resistant'],
    ),
);
```

Уровень подтверждения определяется переданными признаками. Роль пользователя сама по себе его не задаёт.

Дополнительно result может содержать:

- один opaque `transportPayload`;
- один несекретный `AuthenticationStateInterface`, принадлежащий конкретному capability-пакету.

Универсального `artifacts[]`/result bag нет.

Для записи методов и признаков используйте `json_encode($evidence, JSON_THROW_ON_ERROR)`.
Метод `AuthenticationEvidence::fromJson($json)` читает в том числе коллекции
с ключами и сохраняет порядок первого появления значений. При ошибке синтаксиса
JSON возникает `JsonException`, при неверной структуре полей — `UnexpectedValueException`.
Конструктор проверяет формат и количество идентификаторов.

`AuthenticationEvidence::isValidIdentifier($value)` проверяет один идентификатор
метода или признака. Длина составляет от 1 до 128 байт. Первый символ — строчная
латинская буква или цифра. Далее также допустимы `.`, `_`, `:` и `-`.

## Context

`Context` остаётся небольшим immutable carrier для request/attempt-scoped
данных. Через него HTTP слой может передать PSR request или transport state.

Repositories, logger и другие сервисы передаются через конструктор strategy.
`Context` не является service locator.

## Guards

`AuthenticationGuardInterface` нужен для fail-closed проверок, общих для всех
способов входа: например, blocked/deleted identity.

Guard — не authorization policy. Roles/permissions остаются ответственностью
приложения.

## Authentication sessions

`componenta/auth-session` разделяет:

- публичный `AuthSession::$uuid`;
- секретный `SessionCredential`.

Credential содержит 32 случайных байта в unpadded base64url и никогда не
используется как management identifier.

Browser login начинается с отдельной короткоживущей pre-auth transaction.
Pre-auth credential и request token потребляются один раз и никогда не
превращаются в authenticated session.

Переход с Auth 3 описан в [руководстве по миграции](MIGRATION-v4.md).
Матрица зависимостей и выполненные проверки приведены в
[аудите от 27 ноября 2026 года](docs/AUTH-DEPENDENCY-AUDIT-2026-11-27.md).
