<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Configuration;

use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\ProfileViolationException;
use Sritterkh\OAuth\Extension\ExtensionRegistry;
use Sritterkh\OAuth\Profile\ProfileRegistry;
use Sritterkh\OpenIdConnect\OpenIdConnectExtension;

/**
 * The configuration of an OpenID Connect relying party: an OAuth client configuration with the OpenID Connect
 * extension enabled.
 */
final class RelyingPartyConfiguration
{
    private const OPTION_KEYS = ['trusted_audiences', 'require_auth_time', 'default_max_age', 'id_token_signing_algorithm', 'id_token_decryption', 'offline_access_requires_consent', 'fetch_userinfo', 'post_logout_redirect_uris', 'access_token_claims'];

    private function __construct(
        public readonly ClientConfiguration $client,
        public readonly OpenIdConnectExtension $extension,
    ) {}

    public static function builder(string $name): RelyingPartyConfigurationBuilder
    {
        return new RelyingPartyConfigurationBuilder($name);
    }

    /**
     * Wraps a client configuration that has the OpenID Connect extension enabled.
     *
     * @throws ConfigurationException
     */
    public static function fromClientConfiguration(ClientConfiguration $client): self
    {
        $extension = $client->extension(OpenIdConnectExtension::KEY);
        if (!$extension instanceof OpenIdConnectExtension) {
            throw ConfigurationException::invalid(\sprintf('The client "%s" does not have the OpenID Connect extension enabled.', $client->name));
        }

        return new self($client, $extension);
    }

    /**
     * Same schema as {@see ClientConfiguration::fromArray()}, plus an optional "openid_connect" object:
     * trusted_audiences, require_auth_time, default_max_age, id_token_signing_algorithm, id_token_decryption
     * ({key, key_passphrase, algorithms, content_algorithms}), offline_access_requires_consent, fetch_userinfo,
     * post_logout_redirect_uris, access_token_claims.
     * "discovery" defaults to "openid" and "openid" is added to the scopes.
     *
     * @param array<string, mixed> $config
     *
     * @throws ConfigurationException
     * @throws ProfileViolationException
     */
    public static function fromArray(string $name, array $config, ?ProfileRegistry $profiles = null, ?ExtensionRegistry $extensions = null): self
    {
        $options = $config['openid_connect'] ?? [];
        if (!\is_array($options) || ($options !== [] && array_is_list($options))) {
            throw ConfigurationException::invalid(\sprintf('"openid_connect" of the client "%s" must be an object.', $name));
        }
        /** @var array<string, mixed> $options */
        unset($config['openid_connect']);

        $config['discovery'] ??= 'openid';
        $scopes = $config['scopes'] ?? [];
        $scopes = \is_string($scopes) ? array_values(array_filter(explode(' ', $scopes), static fn(string $scope): bool => $scope !== '')) : $scopes;
        if (\is_array($scopes) && !\in_array('openid', $scopes, true)) {
            array_unshift($scopes, 'openid');
        }
        $config['scopes'] = $scopes;

        $extensions ??= new ExtensionRegistry();
        $extensions->register(OpenIdConnectExtension::KEY, static fn(): OpenIdConnectExtension => new OpenIdConnectExtension(self::options($options, $name)));
        $configuredExtensions = $config['extensions'] ?? [];
        $config['extensions'] = (\is_array($configuredExtensions) ? $configuredExtensions : []) + [OpenIdConnectExtension::KEY => true];

        return self::fromClientConfiguration(ClientConfiguration::fromArray($name, $config, $profiles, $extensions));
    }

    /**
     * @param array<string, mixed> $options
     */
    private static function options(array $options, string $name): OpenIdConnectOptions
    {
        $unknown = array_diff(array_keys($options), self::OPTION_KEYS);
        if ($unknown !== []) {
            throw ConfigurationException::invalid(\sprintf('The OpenID Connect options of the client "%s" contain unknown keys: %s.', $name, implode(', ', $unknown)));
        }

        $trusted = $options['trusted_audiences'] ?? [];
        if (!\is_array($trusted) || !array_is_list($trusted) || array_filter($trusted, is_string(...)) !== $trusted) {
            throw ConfigurationException::invalid('"openid_connect.trusted_audiences" must be a list of strings.');
        }
        $postLogout = $options['post_logout_redirect_uris'] ?? [];
        if (!\is_array($postLogout) || !array_is_list($postLogout) || array_filter($postLogout, is_string(...)) !== $postLogout) {
            throw ConfigurationException::invalid('"openid_connect.post_logout_redirect_uris" must be a list of URIs.');
        }
        $maxAge = $options['default_max_age'] ?? null;
        if ($maxAge !== null && (!\is_int($maxAge) || $maxAge < 0)) {
            throw ConfigurationException::invalid('"openid_connect.default_max_age" must be a non-negative integer.');
        }
        $algorithmName = $options['id_token_signing_algorithm'] ?? null;
        $algorithm = $algorithmName === null ? null : (\is_string($algorithmName) ? SignatureAlgorithm::tryFrom($algorithmName) : null)
            ?? throw ConfigurationException::invalid('"openid_connect.id_token_signing_algorithm" is not a supported algorithm.');

        return new OpenIdConnectOptions(
            $trusted,
            self::flag($options, 'require_auth_time', false),
            $maxAge,
            $algorithm,
            isset($options['id_token_decryption']) ? self::decryption($options['id_token_decryption']) : null,
            self::flag($options, 'offline_access_requires_consent', true),
            self::flag($options, 'fetch_userinfo', true),
            $postLogout,
            self::flag($options, 'access_token_claims', false),
        );
    }

    private static function decryption(mixed $config): IdTokenDecryption
    {
        if (!\is_array($config) || !\is_string($config['key'] ?? null)) {
            throw ConfigurationException::invalid('"openid_connect.id_token_decryption" must be an object with a "key".');
        }
        $key = KeyReference::fromString($config['key']);
        if (\is_string($config['key_passphrase'] ?? null)) {
            $key = $key->withPassphrase(SecretReference::fromString($config['key_passphrase']));
        }

        $algorithms = self::enumList($config['algorithms'] ?? null, KeyEncryptionAlgorithm::tryFrom(...), 'algorithms');
        $contentAlgorithms = self::enumList($config['content_algorithms'] ?? null, ContentEncryptionAlgorithm::tryFrom(...), 'content_algorithms');

        return match (true) {
            $algorithms === null && $contentAlgorithms === null => new IdTokenDecryption($key),
            $algorithms === null => new IdTokenDecryption($key, contentAlgorithms: $contentAlgorithms),
            $contentAlgorithms === null => new IdTokenDecryption($key, $algorithms),
            default => new IdTokenDecryption($key, $algorithms, $contentAlgorithms),
        };
    }

    /**
     * @template T of object
     *
     * @param callable(string): (T|null) $from
     *
     * @return non-empty-list<T>|null
     */
    private static function enumList(mixed $values, callable $from, string $key): ?array
    {
        if ($values === null) {
            return null;
        }
        if (!\is_array($values) || $values === []) {
            throw ConfigurationException::invalid(\sprintf('"openid_connect.id_token_decryption.%s" must be a non-empty list.', $key));
        }

        $result = [];
        foreach ($values as $value) {
            $result[] = (\is_string($value) ? $from($value) : null)
                ?? throw ConfigurationException::invalid(\sprintf('"openid_connect.id_token_decryption.%s" contains an unsupported algorithm.', $key));
        }

        return $result;
    }

    /**
     * @param array<string, mixed> $options
     */
    private static function flag(array $options, string $key, bool $default): bool
    {
        $value = $options[$key] ?? $default;

        return \is_bool($value) ? $value : throw ConfigurationException::invalid(\sprintf('"openid_connect.%s" must be a boolean.', $key));
    }
}
