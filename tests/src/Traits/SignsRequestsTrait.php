<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Traits;

use Drupal\web_bot_auth\Crypto\Base64Url;
use Drupal\web_bot_auth\Crypto\Jwk;
use Drupal\web_bot_auth\HttpSignature\HttpRequestMessage;
use Drupal\web_bot_auth\HttpSignature\SignatureBaseBuilder;
use Drupal\web_bot_auth\HttpSignature\SignatureInput;
use Drupal\web_bot_auth\StructuredField\Parser;

/**
 * Signs requests the way a Web Bot Auth agent does, for tests.
 *
 * Keys are generated per test, never the published RFC test keys, so tests
 * exercise the default policy that rejects those.
 */
trait SignsRequestsTrait {

  /**
   * Generates an Ed25519 key pair.
   *
   * @return array{secret: string, public: string, jwk: array<string, string>, thumbprint: string}
   *   The secret key, public key, public JWK and its thumbprint.
   */
  protected function generateAgentKey(): array {
    $pair = sodium_crypto_sign_keypair();
    $public = sodium_crypto_sign_publickey($pair);
    $jwk = ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => Base64Url::encode($public)];
    $thumbprint = Jwk::computeThumbprint('OKP', ['crv' => 'Ed25519', 'x' => $jwk['x']]);
    return [
      'secret' => sodium_crypto_sign_secretkey($pair),
      'public' => $public,
      'jwk' => $jwk + ['kid' => $thumbprint, 'use' => 'sig'],
      'thumbprint' => $thumbprint,
    ];
  }

  /**
   * Returns the time signatures are created at.
   */
  protected function signingTime(): int {
    return time();
  }

  /**
   * Serializes a JWK Set.
   *
   * @param list<mixed> $keys
   *   The JWKs (anything, so tests can serve malformed entries).
   */
  protected function jwks(array $keys): string {
    return (string) json_encode(['keys' => $keys], JSON_UNESCAPED_SLASHES);
  }

  /**
   * Returns the headers of a request signed with an Ed25519 key.
   *
   * @param array{secret: string, thumbprint: string} $key
   *   A key from ::generateAgentKey().
   * @param string $agentUrl
   *   The Signature-Agent URL.
   * @param array<string, mixed> $options
   *   Optional overrides: authority, method, target, label, created,
   *   expires, nonce, alg, tag, components (component identifier strings),
   *   legacy (bool, send the old sf-string Signature-Agent), keyid, and
   *   headers (extra request headers).
   *
   * @return array<string, string>
   *   The Signature-Agent, Signature-Input and Signature headers, plus any
   *   extra headers.
   */
  protected function signedHeaders(array $key, string $agentUrl, array $options = []): array {
    $label = $options['label'] ?? 'sig1';
    $legacy = $options['legacy'] ?? FALSE;
    $created = $options['created'] ?? $this->signingTime();
    $components = $options['components'] ?? [
      '"@authority"',
      $legacy ? '"signature-agent"' : '"signature-agent";key="' . $label . '"',
    ];
    $parameters = ';created=' . $created
      . ';expires=' . ($options['expires'] ?? $created + 300)
      . ';keyid="' . ($options['keyid'] ?? $key['thumbprint']) . '"'
      . (isset($options['alg']) ? ';alg="' . $options['alg'] . '"' : '')
      . (isset($options['nonce']) ? ';nonce="' . $options['nonce'] . '"' : '')
      . (array_key_exists('tag', $options) ? ($options['tag'] === NULL ? '' : ';tag="' . $options['tag'] . '"') : ';tag="web-bot-auth"');
    $input = $label . '=(' . implode(' ', $components) . ')' . $parameters;

    $headers = ($options['headers'] ?? []) + [
      'Signature-Agent' => $legacy ? '"' . $agentUrl . '"' : $label . '="' . $agentUrl . '"',
    ];
    $message = new HttpRequestMessage(
      $options['method'] ?? 'GET',
      'https',
      $options['authority'] ?? 'example.test',
      $options['target'] ?? '/',
      $headers,
    );
    $signatureInput = SignatureInput::fromMember($label, Parser::parseDictionary($input)[$label]);
    $base = (new SignatureBaseBuilder())->build($signatureInput, $message);
    $secret = $key['secret'];
    assert($secret !== '');
    $signature = sodium_crypto_sign_detached($base, $secret);

    return [
      'Signature-Input' => $input,
      'Signature' => $label . '=:' . base64_encode($signature) . ':',
    ] + $headers;
  }

}
