<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

use Drupal\web_bot_auth\Crypto\AlgorithmResolver;
use Drupal\web_bot_auth\Crypto\SignatureVerifier;
use Drupal\web_bot_auth\HttpSignature\ComponentException;
use Drupal\web_bot_auth\HttpSignature\ComponentIdentifier;
use Drupal\web_bot_auth\HttpSignature\ContentDigest;
use Drupal\web_bot_auth\HttpSignature\HttpRequestMessage;
use Drupal\web_bot_auth\HttpSignature\HttpResponseMessage;
use Drupal\web_bot_auth\HttpSignature\MalformedSignatureException;
use Drupal\web_bot_auth\HttpSignature\SignatureBaseBuilder;
use Drupal\web_bot_auth\HttpSignature\SignatureInput;
use Drupal\web_bot_auth\StructuredField\ByteSequence;
use Drupal\web_bot_auth\StructuredField\Item;
use Drupal\web_bot_auth\StructuredField\ParseException;
use Drupal\web_bot_auth\StructuredField\Parser;
use Drupal\web_bot_auth\Verification\VerificationFailure;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * Checks directory response signatures (draft appendix B.1).
 *
 * A valid proof shows the key holders served this key set under this
 * authority, which is what binds a well-known identifier to its domain. A
 * missing or invalid proof never removes a key: the draft lets a verifier use
 * keys it resolved itself either way.
 */
final class DirectoryProofVerifier {

  /**
   * The tag directory response signatures carry.
   */
  public const TAG = 'http-message-signatures-directory';

  /**
   * At most this many response signatures are examined.
   */
  private const MAX_SIGNATURES = 32;

  /**
   * Largest Signature or Signature-Input header examined, in bytes.
   */
  private const MAX_HEADER_BYTES = 16384;

  public function __construct(
    private readonly SignatureBaseBuilder $baseBuilder,
    private readonly SignatureVerifier $verifier,
  ) {}

  /**
   * Returns, per key thumbprint, when its valid proof expires.
   *
   * @param \Psr\Http\Message\ResponseInterface $response
   *   The directory response.
   * @param \Psr\Http\Message\RequestInterface $request
   *   The request that fetched it, for the "@authority";req component.
   * @param string $body
   *   The exact response bytes.
   * @param array<string, \Drupal\web_bot_auth\Crypto\Jwk> $keys
   *   The directory's keys, keyed by thumbprint.
   * @param int $now
   *   The current time.
   * @param int $skew
   *   Allowed clock skew in seconds.
   *
   * @return array<string, int>
   *   Proof expiry times keyed by thumbprint.
   */
  public function verify(ResponseInterface $response, RequestInterface $request, string $body, array $keys, int $now, int $skew): array {
    $inputHeader = $response->getHeaderLine('Signature-Input');
    $signatureHeader = $response->getHeaderLine('Signature');
    if ($inputHeader === '' || $signatureHeader === '' || strlen($inputHeader) > self::MAX_HEADER_BYTES || strlen($signatureHeader) > self::MAX_HEADER_BYTES) {
      return [];
    }
    if (!ContentDigest::matches($response->getHeaderLine('Content-Digest'), $body)) {
      return [];
    }
    try {
      $inputs = Parser::parseDictionary($inputHeader);
      $signatures = Parser::parseDictionary($signatureHeader);
    }
    catch (ParseException) {
      return [];
    }

    $message = HttpResponseMessage::fromPsr7($response, HttpRequestMessage::fromPsr7($request));
    $authority = new ComponentIdentifier('@authority', ['req' => TRUE]);
    $digest = new ComponentIdentifier('content-digest');
    $proofs = [];
    foreach (array_slice($inputs, 0, self::MAX_SIGNATURES, TRUE) as $label => $member) {
      $signature = $signatures[$label] ?? NULL;
      if (!$signature instanceof Item || !$signature->value instanceof ByteSequence) {
        continue;
      }
      try {
        $input = SignatureInput::fromMember((string) $label, $member);
        if ($input->stringParameter('tag') !== self::TAG || !$input->covers($authority) || !$input->covers($digest)) {
          continue;
        }
        $created = $input->integerParameter('created');
        $expires = $input->integerParameter('expires');
        $keyId = $input->stringParameter('keyid');
        // A future-dated proof would outrank every later fetch (B.1).
        if ($created === NULL || $expires === NULL || $keyId === NULL || $created > $now + $skew || $expires < $now - $skew) {
          continue;
        }
        $key = $keys[$keyId] ?? NULL;
        if ($key === NULL) {
          continue;
        }
        $algorithm = AlgorithmResolver::resolve($input->stringParameter('alg'), $key);
        if ($this->verifier->verify($algorithm, $key, $this->baseBuilder->build($input, $message), $signature->value->bytes)) {
          $proofs[$keyId] = max($proofs[$keyId] ?? 0, $expires);
        }
      }
      catch (MalformedSignatureException | ComponentException | VerificationFailure) {
        continue;
      }
    }
    return $proofs;
  }

}
