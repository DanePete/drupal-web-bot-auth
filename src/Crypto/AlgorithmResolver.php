<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Crypto;

use Drupal\web_bot_auth\Verification\Reason;
use Drupal\web_bot_auth\Verification\VerificationFailure;

/**
 * Picks the verification algorithm (RFC 9421 section 3.2, step 6).
 *
 * The algorithm may be fixed by the key and stated by the "alg" signature
 * parameter; when both are present they must agree, and when neither
 * settles it (an RSA key with no "alg" anywhere) verification fails rather
 * than trying both.
 */
final class AlgorithmResolver {

  /**
   * Resolves the algorithm for a key and an optional "alg" parameter.
   *
   * @throws \Drupal\web_bot_auth\Verification\VerificationFailure
   */
  public static function resolve(?string $alg, Jwk $key): Algorithm {
    $candidates = $key->algorithms();
    if ($alg !== NULL) {
      $algorithm = self::named($alg);
      if (!in_array($algorithm, $candidates, TRUE)) {
        throw new VerificationFailure(Reason::AlgorithmMismatch);
      }
      return $algorithm;
    }
    if (count($candidates) !== 1) {
      throw new VerificationFailure(Reason::AlgorithmUndetermined);
    }
    return $candidates[0];
  }

  /**
   * Returns the algorithm an "alg" parameter names, if this site verifies it.
   *
   * Needs no key, so a signature that could never verify is refused before
   * its directory is fetched.
   *
   * @throws \Drupal\web_bot_auth\Verification\VerificationFailure
   *   When the algorithm is a shared-secret one or not supported.
   */
  public static function named(string $alg): Algorithm {
    return Algorithm::tryFrom($alg) ?? throw new VerificationFailure(str_starts_with($alg, 'hmac') ? Reason::SymmetricAlgorithm : Reason::UnsupportedAlgorithm);
  }

}
