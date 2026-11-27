<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Crypto;

/**
 * HTTP signature algorithms this verifier accepts (RFC 9421 section 3.3).
 *
 * "hmac-sha256" is deliberately absent: the Web Bot Auth protocol forbids
 * shared secrets (draft-ietf-webbotauth-httpsig-protocol-01 section 6.4).
 */
enum Algorithm: string {

  case Ed25519 = 'ed25519';
  case RsaPssSha512 = 'rsa-pss-sha512';
  case RsaV15Sha256 = 'rsa-v1_5-sha256';
  case EcdsaP256Sha256 = 'ecdsa-p256-sha256';
  case EcdsaP384Sha384 = 'ecdsa-p384-sha384';

  /**
   * Maps a JWK "alg" (a JOSE algorithm name) to an HTTP signature algorithm.
   *
   * The two registries use different names for the same primitives; the
   * draft keeps them separate, so the mapping is explicit here.
   */
  public static function fromJose(string $alg): ?self {
    return match ($alg) {
      'EdDSA', 'Ed25519' => self::Ed25519,
      'PS512' => self::RsaPssSha512,
      'RS256' => self::RsaV15Sha256,
      'ES256' => self::EcdsaP256Sha256,
      'ES384' => self::EcdsaP384Sha384,
      default => NULL,
    };
  }

}
