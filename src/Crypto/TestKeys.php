<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Crypto;

/**
 * Keys whose private halves are published in RFCs.
 *
 * Anyone can sign with them, so a directory that serves one proves nothing.
 * Draft section 6.8: test keys must not be used in production and verifiers
 * should reject them.
 */
final class TestKeys {

  /**
   * RFC 7638 SHA-256 thumbprints of published test keys.
   */
  public const THUMBPRINTS = [
    // RFC 9421 appendix B.1.1, test-key-rsa.
    'BHj8s0GPnMEQtkaULIM-PLgEhLBbuGUQ1vMxmBWZzEo',
    // RFC 9421 appendix B.1.2, test-key-rsa-pss.
    'oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA',
    // RFC 9421 appendix B.1.3, test-key-ecc-p256.
    'ydQXMtvbsOsZyFir-Y7A8t7fKEM1gbKPvyFkdpu4fvI',
    // RFC 9421 appendix B.1.4, test-key-ed25519; also the Web Bot Auth
    // draft's examples and its public demonstration server.
    'poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U',
    // RFC 8037 appendix A.1 Ed25519 example key.
    'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k',
  ];

  /**
   * Whether a thumbprint belongs to a published test key.
   */
  public static function isTestKey(string $thumbprint): bool {
    return in_array($thumbprint, self::THUMBPRINTS, TRUE);
  }

}
