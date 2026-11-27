<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Verification;

use Drupal\web_bot_auth\Crypto\Algorithm;

/**
 * What the verifier concluded about one labeled signature.
 */
final class SignatureResult {

  /**
   * Constructs a result.
   *
   * @param string $label
   *   The signature label.
   * @param \Drupal\web_bot_auth\Verification\Reason $reason
   *   Why it verified or not.
   * @param string|null $agent
   *   The agent identifier, set only when verified. Draft section 4.1: an
   *   unresolved Signature-Agent is a claim, so policy may only ever use
   *   this value.
   * @param string|null $claimedAgent
   *   The identifier the request asserted, verified or not. For diagnostics
   *   only; never base a decision on it.
   * @param string|null $keyId
   *   The key thumbprint named by the signature.
   * @param \Drupal\web_bot_auth\Crypto\Algorithm|null $algorithm
   *   The algorithm used, when verified.
   * @param int|null $created
   *   The "created" parameter.
   * @param int|null $expires
   *   The "expires" parameter.
   * @param bool $domainBound
   *   Whether the key came from a well-known directory with a valid response
   *   proof, binding it to that domain (draft appendix B).
   * @param string|null $knownAgentId
   *   The configured known agent the identifier matches, if any.
   * @param string $detail
   *   A short technical explanation, safe to log.
   */
  public function __construct(
    public readonly string $label,
    public readonly Reason $reason,
    public readonly ?string $agent = NULL,
    public readonly ?string $claimedAgent = NULL,
    public readonly ?string $keyId = NULL,
    public readonly ?Algorithm $algorithm = NULL,
    public readonly ?int $created = NULL,
    public readonly ?int $expires = NULL,
    public readonly bool $domainBound = FALSE,
    public readonly ?string $knownAgentId = NULL,
    public readonly string $detail = '',
  ) {}

  /**
   * Returns the outcome.
   */
  public function outcome(): Outcome {
    return $this->reason->outcome();
  }

  /**
   * Whether the signature verified.
   */
  public function isVerified(): bool {
    return $this->reason === Reason::Verified && $this->agent !== NULL;
  }

}
