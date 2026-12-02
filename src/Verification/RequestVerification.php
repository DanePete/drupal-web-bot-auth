<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Verification;

/**
 * Everything the verifier concluded about one request.
 *
 * A request may carry several Web Bot Auth signatures (draft section
 * 5.2.2), each verified independently, so a request can be verified as more
 * than one agent at once.
 */
final class RequestVerification {

  /**
   * Constructs a request verification.
   *
   * @param list<\Drupal\web_bot_auth\Verification\SignatureResult> $signatures
   *   One result per Web Bot Auth signature, in header order.
   * @param \Drupal\web_bot_auth\Verification\Reason|null $failure
   *   A failure affecting the request as a whole, such as unparsable
   *   headers, in which case no signature was examined.
   * @param string|null $impostorOf
   *   The known agent whose User-Agent the request uses without being
   *   verified as that agent, if any.
   */
  public function __construct(
    public readonly array $signatures = [],
    public readonly ?Reason $failure = NULL,
    public readonly ?string $impostorOf = NULL,
  ) {}

  /**
   * A request that carried no Web Bot Auth signature.
   */
  public static function unsigned(): self {
    return new self();
  }

  /**
   * Returns a copy flagged as impersonating a known agent.
   */
  public function withImpostor(string $knownAgentId): self {
    return new self($this->signatures, $this->failure, $knownAgentId);
  }

  /**
   * Returns the overall outcome: verified if any signature verified.
   */
  public function outcome(): Outcome {
    if ($this->failure !== NULL) {
      return $this->failure->outcome();
    }
    $outcomes = array_map(static fn (SignatureResult $result): Outcome => $result->outcome(), $this->signatures);
    foreach ([Outcome::Verified, Outcome::Invalid, Outcome::Unverified] as $outcome) {
      if (in_array($outcome, $outcomes, TRUE)) {
        return $outcome;
      }
    }
    return Outcome::None;
  }

  /**
   * Returns the reason that best summarizes the request.
   */
  public function reason(): Reason {
    return $this->failure ?? $this->primary()->reason ?? Reason::Unsigned;
  }

  /**
   * Returns the most significant signature result, if any.
   *
   * A verified signature for a known agent first, then any verified one,
   * then the first failure of the kind that decides the outcome, so that an
   * outcome is never reported with another signature's reason.
   */
  public function primary(): ?SignatureResult {
    $verified = array_values(array_filter($this->signatures, static fn (SignatureResult $result): bool => $result->isVerified()));
    foreach ($verified as $result) {
      if ($result->knownAgentId !== NULL) {
        return $result;
      }
    }
    if ($verified !== []) {
      return $verified[0];
    }
    $outcome = $this->outcome();
    foreach ($this->signatures as $result) {
      if ($result->outcome() === $outcome) {
        return $result;
      }
    }
    return $this->signatures[0] ?? NULL;
  }

  /**
   * Whether at least one signature verified.
   */
  public function isVerified(): bool {
    return $this->outcome() === Outcome::Verified;
  }

  /**
   * Whether the request carried a Web Bot Auth signature at all.
   */
  public function isSigned(): bool {
    return $this->failure !== NULL || $this->signatures !== [];
  }

  /**
   * Returns the verified agent identifiers, without duplicates.
   *
   * @return list<string>
   *   The identifiers, in header order.
   */
  public function verifiedAgents(): array {
    $agents = [];
    foreach ($this->signatures as $result) {
      if ($result->isVerified() && !in_array($result->agent, $agents, TRUE)) {
        $agents[] = (string) $result->agent;
      }
    }
    return $agents;
  }

  /**
   * Returns the known agent IDs the request verified as.
   *
   * @return list<string>
   *   The configuration entity IDs.
   */
  public function verifiedKnownAgents(): array {
    $ids = [];
    foreach ($this->signatures as $result) {
      if ($result->isVerified() && $result->knownAgentId !== NULL && !in_array($result->knownAgentId, $ids, TRUE)) {
        $ids[] = $result->knownAgentId;
      }
    }
    return $ids;
  }

  /**
   * Whether the request verified as a given agent identifier.
   */
  public function isVerifiedAs(string $identifier): bool {
    return in_array($identifier, $this->verifiedAgents(), TRUE);
  }

  /**
   * Whether a signature claiming an agent could not be checked yet.
   *
   * TRUE when a signature names this agent's directory and failed only
   * because the directory could not be had (an outage, a fetch limit, a
   * fetch already under way): such a signature may well be genuine.
   *
   * The directory itself, that is: the identifier's own URL. The same URL
   * with a query added is the same identifier (draft section 5.5) but another
   * URL to fetch, chosen by whoever sent the request, who can choose one
   * that fails. That says nothing about the agent's directory.
   */
  public function awaitsDiscoveryOf(string $identifier): bool {
    foreach ($this->signatures as $result) {
      if ($result->claimedAgent === $identifier && $result->directoryUrl === $identifier && $result->reason->isDiscoveryFailure()) {
        return TRUE;
      }
    }
    return FALSE;
  }

  /**
   * Whether any verified signature is bound to its domain (appendix B).
   */
  public function isDomainBound(): bool {
    foreach ($this->signatures as $result) {
      if ($result->isVerified() && $result->domainBound) {
        return TRUE;
      }
    }
    return FALSE;
  }

}
