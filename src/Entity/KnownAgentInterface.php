<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Entity;

use Drupal\Core\Config\Entity\ConfigEntityInterface;

/**
 * An agent the site knows by its Web Bot Auth identifier.
 */
interface KnownAgentInterface extends ConfigEntityInterface {

  /**
   * Signatures from this agent are verified (and fetched in allow-list mode).
   */
  public const TRUST_ALLOW = 'allow';

  /**
   * This agent's directory is never fetched; its requests are refused.
   */
  public const TRUST_DENY = 'deny';

  /**
   * Returns the normalized agent identifier (its key directory URL).
   */
  public function getIdentifier(): string;

  /**
   * Returns TRUST_ALLOW or TRUST_DENY.
   */
  public function getTrust(): string;

  /**
   * Returns the User-Agent substrings this agent is known to send.
   *
   * @return list<string>
   *   Case-insensitive substrings.
   */
  public function getUserAgentPatterns(): array;

  /**
   * Whether this agent's verified requests bypass the configured flood events.
   */
  public function isFloodExempt(): bool;

  /**
   * Returns the administrative description.
   */
  public function getDescription(): string;

}
