<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Verification;

use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\web_bot_auth\Entity\KnownAgentInterface;

/**
 * Looks up configured known agents by identifier.
 *
 * Only consulted for signed requests; unsigned requests never load agents.
 */
class AgentRegistry {

  /**
   * Enabled agents keyed by identifier, loaded once per request.
   *
   * @var array<string, \Drupal\web_bot_auth\Entity\KnownAgentInterface>|null
   */
  protected ?array $byIdentifier = NULL;

  public function __construct(
    protected readonly EntityTypeManagerInterface $entityTypeManager,
  ) {}

  /**
   * Returns the enabled known agent with this identifier, if any.
   */
  public function findByIdentifier(string $identifier): ?KnownAgentInterface {
    if ($this->byIdentifier === NULL) {
      $this->byIdentifier = [];
      /** @var \Drupal\web_bot_auth\Entity\KnownAgentInterface $agent */
      foreach ($this->entityTypeManager->getStorage('web_bot_auth_agent')->loadByProperties(['status' => TRUE]) as $agent) {
        // The form keeps identifiers unique, but an import or code need not:
        // of duplicates, a denial wins, whatever order they load in.
        $existing = $this->byIdentifier[$agent->getIdentifier()] ?? NULL;
        if ($existing === NULL || $agent->getTrust() === KnownAgentInterface::TRUST_DENY) {
          $this->byIdentifier[$agent->getIdentifier()] = $agent;
        }
      }
    }
    return $this->byIdentifier[$identifier] ?? NULL;
  }

  /**
   * Returns an enabled known agent by ID, if any.
   */
  public function load(string $id): ?KnownAgentInterface {
    $agent = $this->entityTypeManager->getStorage('web_bot_auth_agent')->load($id);
    return $agent instanceof KnownAgentInterface && $agent->status() ? $agent : NULL;
  }

  /**
   * Forgets the per-request lookup table.
   */
  public function reset(): void {
    $this->byIdentifier = NULL;
  }

}
