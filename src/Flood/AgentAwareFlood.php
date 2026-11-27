<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Flood;

use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Flood\FloodInterface;
use Drupal\Core\Flood\PrefixFloodInterface;
use Drupal\web_bot_auth\Verification\AgentRegistry;
use Drupal\web_bot_auth\VerifierSettings;

/**
 * Lets verified agents past selected flood events.
 *
 * Only the flood event names an administrator lists are affected, and only
 * for requests verified as a known agent marked "exempt". Everything else,
 * including every core login and contact limit unless listed, behaves
 * exactly as before. Events are still registered, so removing an exemption
 * takes effect on accurate counts.
 */
final class AgentAwareFlood implements FloodInterface, PrefixFloodInterface {

  /**
   * Constructs the decorator.
   *
   * @param \Drupal\Core\Flood\FloodInterface $inner
   *   The decorated flood service.
   * @param \Drupal\Core\Config\ConfigFactoryInterface $configFactory
   *   The configuration factory.
   * @param \Closure $agentContext
   *   Returns the agent context; a closure so that flood checks elsewhere
   *   never construct the verifier.
   * @param \Drupal\web_bot_auth\Verification\AgentRegistry $agentRegistry
   *   The known agents.
   */
  public function __construct(
    private readonly FloodInterface $inner,
    private readonly ConfigFactoryInterface $configFactory,
    private readonly \Closure $agentContext,
    private readonly AgentRegistry $agentRegistry,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function register($name, $window = 3600, $identifier = NULL): void {
    $this->inner->register($name, $window, $identifier);
  }

  /**
   * {@inheritdoc}
   */
  public function clear($name, $identifier = NULL): void {
    $this->inner->clear($name, $identifier);
  }

  /**
   * {@inheritdoc}
   */
  public function clearByPrefix(string $name, string $prefix): void {
    if ($this->inner instanceof PrefixFloodInterface) {
      $this->inner->clearByPrefix($name, $prefix);
    }
  }

  /**
   * {@inheritdoc}
   */
  public function isAllowed($name, $threshold, $window = 3600, $identifier = NULL): bool {
    if ($this->isExempt((string) $name)) {
      return TRUE;
    }
    return $this->inner->isAllowed($name, $threshold, $window, $identifier);
  }

  /**
   * {@inheritdoc}
   */
  public function garbageCollection(): void {
    $this->inner->garbageCollection();
  }

  /**
   * Whether the current request is exempt from a flood event.
   */
  private function isExempt(string $name): bool {
    $settings = VerifierSettings::fromConfig($this->configFactory->get('web_bot_auth.settings'));
    if (!in_array($name, $settings->floodExemptEvents, TRUE)) {
      return FALSE;
    }
    /** @var \Drupal\web_bot_auth\AgentContextInterface $context */
    $context = ($this->agentContext)();
    foreach ($context->getVerification()->verifiedKnownAgents() as $id) {
      if ($this->agentRegistry->load($id)?->isFloodExempt()) {
        return TRUE;
      }
    }
    return FALSE;
  }

}
