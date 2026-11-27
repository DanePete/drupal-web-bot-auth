<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Entity;

use Drupal\Core\Config\Entity\ConfigEntityBase;
use Drupal\Core\Entity\Attribute\ConfigEntityType;
use Drupal\Core\Entity\EntityDeleteForm;
use Drupal\Core\Entity\EntityStorageInterface;
use Drupal\Core\Entity\Routing\AdminHtmlRouteProvider;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\web_bot_auth\Directory\DiscoveryTarget;
use Drupal\web_bot_auth\Form\KnownAgentForm;
use Drupal\web_bot_auth\KnownAgentListBuilder;

/**
 * Defines the known agent configuration entity.
 */
#[ConfigEntityType(
  id: 'web_bot_auth_agent',
  label: new TranslatableMarkup('Known agent'),
  label_collection: new TranslatableMarkup('Known agents'),
  label_singular: new TranslatableMarkup('known agent'),
  label_plural: new TranslatableMarkup('known agents'),
  config_prefix: 'agent',
  entity_keys: [
    'id' => 'id',
    'label' => 'label',
    'status' => 'status',
  ],
  handlers: [
    'list_builder' => KnownAgentListBuilder::class,
    'form' => [
      'add' => KnownAgentForm::class,
      'edit' => KnownAgentForm::class,
      'delete' => EntityDeleteForm::class,
    ],
    'route_provider' => [
      'html' => AdminHtmlRouteProvider::class,
    ],
  ],
  links: [
    'collection' => '/admin/config/services/web-bot-auth/agents',
    'add-form' => '/admin/config/services/web-bot-auth/agents/add',
    'edit-form' => '/admin/config/services/web-bot-auth/agents/{web_bot_auth_agent}',
    'delete-form' => '/admin/config/services/web-bot-auth/agents/{web_bot_auth_agent}/delete',
  ],
  admin_permission: 'administer web bot auth',
  label_count: [
    'singular' => '@count known agent',
    'plural' => '@count known agents',
  ],
  config_export: [
    'id',
    'label',
    'description',
    'identifier',
    'trust',
    'user_agent_patterns',
    'exempt_flood',
  ],
)]
class KnownAgent extends ConfigEntityBase implements KnownAgentInterface {

  /**
   * The machine name.
   */
  protected ?string $id = NULL;

  /**
   * The human-readable name.
   */
  protected ?string $label = NULL;

  /**
   * The administrative description.
   */
  protected string $description = '';

  /**
   * The normalized agent identifier.
   */
  protected string $identifier = '';

  /**
   * Whether the agent is allowed or denied.
   */
  protected string $trust = self::TRUST_ALLOW;

  /**
   * User-Agent substrings this agent sends.
   *
   * @var list<string>
   */
  protected array $user_agent_patterns = [];

  /**
   * Whether verified requests bypass the configured flood events.
   */
  protected bool $exempt_flood = FALSE;

  /**
   * {@inheritdoc}
   */
  public function getIdentifier(): string {
    return $this->identifier;
  }

  /**
   * {@inheritdoc}
   */
  public function getTrust(): string {
    return $this->trust === self::TRUST_DENY ? self::TRUST_DENY : self::TRUST_ALLOW;
  }

  /**
   * {@inheritdoc}
   */
  public function getUserAgentPatterns(): array {
    return $this->user_agent_patterns;
  }

  /**
   * {@inheritdoc}
   */
  public function isFloodExempt(): bool {
    return $this->exempt_flood;
  }

  /**
   * {@inheritdoc}
   */
  public function getDescription(): string {
    return $this->description;
  }

  /**
   * {@inheritdoc}
   */
  public function preSave(EntityStorageInterface $storage): void {
    parent::preSave($storage);
    // Stored in the same normalized form the verifier produces, so lookups
    // are exact string comparisons.
    $this->identifier = DiscoveryTarget::normalizeIdentifier($this->identifier);
    $patterns = array_map('trim', $this->user_agent_patterns);
    $this->user_agent_patterns = array_values(array_unique(array_filter($patterns, static fn (string $pattern): bool => $pattern !== '')));
  }

}
