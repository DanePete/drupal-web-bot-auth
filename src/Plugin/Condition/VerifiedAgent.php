<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Plugin\Condition;

use Drupal\Component\Utility\Html;
use Drupal\Core\Cache\Cache;
use Drupal\Core\Condition\Attribute\Condition;
use Drupal\Core\Condition\ConditionPluginBase;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Form\FormStateInterface;
use Drupal\Core\Plugin\ContainerFactoryPluginInterface;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\web_bot_auth\AgentContextInterface;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Condition: the request is from a verified agent.
 *
 * Matches known agents unless configured otherwise: "any verified agent"
 * includes agents anyone can create, so it has to be chosen explicitly.
 *
 * Usable wherever conditions are (block visibility, for one), the way a role
 * condition is used for people. Adds the "web_bot_auth_agent" cache context,
 * which keeps the varied page out of the anonymous page cache.
 */
#[Condition(
  id: 'web_bot_auth_agent',
  label: new TranslatableMarkup('Verified agent (Web Bot Auth)'),
)]
final class VerifiedAgent extends ConditionPluginBase implements ContainerFactoryPluginInterface {

  /**
   * Constructs the condition.
   *
   * @param array<string, mixed> $configuration
   *   The plugin configuration.
   * @param string $plugin_id
   *   The plugin ID.
   * @param mixed $plugin_definition
   *   The plugin definition.
   * @param \Drupal\web_bot_auth\AgentContextInterface $agentContext
   *   The agent context.
   * @param \Drupal\Core\Entity\EntityTypeManagerInterface $entityTypeManager
   *   The entity type manager.
   */
  public function __construct(
    array $configuration,
    $plugin_id,
    $plugin_definition,
    protected AgentContextInterface $agentContext,
    protected EntityTypeManagerInterface $entityTypeManager,
  ) {
    parent::__construct($configuration, $plugin_id, $plugin_definition);
  }

  /**
   * {@inheritdoc}
   *
   * @param \Symfony\Component\DependencyInjection\ContainerInterface $container
   *   The container.
   * @param array<string, mixed> $configuration
   *   The plugin configuration.
   * @param string $plugin_id
   *   The plugin ID.
   * @param mixed $plugin_definition
   *   The plugin definition.
   */
  public static function create(ContainerInterface $container, array $configuration, $plugin_id, $plugin_definition): static {
    return new static(
      $configuration,
      $plugin_id,
      $plugin_definition,
      $container->get(AgentContextInterface::class),
      $container->get('entity_type.manager'),
    );
  }

  /**
   * {@inheritdoc}
   *
   * @return array<string, mixed>
   *   The default configuration.
   */
  public function defaultConfiguration(): array {
    return [
      'scope' => 'known',
      'agents' => [],
      'require_domain_binding' => FALSE,
    ] + parent::defaultConfiguration();
  }

  /**
   * {@inheritdoc}
   *
   * @param array<string, mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   *
   * @return array<string, mixed>
   *   The form.
   */
  public function buildConfigurationForm(array $form, FormStateInterface $form_state): array {
    $options = [];
    foreach ($this->entityTypeManager->getStorage('web_bot_auth_agent')->loadMultiple() as $agent) {
      $options[(string) $agent->id()] = Html::escape((string) $agent->label());
    }
    $form['scope'] = [
      '#type' => 'radios',
      '#title' => $this->t('Match'),
      '#options' => [
        'known' => $this->t('Known agents: those selected below, or every allowed known agent when none is selected'),
        'any' => $this->t('Any verified agent, including ones anyone can create. This identifies the agent; it does not authorize it.'),
      ],
      '#default_value' => $this->configuration['scope'],
    ];
    $form['agents'] = [
      '#type' => 'checkboxes',
      '#title' => $this->t('Known agents'),
      '#options' => $options,
      '#default_value' => $this->configuration['agents'],
      '#description' => $this->t('A signature proves which key directory the agent controls, not that it is benign. Anyone can publish keys on a domain they own.'),
      '#states' => ['visible' => [':input[name$="[scope]"]' => ['value' => 'known']]],
    ];
    $form['require_domain_binding'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Only when the key is bound to its domain'),
      '#default_value' => $this->configuration['require_domain_binding'],
      '#description' => $this->t('Match only keys served from a well-known directory with a valid response proof.'),
    ];
    return parent::buildConfigurationForm($form, $form_state);
  }

  /**
   * {@inheritdoc}
   *
   * @param array<mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   */
  public function submitConfigurationForm(array &$form, FormStateInterface $form_state): void {
    $this->configuration['scope'] = $form_state->getValue('scope') === 'any' ? 'any' : 'known';
    $this->configuration['agents'] = $this->configuration['scope'] === 'any' ? [] : array_values(array_filter((array) $form_state->getValue('agents')));
    $this->configuration['require_domain_binding'] = (bool) $form_state->getValue('require_domain_binding');
    parent::submitConfigurationForm($form, $form_state);
  }

  /**
   * {@inheritdoc}
   */
  public function evaluate(): bool {
    $verification = $this->agentContext->getVerification();
    foreach ($verification->signatures as $result) {
      if (!$result->isVerified()) {
        continue;
      }
      if ($this->configuration['require_domain_binding'] && !$result->domainBound) {
        continue;
      }
      $matches = match (TRUE) {
        $this->configuration['agents'] !== [] => in_array($result->knownAgentId, $this->configuration['agents'], TRUE),
        $this->configuration['scope'] === 'any' => TRUE,
        default => $result->knownAgentId !== NULL,
      };
      if ($matches) {
        return TRUE;
      }
    }
    return FALSE;
  }

  /**
   * {@inheritdoc}
   */
  public function summary(): TranslatableMarkup {
    $agents = match (TRUE) {
      $this->configuration['agents'] !== [] => implode(', ', $this->configuration['agents']),
      $this->configuration['scope'] === 'any' => (string) $this->t('any agent'),
      default => (string) $this->t('any known agent'),
    };
    return $this->isNegated()
      ? $this->t('The request is not verified as @agents', ['@agents' => $agents])
      : $this->t('The request is verified as @agents', ['@agents' => $agents]);
  }

  /**
   * {@inheritdoc}
   */
  public function getCacheContexts(): array {
    return Cache::mergeContexts(parent::getCacheContexts(), [AgentContextInterface::CACHE_CONTEXT]);
  }

  /**
   * {@inheritdoc}
   */
  public function getCacheTags(): array {
    return Cache::mergeTags(parent::getCacheTags(), ['config:web_bot_auth_agent_list']);
  }

}
