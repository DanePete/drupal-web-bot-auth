<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth;

use Drupal\Core\Config\Entity\ConfigEntityListBuilder;
use Drupal\Core\Entity\EntityInterface;
use Drupal\web_bot_auth\Controller\TrafficReportController;
use Drupal\web_bot_auth\Entity\KnownAgentInterface;

/**
 * Lists known agents.
 */
final class KnownAgentListBuilder extends ConfigEntityListBuilder {

  /**
   * {@inheritdoc}
   *
   * @return array<string, mixed>
   *   The header.
   */
  public function buildHeader(): array {
    return [
      'label' => $this->t('Name'),
      'identifier' => $this->t('Identifier'),
      'trust' => $this->t('Trust'),
      'user_agents' => $this->t('User-Agent strings'),
      'flood' => $this->t('Flood exempt'),
      'status' => $this->t('Status'),
    ] + parent::buildHeader();
  }

  /**
   * {@inheritdoc}
   *
   * @return array<string, mixed>
   *   The row.
   */
  public function buildRow(EntityInterface $entity): array {
    assert($entity instanceof KnownAgentInterface);
    $row = [
      'label' => $entity->label(),
      'identifier' => [
        'data' => [
          // URLs and thumbprints read left to right on right-to-left pages
          // too; without this, leading or trailing punctuation moves.
          '#prefix' => '<code dir="ltr">',
          '#plain_text' => $entity->getIdentifier(),
          '#suffix' => '</code>',
        ],
      ],
      'trust' => $entity->getTrust() === KnownAgentInterface::TRUST_DENY ? $this->t('Denied') : $this->t('Allowed'),
      'user_agents' => $entity->getUserAgentPatterns() === [] ? $this->t('None') : implode(', ', $entity->getUserAgentPatterns()),
      'flood' => $entity->isFloodExempt() ? $this->t('Yes') : $this->t('No'),
      'status' => $entity->status() ? $this->t('Enabled') : $this->t('Disabled'),
    ];
    return $row + parent::buildRow($entity);
  }

  /**
   * {@inheritdoc}
   *
   * @return array<string, mixed>
   *   The render array.
   */
  public function render(): array {
    $build = parent::render();
    $build['table']['#caption'] = $this->t('Agents this site knows by their Web Bot Auth identifier');
    $build['table']['#empty'] = $this->t('No known agents yet. Every agent is verified the same way without one; add agents here to allow or deny them by name, exempt them from rate limits, or catch requests that borrow their User-Agent.');
    $build['table'] = TrafficReportController::scrollable($this->t('Known agents'), $build['table']);
    $build['#attached']['library'][] = 'web_bot_auth/admin';
    return $build;
  }

}
