<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Form;

use Drupal\Core\Entity\EntityForm;
use Drupal\Core\Entity\EntityInterface;
use Drupal\Core\Form\FormStateInterface;
use Drupal\Core\Site\Settings;
use Drupal\web_bot_auth\Directory\DiscoveryTarget;
use Drupal\web_bot_auth\Directory\InvalidAgentUrlException;
use Drupal\web_bot_auth\Directory\IpAddressPolicy;
use Drupal\web_bot_auth\Entity\KnownAgent;
use Drupal\web_bot_auth\Entity\KnownAgentInterface;

/**
 * Adds and edits known agents.
 */
final class KnownAgentForm extends EntityForm {

  /**
   * User-Agents of ordinary browsers and crawlers that patterns must not hit.
   */
  private const COMMON_USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
    'Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0',
    'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1',
    'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 OPR/85.0.0.0',
    'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
    'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)',
    'Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)',
    'curl/8.5.0',
    'Wget/1.21.4',
    'python-requests/2.32.3',
    'Go-http-client/2.0',
  ];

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
  public function form(array $form, FormStateInterface $form_state): array {
    $form = parent::form($form, $form_state);
    $agent = $this->entity;
    assert($agent instanceof KnownAgentInterface);

    $form['label'] = [
      '#type' => 'textfield',
      '#title' => $this->t('Name'),
      '#default_value' => $agent->label(),
      '#required' => TRUE,
      '#maxlength' => 128,
    ];
    $form['id'] = [
      '#type' => 'machine_name',
      '#default_value' => $agent->id(),
      '#machine_name' => [
        'exists' => [KnownAgent::class, 'load'],
      ],
      '#disabled' => !$agent->isNew(),
    ];
    $form['identifier'] = [
      '#type' => 'url',
      '#title' => $this->t('Agent identifier'),
      '#default_value' => $agent->getIdentifier(),
      '#required' => TRUE,
      '#maxlength' => DiscoveryTarget::MAX_URL_LENGTH,
      '#description' => $this->t("The https URL the agent sends in its Signature-Agent header. A bare origin such as <code>https://agent.example</code> stands for that origin's <code>/.well-known/http-message-signatures-directory</code>, which is what is stored."),
    ];
    $form['trust'] = [
      '#type' => 'radios',
      '#title' => $this->t('Trust'),
      '#options' => [
        KnownAgentInterface::TRUST_ALLOW => $this->t('Allow: verify its signatures'),
        KnownAgentInterface::TRUST_DENY => $this->t('Deny: requests verified as this agent are refused or recorded, as the policy says'),
      ],
      '#default_value' => $agent->getTrust(),
    ];
    $form['user_agent_patterns'] = [
      '#type' => 'textarea',
      '#title' => $this->t('User-Agent strings this agent sends'),
      '#default_value' => implode("\n", $agent->getUserAgentPatterns()),
      '#rows' => 3,
      '#description' => $this->t('Optional. One case-insensitive substring per line (at least 6 characters). Only list strings this agent sends on requests it always signs: a request whose User-Agent contains one, but that carries no signature from this agent, is treated as an impostor under the policy setting.'),
    ];
    $form['exempt_flood'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Exempt verified requests from the configured flood events'),
      '#default_value' => $agent->isFloodExempt(),
    ];
    $form['description'] = [
      '#type' => 'textarea',
      '#title' => $this->t('Notes'),
      '#default_value' => $agent->getDescription(),
      '#rows' => 2,
    ];
    $form['status'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Enabled'),
      '#default_value' => $agent->status(),
    ];
    return $form;
  }

  /**
   * {@inheritdoc}
   *
   * The entity is built from the submitted values before validation runs,
   * so the textarea must become a list here, not in ::validateForm().
   *
   * @param \Drupal\Core\Entity\EntityInterface $entity
   *   The entity.
   * @param array<mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   */
  protected function copyFormValuesToEntity(EntityInterface $entity, array $form, FormStateInterface $form_state): void {
    $values = $form_state->getValues();
    $values['user_agent_patterns'] = SettingsForm::listFromLines($values['user_agent_patterns'] ?? '');
    $values['exempt_flood'] = !empty($values['exempt_flood']);
    $values['status'] = !empty($values['status']);
    assert($entity instanceof KnownAgentInterface);
    foreach ($values as $key => $value) {
      $entity->set($key, $value);
    }
  }

  /**
   * {@inheritdoc}
   *
   * @param array<mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   */
  public function validateForm(array &$form, FormStateInterface $form_state): void {
    parent::validateForm($form, $form_state);
    try {
      $identifier = DiscoveryTarget::normalizeIdentifier((string) $form_state->getValue('identifier'));
      $form_state->setValue('identifier', $identifier);
    }
    catch (InvalidAgentUrlException $e) {
      $form_state->setErrorByName('identifier', $this->t('The identifier is not usable: @reason', ['@reason' => $e->getMessage()]));
      return;
    }
    // The directory fetcher never connects to these, so the agent could
    // never verify; settings.php can allow a range, as for the fetcher.
    $host = trim((string) parse_url($identifier, PHP_URL_HOST), '[]');
    if (filter_var($host, FILTER_VALIDATE_IP) !== FALSE && !IpAddressPolicy::fromSettings(Settings::getInstance())->isAllowed($host)) {
      $form_state->setErrorByName('identifier', $this->t("The identifier points to a private or reserved address, which this site never fetches keys from. To allow it, add its range to <code>\$settings['web_bot_auth_allowed_ip_ranges']</code> in settings.php."));
      return;
    }
    $existing = $this->entityTypeManager->getStorage('web_bot_auth_agent')->loadByProperties(['identifier' => $identifier]);
    unset($existing[(string) $this->entity->id()]);
    if ($existing !== []) {
      $form_state->setErrorByName('identifier', $this->t('Another known agent already has this identifier.'));
    }
    foreach (SettingsForm::listFromLines($form_state->getValue('user_agent_patterns')) as $pattern) {
      if (str_contains($pattern, '*')) {
        // Typed as a glob, it would never match and the check would be off.
        $form_state->setErrorByName('user_agent_patterns', $this->t('User-Agent strings are matched as plain text, so "*" is not a wildcard: enter @example instead.', ['@example' => trim(str_replace('*', '', $pattern))]));
        break;
      }
      if (mb_strlen($pattern) < 6 || mb_strlen($pattern) > 128) {
        $form_state->setErrorByName('user_agent_patterns', $this->t('Each User-Agent string must be 6 to 128 characters long.'));
        break;
      }
      foreach (self::COMMON_USER_AGENTS as $common) {
        if (stripos($common, $pattern) !== FALSE) {
          $form_state->setErrorByName('user_agent_patterns', $this->t('"@pattern" also appears in ordinary browser or crawler User-Agents, such as "@example", so it would mark their requests as impostors. Use a string only this agent sends.', [
            '@pattern' => $pattern,
            '@example' => $common,
          ]));
          break 2;
        }
      }
    }
  }

  /**
   * {@inheritdoc}
   *
   * @param array<string, mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   */
  public function save(array $form, FormStateInterface $form_state): int {
    $status = parent::save($form, $form_state);
    $arguments = ['%label' => (string) $this->entity->label()];
    $this->messenger()->addStatus($status === SAVED_NEW
      ? $this->t('Added known agent %label.', $arguments)
      : $this->t('Saved known agent %label.', $arguments));
    $form_state->setRedirectUrl($this->entity->toUrl('collection'));
    return $status;
  }

}
