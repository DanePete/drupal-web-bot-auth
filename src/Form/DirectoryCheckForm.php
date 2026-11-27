<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Form;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Datetime\DateFormatterInterface;
use Drupal\Core\Form\FormBase;
use Drupal\Core\Form\FormStateInterface;
use Drupal\web_bot_auth\Controller\TrafficReportController;
use Drupal\web_bot_auth\Crypto\TestKeys;
use Drupal\web_bot_auth\Directory\DirectoryException;
use Drupal\web_bot_auth\Directory\DiscoveryTarget;
use Drupal\web_bot_auth\Directory\InvalidAgentUrlException;
use Drupal\web_bot_auth\Directory\KeyDirectory;
use Drupal\web_bot_auth\Directory\KeyDirectoryRepository;
use Drupal\web_bot_auth\VerifierSettings;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Fetches an agent's key directory on demand and shows what it provides.
 *
 * The fetch goes through the same SSRF policy as request-time fetches; only
 * the cache and the per-client fetch limits are skipped.
 */
final class DirectoryCheckForm extends FormBase {

  /**
   * Constructs the form.
   *
   * Services are protected and not readonly: cached forms are serialized.
   */
  public function __construct(
    protected KeyDirectoryRepository $directories,
    protected TimeInterface $time,
    protected DateFormatterInterface $dateFormatter,
    ConfigFactoryInterface $config_factory,
  ) {
    $this->configFactory = $config_factory;
  }

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container): static {
    return new static(
      $container->get(KeyDirectoryRepository::class),
      $container->get('datetime.time'),
      $container->get('date.formatter'),
      $container->get('config.factory'),
    );
  }

  /**
   * {@inheritdoc}
   */
  public function getFormId(): string {
    return 'web_bot_auth_directory_check';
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
  public function buildForm(array $form, FormStateInterface $form_state): array {
    $result = $form_state->get('result');
    if (is_array($result)) {
      $form['result'] = $this->buildResult($result);
    }
    $form['#attached']['library'][] = 'web_bot_auth/admin';

    $form['url'] = [
      '#type' => 'url',
      '#title' => $this->t('Signature-Agent URL'),
      '#required' => TRUE,
      '#maxlength' => DiscoveryTarget::MAX_URL_LENGTH,
      '#default_value' => $form_state->getValue('url', ''),
      '#description' => $this->t('The URL from a Signature-Agent header, such as <code>https://agent.example</code>. A bare origin is looked up at its <code>/.well-known/http-message-signatures-directory</code>.'),
    ];
    $form['actions'] = ['#type' => 'actions'];
    $form['actions']['check'] = [
      '#type' => 'submit',
      '#value' => $this->t('Fetch directory'),
      '#button_type' => 'primary',
    ];
    $form['actions']['clear'] = [
      '#type' => 'submit',
      '#value' => $this->t('Clear all cached directories'),
      '#submit' => ['::clearCache'],
      '#limit_validation_errors' => [],
    ];
    return $form;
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
    try {
      $form_state->set('target', DiscoveryTarget::fromMemberValue(trim((string) $form_state->getValue('url'))));
    }
    catch (InvalidAgentUrlException $e) {
      $form_state->setErrorByName('url', $this->t('This URL cannot be a key directory: @reason', ['@reason' => $e->getMessage()]));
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
  public function submitForm(array &$form, FormStateInterface $form_state): void {
    $target = $form_state->get('target');
    assert($target instanceof DiscoveryTarget);
    try {
      $directory = $this->directories->refresh($target);
      $result = ['ok' => TRUE, 'directory' => $directory->toArray()];
    }
    catch (DirectoryException $e) {
      $result = [
        'ok' => FALSE,
        'fetch_url' => $target->fetchUrl,
        'reason' => $e->reason->value,
        'label' => (string) $e->reason->label(),
        'message' => $e->getMessage(),
      ];
    }
    $form_state->set('result', $result);
    $form_state->setRebuild();
  }

  /**
   * Clears every cached directory.
   *
   * @param array<mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   */
  public function clearCache(array &$form, FormStateInterface $form_state): void {
    $this->directories->clear();
    $this->messenger()->addStatus($this->t('Cached key directories were cleared. They will be fetched again when next needed.'));
  }

  /**
   * Renders a fetch result.
   *
   * @param array<string, mixed> $result
   *   The stored result.
   *
   * @return array<string, mixed>
   *   A render array.
   */
  private function buildResult(array $result): array {
    $build = [
      '#type' => 'container',
      '#attributes' => ['class' => ['web-bot-auth-directory-result'], 'role' => 'status'],
      '#weight' => -10,
      'heading' => [
        '#type' => 'html_tag',
        '#tag' => 'h2',
        '#value' => $this->t('Result'),
      ],
    ];
    if (!$result['ok']) {
      $message = $this->t('@url could not be used: %label (@code). @message', [
        '@url' => $result['fetch_url'],
        '%label' => $result['label'],
        '@code' => $result['reason'],
        '@message' => $result['message'],
      ]);
      $build['error'] = [
        '#theme' => 'status_messages',
        '#message_list' => ['error' => [$message]],
        '#status_headings' => ['error' => $this->t('Error message')],
      ];
      return $build;
    }

    $directory = KeyDirectory::fromArray($result['directory']);
    assert($directory instanceof KeyDirectory);
    $settings = VerifierSettings::fromConfig($this->configFactory()->get('web_bot_auth.settings'));
    $now = $this->time->getCurrentTime();
    $build['summary'] = [
      '#theme' => 'item_list',
      '#items' => [
        $this->t('Agent identifier: @identifier', ['@identifier' => $directory->identifier]),
        $this->t('Fetched from: @url', ['@url' => $directory->fetchUrl]),
        $directory->wellKnown ? $this->t('Served at the well-known URI, so the keys can be bound to the domain.') : $this->t('Served at a plain JWK Set URL, so the identifier is the URL alone, not a domain.'),
        $this->t('Cached until @time.', ['@time' => $this->dateFormatter->format($directory->freshUntil, 'medium')]),
      ],
    ];
    $rows = [];
    foreach ($directory->keys as $thumbprint => $key) {
      $status = [];
      if (TestKeys::isTestKey($thumbprint)) {
        $status[] = $settings->allowTestKeys ? $this->t('Published test key (accepted: test keys are allowed)') : $this->t('Published test key: rejected');
      }
      if (!$key->isActiveAt($now, $settings->clockSkew)) {
        $status[] = $this->t('Outside its validity period');
      }
      $rows[] = [
        ['data' => ['#prefix' => '<code dir="ltr">', '#plain_text' => $thumbprint, '#suffix' => '</code>']],
        $key->kty . (isset($key->material['crv']) ? ' ' . $key->material['crv'] : ''),
        implode(', ', array_map(static fn ($algorithm): string => $algorithm->value, $key->algorithms())),
        $this->validity($key->notBefore, $key->expires),
        $directory->hasValidProof($thumbprint, $now) ? $this->t('Valid until @time', ['@time' => $this->dateFormatter->format($directory->proofs[$thumbprint], 'medium')]) : $this->t('None'),
        $status === [] ? $this->t('Usable') : implode('; ', array_map('strval', $status)),
      ];
    }
    $build['keys'] = TrafficReportController::scrollable($this->t('Keys in the directory'), [
      '#type' => 'table',
      '#caption' => $this->t('Keys in the directory'),
      '#header' => [
        $this->t('Thumbprint (keyid)'),
        $this->t('Type'),
        $this->t('Algorithms'),
        $this->t('Validity'),
        $this->t('Directory proof'),
        $this->t('Status'),
      ],
      '#rows' => $rows,
      '#empty' => $this->t('The directory provides no usable keys.'),
    ]);
    if ($directory->notes !== []) {
      $build['notes'] = [
        '#theme' => 'item_list',
        '#title' => $this->t('Skipped entries'),
        '#items' => $directory->notes,
      ];
    }
    return $build;
  }

  /**
   * Describes a key's own validity window.
   */
  private function validity(?int $notBefore, ?int $expires): string {
    if ($notBefore === NULL && $expires === NULL) {
      return (string) $this->t('Not limited');
    }
    if ($expires === NULL) {
      return (string) $this->t('From @from', ['@from' => $this->dateFormatter->format((int) $notBefore, 'short')]);
    }
    if ($notBefore === NULL) {
      return (string) $this->t('Until @to', ['@to' => $this->dateFormatter->format($expires, 'short')]);
    }
    return (string) $this->t('@from to @to', [
      '@from' => $this->dateFormatter->format($notBefore, 'short'),
      '@to' => $this->dateFormatter->format($expires, 'short'),
    ]);
  }

}
