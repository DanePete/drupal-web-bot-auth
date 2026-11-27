<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\EventSubscriber;

use Drupal\Core\Config\ConfigCrudEvent;
use Drupal\Core\Config\ConfigEvents;
use Drupal\Core\Config\StorageInterface;
use Drupal\Core\DrupalKernelInterface;
use Drupal\web_bot_auth\WebBotAuthServiceProvider;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;

/**
 * Rebuilds the container when the compiled impostor check is out of date.
 */
final class ConfigSubscriber implements EventSubscriberInterface {

  /**
   * Constructs the subscriber.
   *
   * @param array<string, mixed> $claims
   *   The "web_bot_auth.claims" parameter of the running container.
   * @param \Drupal\Core\DrupalKernelInterface $kernel
   *   The kernel.
   * @param \Drupal\Core\Config\StorageInterface $storage
   *   The active configuration storage.
   */
  public function __construct(
    private readonly array $claims,
    private readonly DrupalKernelInterface $kernel,
    private readonly StorageInterface $storage,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    return [
      ConfigEvents::SAVE => 'onChange',
      ConfigEvents::DELETE => 'onChange',
      ConfigEvents::RENAME => 'onChange',
    ];
  }

  /**
   * Invalidates the container if the compiled check would now differ.
   */
  public function onChange(ConfigCrudEvent $event): void {
    $name = $event->getConfig()->getName();
    if ($name !== 'web_bot_auth.settings' && !str_starts_with($name, 'web_bot_auth.agent.')) {
      return;
    }
    if (WebBotAuthServiceProvider::compileClaims($this->storage) !== $this->claims) {
      $this->kernel->invalidateContainer();
    }
  }

}
