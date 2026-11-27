<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth_test;

use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\Core\DependencyInjection\ServiceProviderBase;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Swaps the network-facing services for fakes.
 */
final class WebBotAuthTestServiceProvider extends ServiceProviderBase {

  /**
   * {@inheritdoc}
   */
  public function alter(ContainerBuilder $container): void {
    $container->getDefinition('web_bot_auth.http_client')
      ->setFactory([FakeDirectoryServer::class, 'client'])
      ->setArguments([new Reference('state')]);
    $container->getDefinition('web_bot_auth.host_resolver')
      ->setFactory(NULL)
      ->setClass(FakeHostResolver::class)
      ->setArguments([new Reference('state')])
      ->setAutowired(FALSE);
  }

}
