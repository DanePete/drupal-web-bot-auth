<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth_test;

use Drupal\Component\Datetime\TimeInterface;

/**
 * A clock kernel tests can set, so signature lifetimes are deterministic.
 */
final class FrozenTime implements TimeInterface {

  /**
   * The current time, shared by every instance.
   */
  public static int $now = 1735689660;

  /**
   * {@inheritdoc}
   */
  public function getRequestTime(): int {
    return self::$now;
  }

  /**
   * {@inheritdoc}
   */
  public function getRequestMicroTime(): float {
    return (float) self::$now;
  }

  /**
   * {@inheritdoc}
   */
  public function getCurrentTime(): int {
    return self::$now;
  }

  /**
   * {@inheritdoc}
   */
  public function getCurrentMicroTime(): float {
    return (float) self::$now;
  }

}
