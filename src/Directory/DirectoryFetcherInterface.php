<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\Directory;

/**
 * Fetches and validates one key directory, with no caching.
 */
interface DirectoryFetcherInterface {

  /**
   * Fetches a directory now.
   *
   * @throws \Drupal\web_bot_auth\Directory\DirectoryException
   *   When it cannot be fetched, is refused by the SSRF policy or is invalid.
   */
  public function fetch(DiscoveryTarget $target): KeyDirectory;

}
