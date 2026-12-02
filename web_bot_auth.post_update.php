<?php

/**
 * @file
 * Post update functions for the Web Bot Auth module.
 *
 * Kept procedural because core finds post updates only in this file.
 */

declare(strict_types=1);

/**
 * Stop this module's log entries carrying the client address, URL and referrer.
 */
function web_bot_auth_post_update_log_without_client_data(): void {
  // Running any update rebuilds the service container, which is what makes
  // the module's logger channel stop adding them. What release 1.0.0 already
  // wrote to the database log is cleared here; entries of other modules, and
  // logs kept elsewhere (syslog), are not this module's to change.
  $database = \Drupal::database();
  if (\Drupal::moduleHandler()->moduleExists('dblog') && $database->schema()->tableExists('watchdog')) {
    $database->update('watchdog')
      ->fields(['hostname' => '', 'location' => '', 'referer' => ''])
      ->condition('type', 'web_bot_auth')
      ->execute();
  }
}
