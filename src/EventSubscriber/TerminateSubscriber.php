<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\EventSubscriber;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Cache\CacheBackendInterface;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\web_bot_auth\AgentContextInterface;
use Drupal\web_bot_auth\Traffic\TrafficRecorder;
use Drupal\web_bot_auth\Verification\Outcome;
use Drupal\web_bot_auth\Verification\RequestVerification;
use Drupal\web_bot_auth\VerifierSettings;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\TerminateEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Counts and logs signed traffic after the response has been sent.
 *
 * Kernel termination runs for page cache hits and for requests the
 * middleware refused, so every signed request is counted, and none of it
 * delays a response. Log entries carry the agent and reason, never the
 * client address or User-Agent: the module's logger channel is told of no
 * request (see web_bot_auth.services.yml), because core's channel would
 * otherwise add the address, the URL and the referrer to every entry.
 */
final class TerminateSubscriber implements EventSubscriberInterface {

  /**
   * Request attribute: the request reached the kernel.
   */
  public const HANDLED = '_web_bot_auth_handled';

  /**
   * Request attribute: the request has been counted.
   */
  public const RECORDED = '_web_bot_auth_recorded';

  public function __construct(
    private readonly ConfigFactoryInterface $configFactory,
    private readonly TrafficRecorder $recorder,
    private readonly LoggerInterface $logger,
    private readonly CacheBackendInterface $cache,
    private readonly TimeInterface $time,
    private readonly ?RequestStack $requestStack = NULL,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    return [
      KernelEvents::REQUEST => ['onRequest', 1000],
      KernelEvents::TERMINATE => ['onTerminate', 0],
    ];
  }

  /**
   * Marks a request that reached the kernel, so kernel.terminate will run.
   */
  public function onRequest(RequestEvent $event): void {
    if ($event->isMainRequest()) {
      $event->getRequest()->attributes->set(self::HANDLED, TRUE);
    }
  }

  /**
   * Records the verification of a finished request.
   */
  public function onTerminate(TerminateEvent $event): void {
    $this->recordRequest($event->getRequest());
  }

  /**
   * Records a request that never reached the kernel, after it was sent.
   *
   * Runs as a shutdown function, when nothing can reach the visitor any
   * more: a count that cannot be written is logged and dropped.
   *
   * No request is on the request stack by then. Interface Translation needs
   * the current request the first time it meets a string, and a logger that
   * renders its placeholders (syslog, for one) translates the reason's label
   * as it logs, so the request is put back while the entry is written.
   */
  public function recordAfterResponse(Request $request): void {
    $push = $this->requestStack !== NULL && $this->requestStack->getCurrentRequest() === NULL;
    if ($push) {
      $this->requestStack->push($request);
    }
    try {
      $this->recordRequest($request);
    }
    catch (\Throwable $e) {
      try {
        $this->logger->warning('A Web Bot Auth request could not be counted: @message', ['@message' => $e->getMessage()]);
      }
      catch (\Throwable) {
        // Logging is unavailable this late; the count is lost.
      }
    }
    finally {
      if ($push) {
        $this->requestStack->pop();
      }
    }
  }

  /**
   * Counts and logs a request's verification, once.
   */
  public function recordRequest(Request $request): void {
    if ($request->attributes->get(self::RECORDED) === TRUE) {
      return;
    }
    $request->attributes->set(self::RECORDED, TRUE);
    $verification = $request->attributes->get(AgentContextInterface::ATTRIBUTE);
    if (!$verification instanceof RequestVerification || (!$verification->isSigned() && $verification->impostorOf === NULL)) {
      return;
    }
    $settings = VerifierSettings::fromConfig($this->configFactory->get('web_bot_auth.settings'));
    if ($settings->trafficReport) {
      $this->recorder->record($verification);
    }
    if ($settings->logging !== 'off') {
      $this->log($verification, $settings->logging === 'all');
    }
  }

  /**
   * Logs the result, at most once per agent, outcome and reason per day.
   */
  private function log(RequestVerification $verification, bool $everything): void {
    $outcome = $verification->outcome();
    $primary = $verification->primary();
    if ($verification->impostorOf !== NULL) {
      $this->logOnce($everything, 'impostor:' . $verification->impostorOf, 'warning', 'A request used the User-Agent of known agent %agent without being verified as it.', ['%agent' => $verification->impostorOf]);
    }
    if (!$verification->isSigned()) {
      return;
    }
    $agent = $primary->agent ?? $primary->claimedAgent ?? '';
    $context = [
      '%agent' => $agent === '' ? '-' : $agent,
      '%reason' => $verification->reason()->label(),
      '@code' => $verification->reason()->value,
      '@detail' => $primary->detail ?? '',
    ];
    if ($outcome === Outcome::Verified) {
      if ($everything) {
        $this->logger->info('Verified Web Bot Auth signature from %agent.', $context);
      }
      return;
    }
    // Only known or verified identifiers key the deduplication, so made-up
    // agent URLs cannot each produce a log entry.
    $key = $outcome->value . ':' . $verification->reason()->value . ':' . ($primary->knownAgentId ?? '');
    $message = $outcome === Outcome::Invalid
      ? 'Invalid Web Bot Auth signature claiming %agent: %reason (@code). @detail'
      : 'Unverified Web Bot Auth signature claiming %agent: %reason (@code). @detail';
    $this->logOnce($everything, $key, $outcome === Outcome::Invalid ? 'warning' : 'notice', $message, $context);
  }

  /**
   * Logs a message unless the same key was logged today.
   *
   * @param bool $everything
   *   TRUE to skip deduplication.
   * @param string $key
   *   The deduplication key.
   * @param string $level
   *   The PSR-3 level.
   * @param string $message
   *   The message.
   * @param array<string, mixed> $context
   *   The placeholders.
   */
  private function logOnce(bool $everything, string $key, string $level, string $message, array $context): void {
    if (!$everything) {
      $day = gmdate('Ymd', $this->time->getRequestTime());
      $cid = 'logged:' . $day . ':' . hash('sha256', $key);
      if ($this->cache->get($cid) !== FALSE) {
        return;
      }
      $this->cache->set($cid, TRUE, $this->time->getRequestTime() + 86400);
    }
    $this->logger->log($level, $message, $context);
  }

}
