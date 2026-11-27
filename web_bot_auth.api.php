<?php

/**
 * @file
 * Developer documentation for the Web Bot Auth module.
 *
 * The module defines no hooks. Other code uses its result through the
 * services, the event, the route requirement, the condition plugin and the
 * cache context described below.
 */

declare(strict_types=1);

/**
 * @defgroup web_bot_auth_api Web Bot Auth API
 * @{
 * Reading and acting on verified agents.
 *
 * Reading the result for the current request:
 * @code
 * $context = \Drupal::service(\Drupal\web_bot_auth\AgentContextInterface::class);
 * $verification = $context->getVerification();
 * if ($verification->isVerified()) {
 *   // Identifiers are the agents' key directory URLs.
 *   $agents = $verification->verifiedAgents();
 *   // Configured known agents the request verified as, by ID.
 *   $known = $verification->verifiedKnownAgents();
 * }
 * @endcode
 * isVerified() is TRUE for any agent with a valid signature, including one
 * its operator set up five minutes ago on a domain of their own. Grant
 * things on verifiedKnownAgents(), not on isVerified().
 * Anything whose output depends on this must add the "web_bot_auth_agent"
 * cache context. Pages carrying that context are kept out of the anonymous
 * page cache automatically; pages that read the result without declaring the
 * context will leak one audience's page to the other.
 *
 * Acting before the page cache, for example to require a signature on some
 * paths, with an event subscriber:
 * @code
 * final class RequireSignedFeeds implements EventSubscriberInterface {
 *
 *   public static function getSubscribedEvents(): array {
 *     return [RequestVerifiedEvent::class => 'onVerified'];
 *   }
 *
 *   public function onVerified(RequestVerifiedEvent $event): void {
 *     if (str_starts_with($event->request->getPathInfo(), '/feeds/')
 *       && $event->verification->verifiedKnownAgents() === []) {
 *       $event->setResponse(new Response('Known agents only.', 403, [
 *         'Cache-Control' => 'private, no-store',
 *       ]));
 *     }
 *   }
 *
 * }
 * @endcode
 * The event is dispatched only for requests that carry a Web Bot Auth
 * signature, or use a known agent's User-Agent without one; ordinary traffic
 * never reaches it. It runs in the HTTP middleware, before the page cache,
 * routing and authentication.
 *
 * Restricting a route to verified agents:
 * @code
 * my_module.agent_feed:
 *   path: '/agent-feed'
 *   requirements:
 *     # 'TRUE' for any allowed known agent, a comma-separated list of known
 *     # agent IDs, or 'any' for any verified agent, known or not.
 *     _web_bot_auth_agent: 'TRUE'
 * @endcode
 *
 * Verifying a request yourself (the middleware already does this for the
 * main request; use this for requests your code builds or receives):
 * @code
 * $result = \Drupal::service(\Drupal\web_bot_auth\Verification\RequestVerifierInterface::class)
 *   ->verify($request);
 * @endcode
 * @}
 */
