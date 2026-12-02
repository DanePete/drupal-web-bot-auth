<?php

declare(strict_types=1);

namespace Drupal\Tests\web_bot_auth\Unit\Verification;

use Drupal\Tests\UnitTestCase;
use Drupal\web_bot_auth\StackMiddleware\WebBotAuthMiddleware;
use Drupal\web_bot_auth\Verification\ClaimMatcher;
use Drupal\web_bot_auth\Verification\Outcome;
use Drupal\web_bot_auth\Verification\Reason;
use Drupal\web_bot_auth\Verification\RequestVerification;
use Drupal\web_bot_auth\Verification\SignatureResult;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\HttpKernelInterface;

/**
 * Tests result aggregation, impostor matching and the middleware fast path.
 */
#[Group('web_bot_auth')]
#[CoversClass(RequestVerification::class)]
#[CoversClass(SignatureResult::class)]
#[CoversClass(Reason::class)]
#[CoversClass(ClaimMatcher::class)]
#[CoversClass(WebBotAuthMiddleware::class)]
final class VerificationUnitTest extends UnitTestCase {

  /**
   * Outcomes keep verified, invalid and unverified apart (appendix C.1).
   */
  public function testOutcomes(): void {
    $verified = new SignatureResult('a', Reason::Verified, 'https://a.example/jwks', 'https://a.example/jwks', knownAgentId: 'alpha', domainBound: TRUE);
    $invalid = new SignatureResult('b', Reason::BadSignature, NULL, 'https://b.example/jwks');
    $unverified = new SignatureResult('c', Reason::DnsFailure, NULL, 'https://c.example/jwks');

    $this->assertSame(Outcome::None, RequestVerification::unsigned()->outcome());
    $this->assertFalse(RequestVerification::unsigned()->isSigned());
    $this->assertSame(Outcome::Unverified, (new RequestVerification([$unverified]))->outcome());
    $this->assertSame(Outcome::Invalid, (new RequestVerification([$unverified, $invalid]))->outcome());
    // The reason given is the one behind the outcome given: reports and logs
    // pair them, and "invalid: the directory host does not resolve" would
    // send an operator looking in the wrong place.
    $mixed = new RequestVerification([$unverified, $invalid]);
    $this->assertSame($invalid, $mixed->primary());
    $this->assertSame(Reason::BadSignature, $mixed->reason());
    $both = new RequestVerification([$invalid, $verified, $unverified]);
    $this->assertSame(Outcome::Verified, $both->outcome());
    $this->assertSame($verified, $both->primary());
    $this->assertSame(['https://a.example/jwks'], $both->verifiedAgents());
    $this->assertSame(['alpha'], $both->verifiedKnownAgents());
    $this->assertTrue($both->isDomainBound());
    // A failed claim never counts as an agent.
    $this->assertFalse($both->isVerifiedAs('https://b.example/jwks'));
    $this->assertSame(Outcome::Invalid, (new RequestVerification([], Reason::MalformedHeaders))->outcome());
    $this->assertSame(Reason::MalformedHeaders, (new RequestVerification([], Reason::MalformedHeaders))->reason());
    $this->assertSame('alpha', RequestVerification::unsigned()->withImpostor('alpha')->impostorOf);
  }

  /**
   * A signature awaits discovery only of the agent's own directory.
   */
  public function testAwaitsDiscovery(): void {
    $directory = 'https://acme.example/jwks';
    $down = new SignatureResult('a', Reason::ConnectionFailed, NULL, $directory, directoryUrl: $directory);
    $this->assertTrue((new RequestVerification([$down]))->awaitsDiscoveryOf($directory));
    $this->assertFalse((new RequestVerification([$down]))->awaitsDiscoveryOf('https://other.example/jwks'));
    // The same identifier, but another URL to fetch (draft section 5.5 drops
    // the query from the identifier only): whoever sends the request picks
    // it, and can pick one that fails.
    $variant = new SignatureResult('a', Reason::ConnectionFailed, NULL, $directory, directoryUrl: $directory . '?v=2');
    $this->assertFalse((new RequestVerification([$variant]))->awaitsDiscoveryOf($directory));
    // A directory that was had, and a signature that failed against it.
    $forged = new SignatureResult('a', Reason::BadSignature, NULL, $directory, directoryUrl: $directory);
    $this->assertFalse((new RequestVerification([$forged]))->awaitsDiscoveryOf($directory));
    $this->assertTrue((new RequestVerification([$forged, $down]))->awaitsDiscoveryOf($directory));
  }

  /**
   * Every reason has a label and a deliberate outcome.
   */
  public function testReasons(): void {
    foreach (Reason::cases() as $reason) {
      $this->assertNotSame('', $reason->label()->getUntranslatedString());
    }
    $this->assertSame(Outcome::Unverified, Reason::UnknownKey->outcome(), 'Draft C.1: a directory without the key is unverified.');
    $this->assertSame(Outcome::Unverified, Reason::ConnectionFailed->outcome());
    $this->assertSame(Outcome::Invalid, Reason::Expired->outcome());
    $this->assertSame(Outcome::Invalid, Reason::TestKey->outcome());
    $this->assertTrue(Reason::TooLarge->isDiscoveryFailure());
    $this->assertFalse(Reason::BadSignature->isDiscoveryFailure());
  }

  /**
   * User-Agent claims.
   */
  public function testClaimMatcher(): void {
    $claims = new ClaimMatcher([
      'action' => 'block',
      'agents' => ['acme' => ['identifier' => 'https://acme.example/jwks', 'patterns' => ['acmebot/']]],
    ]);
    $this->assertTrue($claims->isActive());
    $this->assertSame(['acme', 'https://acme.example/jwks'], $claims->match('Mozilla/5.0 (compatible; AcmeBot/2.1)'));
    $this->assertNull($claims->match('Mozilla/5.0'));
    $this->assertNull($claims->match(NULL));
    $this->assertSame([['acme', 'https://acme.example/jwks']], $claims->matchAll('Mozilla/5.0 (compatible; AcmeBot/2.1)'));
    // However much comes before it: a User-Agent examined only so far would
    // let anyone borrow the name by padding the header.
    $this->assertSame(['acme', 'https://acme.example/jwks'], $claims->match(str_repeat('Mozilla/5.0 (compatible) ', 80) . 'AcmeBot/2.1'));
    $this->assertNull($claims->match(str_repeat('Mozilla/5.0 (compatible) ', 80)));
    $this->assertSame([], $claims->matchAll('Mozilla/5.0'));
    $this->assertSame([], $claims->matchAll(NULL));
    // One agent's string inside another's: the User-Agent claims both.
    $overlapping = new ClaimMatcher([
      'action' => 'block',
      'agents' => [
        'acme' => ['identifier' => 'https://acme.example/jwks', 'patterns' => ['acmebot']],
        'acme_images' => ['identifier' => 'https://images.acme.example/jwks', 'patterns' => ['acmebot-images']],
      ],
    ]);
    $this->assertSame([
      ['acme', 'https://acme.example/jwks'],
      ['acme_images', 'https://images.acme.example/jwks'],
    ], $overlapping->matchAll('AcmeBot-Images/1.0'));
    $this->assertSame([['acme', 'https://acme.example/jwks']], $overlapping->matchAll('AcmeBot/1.0'));
    $this->assertSame(['acme', 'https://acme.example/jwks'], $overlapping->match('AcmeBot-Images/1.0'));
    $this->assertFalse((new ClaimMatcher([
      'action' => 'off',
      'agents' => ['acme' => ['identifier' => 'x', 'patterns' => ['acme']]],
    ]))->isActive());
    $this->assertFalse((new ClaimMatcher(['action' => 'nonsense']))->isActive());
  }

  /**
   * An unsigned request touches nothing but two headers.
   *
   * The verifier and policy closures fail the test if called, which is the
   * module's whole cost guarantee for ordinary traffic.
   */
  public function testUnsignedFastPath(): void {
    $inner = $this->createMock(HttpKernelInterface::class);
    $inner->expects($this->exactly(3))->method('handle')->willReturn(new Response('ok'));
    $fail = function (): never {
      $this->fail('The verifier or policy was constructed for an unsigned request.');
    };
    $middleware = new WebBotAuthMiddleware(static fn () => $inner, new ClaimMatcher([]), $fail, $fail);
    $request = Request::create('https://example.test/');
    $request->headers->set('User-Agent', 'Mozilla/5.0');
    $this->assertSame('ok', $middleware->handle($request)->getContent());
    $this->assertFalse($request->attributes->has('_web_bot_auth'));

    // A draft-cavage Signature field (as ActivityPub servers send) is not an
    // RFC 9421 signature and costs nothing either.
    $request->headers->set('Signature', 'keyId="https://social.example/actor#main-key",algorithm="rsa-sha256",headers="(request-target) host date",signature="Y2FiYWdl"');
    $this->assertSame('ok', $middleware->handle($request)->getContent());
    $request->headers->remove('Signature');

    // With an impostor check configured, a non-matching User-Agent is still
    // free.
    $claims = new ClaimMatcher([
      'action' => 'tag',
      'agents' => ['acme' => ['identifier' => 'x', 'patterns' => ['acmebot']]],
    ]);
    $middleware = new WebBotAuthMiddleware(static fn () => $inner, $claims, $fail, $fail);
    $this->assertSame('ok', $middleware->handle($request)->getContent());
  }

  /**
   * Sub-requests are never verified.
   */
  public function testSubRequestsPass(): void {
    $inner = $this->createStub(HttpKernelInterface::class);
    $inner->method('handle')->willReturn(new Response('sub'));
    $fail = function (): never {
      $this->fail('Sub-requests must not be verified.');
    };
    $middleware = new WebBotAuthMiddleware(static fn () => $inner, new ClaimMatcher([]), $fail, $fail);
    $request = Request::create('https://example.test/');
    $request->headers->set('Signature-Input', 'sig1=()');
    $this->assertSame('sub', $middleware->handle($request, HttpKernelInterface::SUB_REQUEST)->getContent());
  }

}
