<?php

declare(strict_types=1);

namespace Drupal\web_bot_auth\HttpSignature;

use Psr\Http\Message\RequestInterface;
use Symfony\Component\HttpFoundation\Request;

/**
 * A request message with the control data RFC 9421 derives components from.
 */
final class HttpRequestMessage implements HttpMessageInterface {

  /**
   * The lowercased scheme.
   */
  public readonly string $scheme;

  /**
   * The normalized authority (RFC 9110 section 4.2.3).
   */
  public readonly string $authority;

  /**
   * Field lines keyed by lowercased field name.
   *
   * @var array<string, list<string>>
   */
  private readonly array $fields;

  /**
   * Constructs a request message.
   *
   * @param string $method
   *   The method exactly as received (it is case-sensitive).
   * @param string $scheme
   *   The target URI scheme.
   * @param string $authority
   *   The target URI authority (host, plus port when not the default).
   * @param string $requestTarget
   *   The raw request target, normally the origin form "/path?query".
   * @param array<string, string|list<string>> $fields
   *   Header fields keyed by name; a list holds one value per field line.
   * @param string|null $effectiveMethod
   *   The method the application acts on, when it is not the request line's:
   *   Symfony takes a POST carrying X-HTTP-Method-Override as the method that
   *   field names. An empty string when the override could not be read.
   */
  public function __construct(
    public readonly string $method,
    string $scheme,
    string $authority,
    public readonly string $requestTarget,
    array $fields = [],
    public readonly ?string $effectiveMethod = NULL,
  ) {
    $this->scheme = strtolower($scheme);
    $this->authority = self::normalizeAuthority($authority, $this->scheme);
    $normalized = [];
    foreach ($fields as $name => $values) {
      $name = strtolower((string) $name);
      foreach ((array) $values as $value) {
        $normalized[$name][] = (string) $value;
      }
    }
    $this->fields = $normalized;
  }

  /**
   * Builds a message from a Symfony request.
   *
   * Host and scheme come from Symfony so that Drupal's reverse proxy
   * settings apply; the request target is the raw REQUEST_URI because
   * Symfony's own URI helpers normalize the query string, which would break
   * any signature covering it.
   */
  public static function fromSymfony(Request $request): self {
    $method = $request->server->get('REQUEST_METHOD');
    $fields = [];
    foreach ($request->headers->all() as $name => $values) {
      $fields[$name] = array_values(array_map('strval', array_filter($values, static fn ($value): bool => $value !== NULL)));
    }
    $method = is_string($method) && $method !== '' ? $method : $request->getRealMethod();
    try {
      // Routing uses getMethod(), which honors X-HTTP-Method-Override (and
      // "_method", when a site enables that) on a POST.
      $effective = $request->getMethod();
    }
    catch (\UnexpectedValueException) {
      // An unusable override: Symfony refuses it, and so does "@method".
      $effective = '';
    }
    return new self(
      $method,
      $request->getScheme(),
      $request->getHttpHost(),
      $request->getRequestUri(),
      $fields,
      $effective === strtoupper($method) ? NULL : $effective,
    );
  }

  /**
   * Builds a message from a PSR-7 request this site sent.
   */
  public static function fromPsr7(RequestInterface $request): self {
    $uri = $request->getUri();
    $authority = $uri->getHost() . ($uri->getPort() !== NULL ? ':' . $uri->getPort() : '');
    $target = $request->getRequestTarget();
    $fields = [];
    foreach ($request->getHeaders() as $name => $values) {
      $fields[(string) $name] = array_values($values);
    }
    return new self($request->getMethod(), $uri->getScheme(), $authority, $target, $fields);
  }

  /**
   * {@inheritdoc}
   */
  public function isRequest(): bool {
    return TRUE;
  }

  /**
   * {@inheritdoc}
   */
  public function fieldValues(string $name): ?array {
    return $this->fields[$name] ?? NULL;
  }

  /**
   * Returns the target URI (RFC 9421 section 2.2.2).
   */
  public function targetUri(): string {
    if ($this->requestTarget === '' || str_starts_with($this->requestTarget, '/')) {
      return $this->scheme . '://' . $this->authority . $this->requestTarget;
    }
    if (preg_match('~^[A-Za-z][A-Za-z0-9+.\-]*://~', $this->requestTarget) === 1) {
      return $this->requestTarget;
    }
    throw new ComponentException('The target URI cannot be derived from this request target.');
  }

  /**
   * Returns the absolute path, without decoding (RFC 9421 section 2.2.6).
   */
  public function path(): string {
    $target = $this->originForm();
    $query = strpos($target, '?');
    $path = $query === FALSE ? $target : substr($target, 0, $query);
    return $path === '' ? '/' : $path;
  }

  /**
   * Returns the raw query, without the leading "?", or NULL when absent.
   */
  public function rawQuery(): ?string {
    $target = $this->originForm();
    $query = strpos($target, '?');
    return $query === FALSE ? NULL : substr($target, $query + 1);
  }

  /**
   * Returns the path and query of the request target.
   */
  private function originForm(): string {
    $target = $this->requestTarget;
    if (preg_match('~^[A-Za-z][A-Za-z0-9+.\-]*://[^/?#]*(.*)$~s', $target, $matches) === 1) {
      $target = $matches[1];
    }
    elseif ($target !== '' && !str_starts_with($target, '/')) {
      throw new ComponentException('The path cannot be derived from this request target.');
    }
    $fragment = strpos($target, '#');
    return $fragment === FALSE ? $target : substr($target, 0, $fragment);
  }

  /**
   * Lowercases an authority and drops the scheme's default port.
   */
  private static function normalizeAuthority(string $authority, string $scheme): string {
    $authority = strtolower($authority);
    $default = match ($scheme) {
      'https' => ':443',
      'http' => ':80',
      default => NULL,
    };
    if ($default !== NULL && str_ends_with($authority, $default)) {
      $authority = substr($authority, 0, -strlen($default));
    }
    return $authority;
  }

}
