# SecurityAuditBundle

`security:audit` answers one question for every route of a Symfony application: **what stands
between an anonymous client and this route?**

Static analysers (Psalm taint analysis, Semgrep, SymfonyInsight) look for injections and dangerous
functions. None of them checks authorization: a controller nobody protected, or an `access_control`
rule that protects nothing. This bundle does, from the application's compiled state rather than by
parsing its configuration.

## How it works

For every route, the command builds the request an anonymous client would send, and asks the
application's own services how it is handled:

- the **firewall map** says which firewall applies, and whether security is enabled there;
- the **access_control rules**, collected at compile time from `security.access_map`, are matched in
  order with their own request matchers, so custom matchers, hosts and methods behave as in production;
- the controller's **`#[IsGranted]`** attributes, on the class and on the method, are read by reflection
  (`#[IsGranted('PUBLIC_ACCESS')]` lets everyone in, so it does not count as a protection);
- the controller body is scanned for calls to **access-check methods** (`denyAccessUnlessGranted()`…).

Firewall and `access_control` matching is not reimplemented: the application's own matchers decide.
A route without a method restriction is probed with `GET`, `POST`, `PUT`, `PATCH` and `DELETE`, so that
rules limited to one method are exercised too. A route with parameters is probed with several values (numbers,
words, dates, the branches of its requirement), as a rule may cover only some of them. See [Limits](#limits) for what the probes do not reproduce.

## Checks

| Check | Severity | Meaning |
|---|---|---|
| `public_mutation` | high | A `POST`, `PUT`, `PATCH` or `DELETE` route is reachable anonymously. |
| `partially_protected` | high / medium | An `access_control` rule protects some values of a route parameter and leaves others public: `^/doc/\d+$` covers `/doc/1`, not the `/doc/abc` that `/doc/{slug}` also serves. High when the route is a `POST`, `PUT`, `PATCH` or `DELETE`. |
| `public_route` | medium / low | Reachable anonymously; medium when the route accepts every method, `POST` included. |
| `dead_access_control` | medium | An `access_control` rule matches no route: it protects nothing. Typical cause: a route placeholder such as `^/{_locale}/admin` in a path, which is a regular expression. Reported as info when the rule depends on the client IP, the port or a custom matcher, which probes do not reproduce. |
| `inconsistent` | low | `#[IsGranted]` on a route outside any secured firewall: access is always denied. |
| `body_check_only` | info | Protected only by a check inside the controller body, which the audit cannot verify. |
| `unresolved` | info | The route could not be probed, or its controller is a service id: check it by hand. |

## Installation

```bash
composer require --dev marilenarm/security-audit-bundle
```

```php
// config/bundles.php
return [
    // ...
    MarilenaRM\SecurityAuditBundle\MarilenaRMSecurityAuditBundle::class => ['dev' => true, 'test' => true],
];
```

## Usage

Run it in the environment you deploy, as `access_control` may differ per environment. With the bundle
enabled in `dev` and `test` only, `test` is the closest:

```bash
php bin/console security:audit --env=test
php bin/console security:audit --show-routes          # also print the route × access matrix
php bin/console security:audit --format=json          # for tooling
php bin/console security:audit --fail-on=high         # only high findings fail (default: medium)
```

The command exits with 1 when a finding of the `--fail-on` severity or higher is not in the baseline,
which is what a CI job needs.

### Confirming with a running instance

The static audit cannot see protections that live outside the controller and the security configuration: a
`kernel.request` listener, a base controller method that throws without a user. `--probe` sends each route the
static audit does not show as protected an anonymous `GET` request, to a running instance of the application:

```bash
php bin/console security:audit --probe=http://localhost:8000
```

- `2xx`: the route is reachable. A public or partially protected finding is confirmed; a route the audit could not judge becomes `public_route`.
- `401`, `403` or a redirect to the login page: access was denied. The finding says so but keeps its severity:
  a firewall in front of the application, an IP filter or a redirect sent after the action ran look the same.
  If the route is protected by code the audit cannot read, declare the check with `#[IsGranted]` or
  `access_control`, or accept the finding in the baseline. A redirect counts as a login page when it stays on
  the same host and its path matches `--probe-login-pattern` (default `#/login/?$#`).
- Anything else (another redirect, a `404` for a made-up parameter, a `5xx`) proves nothing, and the finding says so.

Only `GET` requests are sent, with the bundle's own HTTP client: no cookies, no credentials (a base URL containing
some is refused), no redirects followed. A route the static audit could not judge that answers `2xx` becomes a
`public_route` finding, so a baseline used with `--probe` must be generated with `--probe` too.
`POST`, `PUT`, `PATCH` and `DELETE` routes keep their static verdict. Point it at a local or staging instance,
never production: a `GET` route that wrongly changes data would run.

### Baseline

Some routes are public by design: the login page, a password reset form. Record the findings you have
reviewed once, then only new ones fail the audit:

```bash
php bin/console security:audit --generate-baseline=security-audit-baseline.json
php bin/console security:audit --baseline=security-audit-baseline.json
```

Findings are matched by route name (or rule content) and method, not by position, so reordering routes
or rules does not invalidate the baseline. Add a `"reason"` key to an entry to record why it is accepted.

## Configuration

```yaml
# config/packages/marilena_rm_security_audit.yaml
marilena_rm_security_audit:
    # Methods whose call in a controller body counts as an access check. List only methods that deny
    # access themselves: isGranted() returns a boolean and proves nothing on its own.
    # Add your own guards, such as a base controller method that throws without a user.
    access_check_methods: [denyAccessUnlessGranted, createAccessDeniedException]
```

## Limits

- Voters and `#[IsGranted]` expressions are opaque: the audit sees that a check exists, not that it is right.
- An `access_control` rule with `allow_if` is not evaluated: routes it covers are reported as `unresolved`.
- Probes use the router's request context host (`localhost` on the CLI unless `router.request_context.host`
  is set) for routes without a host requirement, and come from a public client IP. Firewalls or rules bound
  to another host, an IP range or a port are not exercised; such rules are reported as info, not as dead.
- Parameter values are samples: a rule that leaves out a value the audit does not try is not detected. In
  particular, the URL without an optional trailing parameter (`/doc` for `/doc/{slug}`) is not probed.
- `requires_channel` is not checked, and route `condition`s are ignored: the probe is built from the route,
  not run through the router.
- Checks made in `kernel.request` listeners, in services called by the controller, or by API Platform's
  `security` option are not seen statically; `--probe` catches them for `GET` routes.
- Controllers declared by service id (`app.controller::run`) are reported as `unresolved`.
- CSRF protection is out of scope.

## License

MIT
