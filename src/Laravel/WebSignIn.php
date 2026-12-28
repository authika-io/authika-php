<?php
declare(strict_types=1);

namespace Authika\Laravel;

use Authika\Identity;
use Authika\IssuerUnavailable;
use Authika\LoginRejected;
use Authika\Session;
use Authika\SignIn;
use Closure;
use Illuminate\Http\Request;
use InvalidArgumentException;
use Symfony\Component\HttpFoundation\Response;

/** The routes and the middleware "authika" of an application with server-side sessions. */
final class WebSignIn
{
    private const HANDLE = 'authika.handle';
    private const SESSION = 'authika.session';

    /** @internal Registered by the service provider. */
    public function __construct(private readonly SignIn $signIn, private readonly array $config)
    {
        foreach (['login_path', 'logout_path', 'home_path'] as $name) {
            // Browsers read // and /\ as another host.
            if (!preg_match('~^/([!-.0-\[\]-\~][!-\[\]-\~]*)?$~D', $config[$name])) {
                throw new InvalidArgumentException('Invalid sign-in options');
            }
        }
        if (!is_int($config['lifetime']) || $config['lifetime'] < 1) {
            throw new InvalidArgumentException('Invalid sign-in options');
        }
        if ($config['sign_out_uri'] !== null) {
            SignIn::redirect($config['sign_out_uri']);
        }
    }

    public function login(Request $request): Response
    {
        try {
            $start = $this->signIn->start();
        } catch (IssuerUnavailable $error) {
            return self::refuse($error);
        }
        $request->session()->put(self::HANDLE, $start->handle);
        return self::redirect($start->url);
    }

    public function callback(Request $request): Response
    {
        try {
            $session = $this->signIn->finish($request->session()->pull(self::HANDLE),
                (string) $request->server('QUERY_STRING'));
        } catch (LoginRejected|IssuerUnavailable $error) {
            return self::refuse($error);
        }
        // A new and empty session, so that nobody can fix or fill it in advance.
        $request->session()->invalidate();
        $request->session()->regenerateToken();
        $request->session()->put(self::SESSION,
            ['saved' => $session->save(), 'until' => time() + $this->config['lifetime']]);
        return self::redirect($this->config['home_path']);
    }

    public function logout(Request $request): Response
    {
        $address = $this->config['home_path'];
        $session = $this->session($request);
        $request->session()->invalidate();
        $request->session()->regenerateToken();
        // The local session is gone, also when the issuer does not answer.
        try {
            $session?->signOut();
        } catch (LoginRejected|IssuerUnavailable) {
        }
        try {
            if ($session !== null && $this->config['sign_out_uri'] !== null) {
                $address = $session->signOutUrl($this->config['sign_out_uri']);
            }
        } catch (IssuerUnavailable) {
        }
        return self::redirect($address);
    }

    /**
     * Return the whole session, for example for its access token. Do not refresh
     * it, because another request can use the same one.
     */
    public function session(Request $request): ?Session
    {
        $entry = $request->session()->get(self::SESSION);
        try {
            return is_array($entry) && $entry['until'] > time() ? $this->signIn->resume($entry['saved']) : null;
        } catch (LoginRejected) {
            return null;
        }
    }

    /**
     * The middleware. It adds the Identity to the request attributes, sends
     * browsers without a session to the login path and answers everyone else with 401.
     */
    public function handle(Request $request, Closure $next): mixed
    {
        $session = $this->session($request);
        if ($session !== null) {
            $request->attributes->set(Identity::class, $session->identity);
            return $next($request);
        }
        if (in_array($request->getMethod(), ['GET', 'HEAD'], true)
            && str_contains((string) $request->headers->get('Accept'), 'text/html')) {
            return self::redirect($this->config['login_path']);
        }
        return self::text('Sign-in required', 401);
    }

    private static function redirect(string $address): Response
    {
        return new Response('', 303, ['Location' => $address, 'Cache-Control' => 'no-store']);
    }

    private static function refuse(LoginRejected|IssuerUnavailable $error): Response
    {
        return $error instanceof LoginRejected ? self::text('Sign-in failed', 403)
            : self::text('Sign-in is unavailable', 503);
    }

    private static function text(string $message, int $status): Response
    {
        return new Response($message, $status, ['Content-Type' => 'text/plain', 'Cache-Control' => 'no-store']);
    }
}
