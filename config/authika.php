<?php

return [
    // Trusted configuration of one realm. Without an issuer nothing is registered.
    'issuer' => env('AUTHIKA_ISSUER'),
    'audience' => env('AUTHIKA_AUDIENCE'),
    'client_secret' => env('AUTHIKA_CLIENT_SECRET'),
    // Exactly the registered address. Its path becomes the callback route.
    'redirect_uri' => env('AUTHIKA_REDIRECT_URI'),
    'scope' => 'openid',

    'login_path' => '/login',
    'logout_path' => '/logout',
    // Follows a sign-in and a sign-out.
    'home_path' => '/',
    // Registered address. When set, a sign-out also ends the browser session at the issuer.
    'sign_out_uri' => null,

    // Seconds until a new sign-in is needed. A sign-out elsewhere takes effect here only after it.
    'lifetime' => 3600,
    // Cache store for public keys and pending sign-ins, or null for the default one.
    'cache' => null,
    // Limit for each request to the issuer in seconds.
    'timeout' => 3.0,
];
