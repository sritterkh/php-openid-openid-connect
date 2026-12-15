<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Request;

/**
 * Values of the "prompt" parameter (OpenID Connect Core 1.0, section 3.1.2.1; Initiating User Registration via
 * OpenID Connect 1.0 for "create").
 */
enum Prompt: string
{
    case None = 'none';
    case Login = 'login';
    case Consent = 'consent';
    case SelectAccount = 'select_account';
    /** Asks the provider to show the registration page instead of the login page. */
    case Create = 'create';
}
