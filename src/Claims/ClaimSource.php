<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdConnect\Claims;

/**
 * Where claims come from: the ID token, the UserInfo response or the access token (if it is a JWT, RFC 9068, and
 * reading it is enabled).
 */
enum ClaimSource: string
{
    case IdToken = 'id_token';
    case UserInfo = 'userinfo';
    case AccessToken = 'access_token';
}
