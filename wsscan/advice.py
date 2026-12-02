"""Short, plain-language fix advice for each finding type."""

ADVICE = {
    "xss": "Encode user input before writing it into the page (HTML-encode in page text, "
           "attribute-encode inside attributes) and add a Content-Security-Policy.",
    "sqli": "Use prepared statements (parameterised queries) instead of building SQL from user "
            "input, and do not show database error messages to users.",
    "header:content-security-policy": "Add a Content-Security-Policy header that only allows "
                                      "scripts from trusted sources.",
    "header:x-frame-options": "Add X-Frame-Options: DENY (or a CSP frame-ancestors rule) so the "
                              "site cannot be framed by other sites.",
    "header:x-content-type-options": "Add X-Content-Type-Options: nosniff.",
    "header:referrer-policy": "Add a Referrer-Policy header, for example strict-origin-when-cross-origin.",
    "header:permissions-policy": "Add a Permissions-Policy header that turns off browser features "
                                 "the site does not use.",
    "header:strict-transport-security": "Add Strict-Transport-Security so browsers only use HTTPS.",
    "header:version-disclosure": "Remove version numbers from the Server and X-Powered-By headers.",
    "cookie:httponly": "Set the HttpOnly flag on this cookie so scripts cannot read it.",
    "cookie:secure": "Set the Secure flag so the cookie is only sent over HTTPS.",
    "cookie:samesite": "Set SameSite=Lax (or Strict) on this cookie to limit cross-site requests.",
}


def advice_for(check, probe):
    return ADVICE.get(check) or ADVICE.get(probe, "Review this finding by hand.")
