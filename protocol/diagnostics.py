"""Project protocol failures into public enums and short, redacted SMS feedback."""
import re
from urllib.parse import urlsplit

STAGES = {
    '/oauth/authorize': 'authorize',
    '/api/accounts/authorize/continue': 'login',
    '/api/accounts/password/verify': 'password',
    '/api/accounts/mfa/issue_challenge': 'mfa_issue',
    '/api/accounts/mfa/verify': 'mfa_verify',
    '/api/accounts/email-otp/validate': 'email_verify',
    '/api/accounts/email-otp/send': 'email_send',
    '/api/accounts/add-phone/send': 'phone_send',
    '/api/accounts/phone-otp/validate': 'phone_verify',
    '/api/accounts/passwordless/send-otp': 'email_send',
    '/api/accounts/workspace/select': 'workspace',
    '/api/accounts/organization/select': 'organization',
    '/oauth/token': 'token_exchange',
    '/backend-api/accounts/logout_all': 'logout',
    '/backend-api/accounts/change_email/begin': 'change_begin',
    '/backend-api/accounts/change_email/verify': 'change_verify',
    '/api/auth/csrf': 'web_csrf',
    '/api/auth/signin/openai': 'web_signin',
    '/api/auth/session': 'web_session',
}
REASONS = {
    'invalid_username_or_password': ('password', 'password_rejected'),
    'invalid_credentials': ('password', 'password_rejected'),
    'invalid_password': ('password', 'password_rejected'),
    'account_deactivated': ('account', 'account_deactivated'),
    'account_deleted': ('account', 'account_deactivated'),
    'account_banned': ('account', 'account_deactivated'),
    'phone_number_invalid': ('phone', 'phone_number_invalid'),
    'invalid_phone_number': ('phone', 'phone_number_invalid'),
    'phone_number_in_use': ('phone', 'phone_number_in_use'),
    'phone_max_usage_exceeded': ('phone', 'phone_max_usage_exceeded'),
    'phone_recently_used': ('phone', 'phone_recently_used'),
    'phone_carrier_unknown': ('phone', 'phone_carrier_unknown'),
    'voip_phone_disallowed': ('phone', 'phone_voip_disallowed'),
    'phone_voip_disallowed': ('phone', 'phone_voip_disallowed'),
    'landline_disallowed': ('phone', 'phone_landline_disallowed'),
    'landline_not_supported': ('phone', 'phone_landline_disallowed'),
    'phone_landline_disallowed': ('phone', 'phone_landline_disallowed'),
    'phone_suspended': ('phone', 'phone_suspended'),
    'phone_account_conflict': ('phone', 'phone_account_conflict'),
    'add_phone_method_not_available': ('phone', 'phone_method_unavailable'),
    'phone_method_unavailable': ('phone', 'phone_method_unavailable'),
    'fraud_guard': ('phone', 'phone_fraud_guard'),
    'phone_fraud_guard': ('phone', 'phone_fraud_guard'),
    'verify_geo_block': ('phone', 'phone_geo_blocked'),
    'phone_geo_blocked': ('phone', 'phone_geo_blocked'),
    'max_verify_attempts': ('phone', 'phone_attempts_exhausted'),
    'max_check_attempts': ('phone', 'phone_attempts_exhausted'),
    'phone_attempts_exhausted': ('phone', 'phone_attempts_exhausted'),
    'preauth_cookie_invalid': ('phone', 'session_expired'),
    'phone_code_invalid': ('phone', 'phone_code_invalid'),
    'phone_code_expired': ('phone', 'phone_code_expired'),
    'session_expired': ('phone', 'session_expired'),
    'mfa_totp_secret_required': ('mfa', 'mfa_secret_missing'),
    'mfa_totp_factor_not_available': ('mfa', 'mfa_factor_missing'),
    'mfa_totp_provider_invalid': ('mfa', 'mfa_provider_invalid'),
    'mfa_totp_code_unavailable': ('mfa', 'mfa_code_unavailable'),
    'mfa_totp_verification_failed': ('mfa', 'mfa_verification_failed'),
    'mfa_primary_factor_required': ('human', 'primary_factor_required'),
    'phone_required': ('human', 'phone_required'),
    'phone_challenge_invalid': ('human', 'phone_challenge_invalid'),
    'phone_send_failed': ('phone', 'phone_send_failed'),
    'phone_verify_failed': ('phone', 'phone_verify_failed'),
    'phone_forbidden': ('phone', 'phone_forbidden'),
    'add_phone_requires_sms_client': ('human', 'phone_required'),
    'session_login_required': ('human', 'session_login_required'),
    'email_otp_requires_mail_client': ('human', 'email_code_required'),
    'email_otp_client_required': ('human', 'email_code_required'),
    'email_otp_stopped_by_policy': ('human', 'email_code_stopped'),
    'email_otp_provider_required': ('human', 'email_code_required'),
    'email_otp_verification_failed': ('human', 'email_verification_failed'),
    'oauth_cloudflare_challenge': ('human', 'security_challenge'),
    'token_exchange_failed': ('protocol', 'token_exchange_failed'),
    'choose_account_failed': ('protocol', 'account_selection_failed'),
    'about_you_failed': ('human', 'profile_required'),
    'oauth_callback_not_found': ('protocol', 'callback_missing'),
    'oauth_callback_timeout': ('protocol', 'callback_hops_exhausted'),
    'login_continue_failed': ('protocol', 'login_continue_failed'),
    'invalid_state': ('state', 'state_mismatch'),
    'oauth_state_mismatch': ('state', 'state_mismatch'),
    'callback_state_mismatch': ('state', 'state_mismatch'),
    'state': ('state', 'state_mismatch'),
    'workspace': ('workspace', 'workspace_unmatched'),
    'fallback_identity': ('fallback_identity', 'identity_unconfirmed'),
}

PHONE_REASONS = {reason for _, reason in REASONS.values() if reason.startswith('phone_')} | {'session_expired'}

PHONE_KNOWN_CODES = {
    'phone_number_invalid',
    'invalid_phone_number',
    'phone_number_in_use',
    'phone_max_usage_exceeded',
    'phone_recently_used',
    'phone_carrier_unknown',
    'voip_phone_disallowed',
    'landline_disallowed',
    'landline_not_supported',
    'fraud_guard',
    'verify_geo_block',
    'max_verify_attempts',
    'max_check_attempts',
    'invalid_state',
    'invalid_auth_step',
    'preauth_cookie_invalid',
    'phone_account_conflict',
    'phone_suspended',
    'add_phone_method_not_available',
    'phone_number_not_supported',
    'phone_verification_rate_limited',
    'rate_limit_exceeded',
    'too_many_requests',
    'wrong_phone_otp_code',
    'incorrect_code',
    'expired_code',
    'invalid_input',
}


def body_error_code(body):
    body = body if isinstance(body, dict) else {}
    error = body.get('error')
    detail = body.get('detail')
    fields = [item for item in (error, detail, body) if isinstance(item, dict)]

    def first(*keys):
        return next((item[key].strip() for item in fields for key in keys
                     if isinstance(item.get(key), str) and item[key].strip()), '')

    code = first('code', 'error_code')
    if isinstance(error, str) and re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_.-]*', error):
        code = code or error
    return code or first('type')


def canonical_phone_reason(code, fallback='phone_send_failed'):
    if code in {'invalid_state', 'invalid_auth_step', 'preauth_cookie_invalid'}:
        return 'session_expired'
    mapped = REASONS.get(code)
    if mapped and mapped[1] in PHONE_REASONS:
        return mapped[1]
    return {
        'phone_number_not_supported': 'phone_number_invalid',
        'phone_verification_rate_limited': 'rate_limited',
    }.get(code, fallback)


def phone_send_reason(status, body):
    code = body_error_code(body)
    if code in PHONE_KNOWN_CODES or code in REASONS:
        reason = canonical_phone_reason(code)
        if reason != 'phone_send_failed':
            return reason
    if status == 429:
        return 'rate_limited'
    if status == 403:
        return 'phone_forbidden'
    return 'phone_send_failed'


def phone_verify_reason(status, body):
    code = body_error_code(body)
    text = ' '.join(str((body or {}).get(k, '')) for k in ('error', 'detail', 'message')).lower() if isinstance(body, dict) else ''
    if code in {'wrong_phone_otp_code', 'incorrect_code', 'invalid_input', ''}:
        if 'expired' in text:
            return 'phone_code_expired'
        if status in {400, 401, 403, 422}:
            return 'phone_code_invalid'
    if code in {'expired_code', 'otp_expired'}:
        return 'phone_code_expired'
    if code in {'max_verify_attempts', 'max_check_attempts'}:
        return 'phone_attempts_exhausted'
    if code in PHONE_KNOWN_CODES or code in REASONS:
        reason = canonical_phone_reason(code, 'phone_verify_failed')
        if reason != 'phone_verify_failed':
            return reason
    if status == 429:
        return 'rate_limited'
    if status in {401, 403}:
        return 'phone_code_invalid'
    return 'phone_verify_failed'


def stage_for_url(url):
    try:
        parsed = urlsplit(url)
        if parsed.scheme == 'https' and parsed.netloc == 'sentinel.openai.com' and parsed.path == '/backend-api/sentinel/req':
            return 'sentinel'
        if parsed.scheme == 'https' and parsed.netloc == 'chatgpt.com':
            return STAGES.get(parsed.path, 'web_home' if parsed.path == '/' else 'web_callback' if parsed.path == '/api/auth/callback/openai' else 'unknown')
        if parsed.scheme != 'https' or parsed.netloc != 'auth.openai.com':
            return 'unknown'
        path = parsed.path
        if path in STAGES:
            return STAGES[path]
        if path.startswith('/mfa-challenge'):
            return 'mfa_factor'
        if path in {'/api/accounts/mfa/list', '/api/accounts/mfa/factors'}:
            return 'mfa_factor'
        if path.startswith('/email-verification'):
            return 'email_verify'
        if path.startswith('/add-phone') or path.startswith('/phone-verification'):
            return 'phone'
        if path.startswith('/log-in'):
            return 'login'
        if path.startswith('/sign-in-with-chatgpt/'):
            return 'consent'
    except (TypeError, ValueError):
        pass
    return 'unknown'


def sms_send_failure(status, body, secrets):
    """Only display structured API errors. Never fall back to raw HTTP content."""
    body = body if isinstance(body, dict) else {}
    error, detail = body.get("error"), body.get("detail")
    fields = [item for item in (error, detail, body) if isinstance(item, dict)]

    def first(*keys):
        return next((item[key].strip() for item in fields for key in keys
                     if isinstance(item.get(key), str) and item[key].strip()), "")

    code = first("code", "error_code")
    message = first("message", "error_description", "description", "reason")
    if isinstance(error, str) and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]*", error):
        code = code or error
    if not message:
        message = next((s for s in (detail, error) if isinstance(s, str) and s != code), "")
    code = code or first("type")
    # Do not scan or copy arbitrary response-sized strings into the UI.
    if len(message) > 4096:
        message = ""
    blocked = re.search(
        r"rate[_ -]?limit|too[_ -]many[_ -](requests|attempts|phone verification)|invalid[_ -](auth[_ -]step|state|session)"
        r"|session.{0,30}(expired|invalid|no longer valid)|captcha|security_challenge|access_denied",
        " ".join((code, first("type"), message)), re.I,
    )
    retry = not blocked and (
        status in {400, 409, 422} or (status == 200 and bool(error))
        or (500 <= status < 600 and code == 'phone_verification_send_failed')
    )
    if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,63}", code) or re.search(r"\d{6}|^sk-|^eyJ", code):
        code = ""
    for secret in secrets:
        if secret:
            message = message.replace(secret, "***")
            if secret in code:
                code = ""
    message = " ".join(message.split())
    message = re.sub(r"https?://\S+|(?<!\S)\S+@\S+|\bsk-[\w-]+", "***", message, flags=re.I)
    if re.search(r"[<>{}\x00-\x1f\u202a-\u202e\u2066-\u2069]|://|@|bearer|cookie|authorization|password|token|secret"
                 r"|(?:state|code|session|verifier)\s*[:=]|[a-zA-Z0-9_-]{32,}", message, re.I):
        message = ""
    message = re.sub(r"\+?(?:\d[ ().-]*){5,}\d", "***", message)
    summary = " · ".join(part for part in (f"HTTP {status}", code, message[:300]) if part)
    return summary, retry


def transport_reason(exc):
    # Exception messages can include proxy authentication and authorization URLs.
    code = getattr(exc, 'code', None)
    if code == 28 or isinstance(exc, TimeoutError):
        return 'request_timeout'
    if code in {5, 6}:
        return 'dns_failed'
    if code in {35, 51, 58, 60}:
        return 'tls_failed'
    if code in {7, 56, 97} or isinstance(exc, ConnectionError):
        return 'connection_failed'
    return 'transport_failed'


def describe_failure(result=None, *, attempt=None, exception=None):
    result = result if isinstance(result, dict) else {}
    attempt = attempt if isinstance(attempt, dict) else {}
    reason = result.get('error')
    reason = reason.lower() if isinstance(reason, str) else ''
    status = attempt.get('httpStatus')
    status = status if type(status) is int and 100 <= status <= 599 else None
    stage = attempt.get('stage', 'unknown')
    if not isinstance(stage, str) or stage not in {*STAGES.values(), 'mfa_factor', 'consent', 'phone', 'web_home', 'web_callback', 'sentinel', 'unknown'}:
        stage = 'unknown'
    if stage == 'unknown':
        protocol = result.get('oauth_protocol')
        page = protocol.get('last_page_type') if isinstance(protocol, dict) else result.get('page_type')
        stage = {'log-in': 'login', 'mfa-challenge': 'mfa_factor', 'email-verification': 'email_verify', 'workspace': 'workspace', 'organization': 'organization', 'consent': 'consent', 'edge-challenge': 'authorize', 'add-phone': 'phone'}.get(page, 'unknown') if isinstance(page, str) else 'unknown'
    if reason in {'fallback_identity', 'state', 'invalid_state'}:
        stage = 'identity' if reason == 'fallback_identity' else 'callback'
    if reason in {'phone_required', 'add_phone_requires_sms_client', 'phone_challenge_invalid'}:
        stage = 'phone'
    if reason == 'session_login_required':
        stage = 'login'
    code, detail = 'protocol', 'upstream_unknown'
    if status == 429 or reason in {'rate_limit_exceeded', 'too_many_requests', 'phone_verification_rate_limited'}:
        code, detail = 'limited', 'rate_limited'
    elif exception is not None or attempt.get('transport'):
        safe_transport = attempt.get('transport')
        if not isinstance(safe_transport, str) or safe_transport not in {'request_timeout', 'dns_failed', 'tls_failed', 'connection_failed', 'transport_failed'}:
            safe_transport = 'transport_failed'
        code, detail = 'proxy', transport_reason(exception) if exception is not None else safe_transport
    elif reason in REASONS:
        code, detail = REASONS[reason]
    elif re.fullmatch(r'mfa_issue_challenge_http_[1-5][0-9]{2}', reason):
        code, detail = 'mfa', 'mfa_issue_failed'
    elif re.fullmatch(r'mfa_totp_rejected_[1-5][0-9]{2}', reason):
        code, detail = 'mfa', 'mfa_code_rejected'
    elif re.fullmatch(r'email_otp_rejected_[1-5][0-9]{2}', reason):
        code, detail = 'human', 'email_code_rejected'
    elif reason in {'invalid_otp', 'invalid_totp', 'invalid_code', 'invalid_verification_code', 'otp_expired', 'totp_invalid'} and stage == 'mfa_verify':
        code, detail = 'mfa', 'mfa_code_rejected'
    elif stage == 'mfa_issue':
        code, detail = 'mfa', 'mfa_issue_failed'
    elif stage == 'mfa_verify':
        code, detail = 'mfa', 'mfa_verification_failed'
    elif status is not None and status >= 500:
        detail = 'upstream_unavailable'
    elif status is not None and status >= 400:
        detail = 'http_rejected'
    if detail in PHONE_REASONS and stage not in {'phone_send', 'phone_verify'}:
        stage = 'phone'
    if re.fullmatch(r'(?:mfa_issue_challenge_http|mfa_totp_rejected|email_otp_rejected)_[1-5][0-9]{2}', reason):
        status = int(reason.rsplit('_', 1)[1])
        if status == 429:
            code, detail = 'limited', 'rate_limited'
    return {'code': code, 'diagnostic': {'stage': stage, 'reason': detail, 'httpStatus': status}}
