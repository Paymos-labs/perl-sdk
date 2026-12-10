use 5.020;
use strict;
use warnings;
use utf8;

use JSON::PP ();
use Test::More;
use WebService::Paymos;
use WebService::Paymos::Error;

# 1. RFC 9457 ProblemDetails flat conformance vector (409 Conflict)
{
    my $body = JSON::PP::encode_json({
        type   => 'about:blank',
        title  => 'Conflict',
        status => 409,
        detail => 'Conflict.',
        code   => 'conflict',
        field  => 'client_request_id',
    });

    my $err = WebService::Paymos::Error->from_http_response(
        409,
        $body,
        { 'X-Request-Id' => 'req_01JFLAT' },
    );

    isa_ok($err, 'WebService::Paymos::Error');
    is($err->status, 409, 'status parsed');
    is($err->code, 'conflict', 'code parsed');
    is($err->field, 'client_request_id', 'field parsed');
    is($err->detail, 'Conflict.', 'detail parsed');
    is($err->type, 'about:blank', 'type parsed');
    is($err->title, 'Conflict', 'title parsed');
    is($err->request_id, 'req_01JFLAT', 'X-Request-Id header parsed case-insensitively');
    is($err->category, 'conflict', 'category maps 409 -> conflict');
    is($err->is_retryable, 0, '409 is not retryable');
    is_deeply($err->errors, [], 'flat error has empty errors arrayref');
    like("$err", qr/HTTP 409 conflict/, 'stringification includes status and code');
    like("$err", qr/field: client_request_id/, 'stringification includes field');
    like("$err", qr/request_id: req_01JFLAT/, 'stringification includes request_id');
}

# 2. RFC 9457 ProblemDetails multi-error conformance vector (400 Validation Failed)
{
    my $body = JSON::PP::encode_json({
        type   => 'about:blank',
        title  => 'Bad Request',
        status => 400,
        detail => 'Validation failed.',
        code   => 'validation_failed',
        errors => [
            {
                code    => 'field_required',
                field   => 'address',
                message => 'Required.',
            },
        ],
    });

    my $err = WebService::Paymos::Error->from_http_response(400, $body, {});
    is($err->status, 400, '400 status');
    is($err->code, 'validation_failed', 'validation_failed code');
    is($err->category, 'validation', 'category maps 400 -> validation');
    is(scalar @{ $err->errors }, 1, '1 nested validation error');
    is($err->errors->[0]{field}, 'address', 'nested error field');
    is($err->errors->[0]{code}, 'field_required', 'nested error code');
    is($err->errors->[0]{message}, 'Required.', 'nested error message');
}

# 3. SvUTF8=1 Unicode ProblemDetails body preserved cleanly (HIGH-2)
{
    my $unicode_json = '{"type":"about:blank","title":"Bad Request","status":400,"detail":"Оплата Café не найдена","code":"unicode_detail"}';
    utf8::upgrade($unicode_json);
    ok(utf8::is_utf8($unicode_json), 'ProblemDetails body has SvUTF8=1');

    my $err = WebService::Paymos::Error->from_http_response(400, $unicode_json, {});
    is($err->code, 'unicode_detail', 'SvUTF8=1 ProblemDetails JSON code parsed');
    is($err->detail, 'Оплата Café не найдена', 'SvUTF8=1 ProblemDetails JSON Unicode detail preserved');
}

# 4. Retry-After parsing (integer, HTTP-date, leading zero, overflow) & retryable categories
{
    my $err429 = WebService::Paymos::Error->from_http_response(
        429,
        '{"type":"about:blank","title":"Too Many Requests","status":429,"detail":"Slow down","code":"rate_limited"}',
        { 'retry-after' => '15' },
    );
    is($err429->category, 'rate_limit', '429 category is rate_limit');
    is($err429->retry_after, 15, 'retry_after parsed as integer seconds');
    is($err429->is_retryable, 1, '429 is retryable');

    is(WebService::Paymos::Error::parse_retry_after('05', 1700000000), undef, 'Leading-zero Retry-After rejected');
    is(WebService::Paymos::Error::parse_retry_after('9' x 400, 1700000000), undef, '400-digit overflow Retry-After rejected');
    is(
        WebService::Paymos::Error::parse_retry_after('Tue, 14 Nov 2023 22:13:50 GMT', 1700000000),
        30,
        'RFC 9110 GMT HTTP-date Retry-After parsed',
    );

    my $err503 = WebService::Paymos::Error->from_http_response(503, 'Service Unavailable', {});
    is($err503->category, 'unavailable', '503 category is unavailable');
    is($err503->is_retryable, 1, '503 is retryable');
    is($err503->detail, 'Service Unavailable', 'plain-text error body preserved as detail');
}

# 5. Deep secret redaction: truncation boundary, underscore prefixes, \u00XX escapes, nested keys/values (HIGH-1)
{
    my $secret   = 'custom_raw_secret_value_XYZ987';
    my $whsecret = 'whsec_very_secret_token_999';

    # Secret straddling byte 256 in raw non-JSON body MUST be scrubbed BEFORE truncation
    my $boundary_body = ('x' x 244) . $secret . ' tail_text';
    my $boundary_err  = WebService::Paymos::Error->from_http_response(502, $boundary_body, {}, [$secret]);
    unlike($boundary_err->detail, qr/custom_raw/, 'Secret straddling byte-256 truncation boundary fully redacted');
    like($boundary_err->detail, qr/\[REDACTED\]/, 'Boundary body shows [REDACTED] marker');

    # Underscore-prefixed / alphanumeric-prefixed tokens (no \b bypass)
    my $prefix_text = WebService::Paymos::Error->redact('foo_sk_live_abc123 bar1whsec_tok999 baz_sk_test_xyz');
    unlike($prefix_text, qr/sk_live_|sk_test_|whsec_/, 'Underscore and alphanumeric prefixed secret tokens redacted');

    # JSON \u00XX escaped secrets in malformed JSON body
    my $escaped_body = '{"broken": "\u0073k_live_\u0061bc123", "\u0077hsec_leak99": true';
    my $escaped_err  = WebService::Paymos::Error->from_http_response(500, $escaped_body, {}, []);
    unlike($escaped_err->detail, qr/sk_live_|whsec_|abc123|leak99/, 'JSON \\u00XX escaped secrets decoded and redacted');

    # Multi-level \u005cu00XX escape bypass regression tests (HIGH-2)
    my $multi_redacted = WebService::Paymos::Error->redact('\u005cu0073k_live_secret123');
    unlike($multi_redacted, qr/sk_live_|secret123/, 'Error->redact collapses \\u005cu0073k_live_ multi-level escape');
    is($multi_redacted, '[REDACTED]', 'Multi-level escaped sk_live_ token fully redacted');

    my $deep_redacted = WebService::Paymos::Error->redact('\u005cu005cu005cu0073k_live_deep999');
    unlike($deep_redacted, qr/sk_live_|deep999/, '4-level nested escape collapses and redacts');

    my $custom_sec = 'my_custom_secret_token_99999';
    my $c_json = WebService::Paymos->new(
        api_key     => 'pk_test_multi',
        api_secret  => $custom_sec,
        max_retries => 0,
        transport   => sub {
            return {
                status  => 500,
                content => '{"type":"about:blank","title":"Err","status":500,"code":"err","detail":"Leak: \\u005cu006dy_custom_secret_token_99999"}',
                headers => {},
            };
        },
    );
    eval { $c_json->get_invoice('inv_multi_json') };
    my $e_json = $@;
    isa_ok($e_json, 'WebService::Paymos::Error');
    unlike($e_json->detail, qr/\Q$custom_sec\E|y_custom_secret/, 'Valid JSON multi-level \\u005cu006d escape of custom api_secret redacted');
    like($e_json->detail, qr/Leak: \[REDACTED\]/, 'Valid JSON multi-level escape replaced with [REDACTED]');

    my $c_raw = WebService::Paymos->new(
        api_key     => 'pk_test_multi',
        api_secret  => $custom_sec,
        max_retries => 0,
        transport   => sub {
            return {
                status  => 502,
                content => ('x' x 240) . '\u005cu006dy_custom_secret_token_99999' . ' tail',
                headers => {},
            };
        },
    );
    eval { $c_raw->get_invoice('inv_multi_raw') };
    my $e_raw = $@;
    isa_ok($e_raw, 'WebService::Paymos::Error');
    unlike($e_raw->detail, qr/\Q$custom_sec\E|y_custom_secret|my_custom/, 'Raw 502 multi-level \\u005cu006d escape straddling byte 256 redacted');
    like($e_raw->detail, qr/\[REDACTED\]/, 'Raw 502 multi-level escape shows [REDACTED]');

    # Recursive nested hashes, arrays, AND hash keys in errors[]
    my $nested_err = WebService::Paymos::Error->new(
        status         => 400,
        code           => 'validation_failed',
        detail         => 'Nested test',
        errors         => [
            {
                "key_$secret" => [ { inner => "val_$whsecret", deep => [ "sk_live_nested99" ] } ],
            },
        ],
        redact_secrets => [ $secret, $whsecret ],
    );
    my $json_dump = JSON::PP::encode_json($nested_err->errors);
    unlike($json_dump, qr/\Q$secret\E|\Q$whsecret\E|sk_live_nested99/, 'Recursive nested keys and values in errors[] redacted');
    like($json_dump, qr/key_\[REDACTED\]/, 'Hash key containing secret redacted');
}

# 6. Stack-frame leak guard: api_secret must NEVER appear in any Perl subroutine @_ stack frame (HIGH-1)
{
    my $stack_secret = 'ultra_private_stack_secret_777888';
    my @leaked_frames;

    my $client = WebService::Paymos->new(
        api_key     => 'pk_test_stackguard',
        api_secret  => $stack_secret,
        max_retries => 0,
        transport   => sub {
            return {
                status  => 500,
                content => ('z' x 250) . $stack_secret . ' and foo_sk_live_leak123 and \u0073k_live_esc456',
                headers => {},
            };
        },
    );

    {
        local $SIG{__DIE__} = sub {
            my $level = 0;
            while (1) {
                my @frame;
                {
                    package DB;
                    @frame = caller($level);
                }
                last unless @frame;
                for my $arg (@DB::args) {
                    next unless defined $arg && !ref($arg);
                    if (index("$arg", $stack_secret) >= 0) {
                        push @leaked_frames, "$frame[3] ($frame[1]:$frame[2])";
                    }
                }
                $level++;
            }
        };
        eval { $client->get_invoice('inv_stack_test') };
    }
    my $caught = $@;
    isa_ok($caught, 'WebService::Paymos::Error', 'Error thrown on 500');
    is_deeply(\@leaked_frames, [], 'api_secret NEVER appeared in any Perl call stack @_ frame');
    unlike($caught->detail, qr/ultra_private_stack|sk_live_leak123|sk_live_esc456/, 'Client non-JSON 500 scrubbed before truncation');

    # Transport die exception also scrubs secret without stack leak
    my $client2 = WebService::Paymos->new(
        api_key     => 'pk_test_redaction',
        api_secret  => $stack_secret,
        max_retries => 0,
        transport   => sub {
            die "Socket error leaking $stack_secret and foo_sk_live_abc123 and HMAC-SHA256 pk_test_redaction:DEAD==";
        },
    );
    eval { $client2->get_invoice('inv_123') };
    my $c2 = $@;
    isa_ok($c2, 'WebService::Paymos::Error');
    is($c2->status, undef, 'Local transport_error has status => undef (LOW-1)');
    is($c2->code, 'transport_error', 'Transport exception wrapped in Error');
    unlike($c2->detail, qr/\Q$stack_secret\E|sk_live_abc123|DEAD==/, 'Client transport error scrubbed completely');
}

done_testing();
