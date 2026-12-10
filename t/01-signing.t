use 5.020;
use strict;
use warnings;
use utf8;

use Data::Dumper ();
use Encode ();
use Test::More;
use version 0.77 ();
use WebService::Paymos;
use WebService::Paymos::Error;
use WebService::Paymos::Webhook;

# 0. Strict CPAN::Meta::Spec v2 version consistency across all modules
{
    for my $pkg (qw(WebService::Paymos WebService::Paymos::Webhook WebService::Paymos::Error)) {
        no strict 'refs';
        my $ver = ${"${pkg}::VERSION"};
        ok(version::is_strict($ver), "$pkg VERSION ($ver) satisfies version::is_strict");
        is($ver, 'v1.0.0', "$pkg VERSION is v1.0.0");
    }
}

# 1. Official Paymos SDK Conformance Vector: POST with JSON body
{
    my $canonical = WebService::Paymos->canonical_string(
        timestamp => '1700000000',
        method    => 'POST',
        path      => '/v1/invoices',
        query     => '',
        body      => '{"amount":"10.00"}',
    );
    is(
        $canonical,
        "1700000000\nPOST\n/v1/invoices\n\ne9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
        'POST canonical string hashes exact UTF-8 body bytes',
    );

    my $sig = WebService::Paymos->sign_request(
        api_secret => 'sk_test_secret',
        timestamp  => '1700000000',
        method     => 'POST',
        path       => '/v1/invoices',
        query      => '',
        body       => '{"amount":"10.00"}',
    );
    is($sig, 'AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=', 'POST signing conformance vector matches');

    my $auth = WebService::Paymos->authorization_header(
        api_key    => 'pk_test_key',
        api_secret => 'sk_test_secret',
        timestamp  => '1700000000',
        method     => 'POST',
        path       => '/v1/invoices',
        query      => '',
        body       => '{"amount":"10.00"}',
    );
    is(
        $auth,
        'HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=',
        'POST Authorization header matches conformance vector',
    );
}

# 2. Official Paymos SDK Conformance Vector: Bodyless POST (empty body_hash, NEVER sha256(""))
{
    my $canonical = WebService::Paymos->canonical_string(
        timestamp => '1700000000',
        method    => 'POST',
        path      => '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
        query     => '',
        body      => '',
    );
    is(
        $canonical,
        "1700000000\nPOST\n/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel\n\n",
        'Bodyless POST signs empty body_hash with trailing newline',
    );
    unlike($canonical, qr/e3b0c44298fc1c14/, 'Bodyless POST never uses sha256("")');

    my $sig = WebService::Paymos->sign_request(
        api_secret => 'sk_test_secret',
        timestamp  => '1700000000',
        method     => 'POST',
        path       => '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
        query      => '',
        body       => '',
    );
    is($sig, '3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=', 'Bodyless POST signing conformance vector matches');
}

# 3. Official Paymos SDK Conformance Vector: GET with sorted RFC 3986 query string
{
    my $query = WebService::Paymos->build_query({
        status     => [ 'paid_over', 'paid' ],
        project_id => 'prj/a',
        limit      => 50,
        cursor     => undef,
    });
    is(
        $query,
        '?limit=50&project_id=prj%2Fa&status=paid&status=paid_over',
        'build_query sorts keys and repeated values with RFC 3986 encoding',
    );

    my $sig = WebService::Paymos->sign_request(
        api_secret => 'sk_test_secret',
        timestamp  => '1700000000',
        method     => 'GET',
        path       => '/v1/invoices',
        query      => $query,
        body       => '',
    );
    is($sig, 'O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=', 'GET query signing conformance vector matches');
}

# 4. UTF-8 character string vs raw UTF-8 octets & Latin-1 SvUTF8=0 text-domain encoding (HIGH-2)
{
    my $char_body = '{"note":"Café €10"}';
    my $raw_body  = Encode::encode('UTF-8', $char_body);

    my $sig_char = WebService::Paymos->sign_request(
        api_secret => 'sk_test_secret',
        timestamp  => '1700000000',
        method     => 'POST',
        path       => '/v1/invoices',
        query      => '',
        body       => $char_body,
    );
    my $sig_raw = WebService::Paymos->sign_request(
        api_secret => 'sk_test_secret',
        timestamp  => '1700000000',
        method     => 'POST',
        path       => '/v1/invoices',
        query      => '',
        body       => $raw_body,
    );
    is($sig_char, $sig_raw, 'Flagged UTF-8 string and raw UTF-8 octets sign identically');

    # SvUTF8=0 Latin-1 character string "Caf\xe9" must still UTF-8 encode to Caf%C3%A9
    my $latin1 = "Caf\x{e9}";
    utf8::downgrade($latin1);
    ok(!utf8::is_utf8($latin1), 'Downgraded Latin-1 string has SvUTF8=0');
    is(WebService::Paymos->rfc3986_encode($latin1), 'Caf%C3%A9', 'rfc3986_encode encodes SvUTF8=0 Latin-1 as UTF-8');

    my $flagged = "Caf\x{e9}";
    utf8::upgrade($flagged);
    is(WebService::Paymos->rfc3986_encode($flagged), 'Caf%C3%A9', 'rfc3986_encode matches for SvUTF8=1');

    # Invalid Unicode scalar (surrogate / > 0x10FFFF) raises WebService::Paymos::Error, never raw Encode croak
    {
        no warnings 'utf8';
        my $surrogate = "bad\x{D800}char";
        eval { WebService::Paymos->rfc3986_encode($surrogate) };
        my $err = $@;
        isa_ok($err, 'WebService::Paymos::Error', 'Surrogate in rfc3986_encode throws structured Error');
        is($err->code, 'validation_error', 'Surrogate error code is validation_error');

        my $bad_secret = "sk_test_secret_\x{D800}";
        eval { WebService::Paymos->new(api_key => 'pk_test_1', api_secret => $bad_secret) };
        my $serr = $@;
        isa_ok($serr, 'WebService::Paymos::Error', 'Surrogate in api_secret throws structured Error');
        unlike("$serr", qr/sk_test_secret_/, 'Invalid-Unicode secret error does not echo secret');
    }
}

# 5. RFC 3986 encoding & direct class signing input validation (LOW-5)
{
    is(WebService::Paymos->rfc3986_encode('abc-_.~09'), 'abc-_.~09', 'Unreserved RFC 3986 chars stay unescaped');
    is(WebService::Paymos->rfc3986_encode('a b/c+d'), 'a%20b%2Fc%2Bd', 'Reserved chars use uppercase %XX');
    is(WebService::Paymos->build_query({}), '', 'Empty filter hash builds empty query string');

    eval {
        WebService::Paymos->canonical_string(
            timestamp => "1700000000\nEVIL",
            method    => 'GET',
            path      => '/v1/invoices',
            query     => '',
            body      => '',
        );
    };
    isa_ok($@, 'WebService::Paymos::Error', 'Newline in canonical timestamp rejected');

    eval {
        WebService::Paymos->canonical_string(
            timestamp => '1700000000',
            method    => "GET\r\n",
            path      => '/v1/invoices',
            query     => '',
            body      => '',
        );
    };
    isa_ok($@, 'WebService::Paymos::Error', 'CRLF in canonical method rejected');

    eval {
        WebService::Paymos->authorization_header(
            api_key    => 'pk_test_bad:colon',
            api_secret => 'sk_test_secret',
            timestamp  => '1700000000',
            method     => 'GET',
            path       => '/v1/invoices',
            query      => '',
            body       => '',
        );
    };
    isa_ok($@, 'WebService::Paymos::Error', 'Colon in direct authorization_header api_key rejected');

    eval {
        WebService::Paymos->authorization_header(
            api_key    => "pk_test_bad\r\nX-Evil: 1",
            api_secret => 'sk_test_secret',
            timestamp  => '1700000000',
            method     => 'GET',
            path       => '/v1/invoices',
            query      => '',
            body       => '',
        );
    };
    isa_ok($@, 'WebService::Paymos::Error', 'CRLF in direct authorization_header api_key rejected');

    # Reject ref arguments in canonical_string / _to_wire_bytes (LOW-3)
    for my $ref_case (
        [ timestamp => [] ],
        [ method    => {} ],
        [ path      => [] ],
        [ query     => {} ],
        [ body      => [] ],
    ) {
        my ($field, $val) = @{$ref_case};
        eval {
            WebService::Paymos->canonical_string(
                timestamp => '1700000000',
                method    => 'POST',
                path      => '/v1/invoices',
                query     => '',
                body      => '',
                $field    => $val,
            );
        };
        my $err = $@;
        isa_ok($err, 'WebService::Paymos::Error', "Ref '$field' rejected in canonical_string");
        is($err->field, $field, "Error field matches '$field'");
    }
}

# 6. Default HTTP::Tiny client MUST enforce verify_SSL => 1, max_redirect => 0, max_size
{
    my $client = WebService::Paymos->new(
        api_key    => 'pk_test_12345',
        api_secret => 'sk_test_supersecret_999',
    );
    my $http = $client->http_client;
    isa_ok($http, 'HTTP::Tiny', 'Default HTTP client is HTTP::Tiny');
    is($http->{verify_SSL},   1, 'HTTP::Tiny explicitly enables verify_SSL => 1');
    is($http->{max_redirect}, 0, 'HTTP::Tiny explicitly disables redirects (max_redirect => 0)');
    is($http->{max_size},     4_194_304, 'HTTP::Tiny explicitly sets max_size => max_response_bytes');
    is($client->base_url, 'https://api.paymos.io', 'Default base_url is https://api.paymos.io');
    is($client->user_agent, 'paymos-perl/1.0.0', 'Default user_agent is paymos-perl/1.0.0');
    is($client->max_response_bytes, 4_194_304, 'Default max_response_bytes is 4 MiB');
    is($client->max_retry_delay, 60, 'Default max_retry_delay is 60s');

    my $dumped = Data::Dumper::Dumper($client);
    unlike($dumped, qr/sk_test_supersecret_999/, 'Data::Dumper on client never exposes api_secret');
}

# 7. user_agent CRLF / control-char / non-ASCII validation (MEDIUM-3)
{
    for my $bad_ua (
        '', '   ', 'my-app/1.0 ', ' my-app/1.0', "paymos\r\nX-Injected: 1", "paymos\nnewline", "paymos\ttab",
        "paymos\x00null", "shop/1.0 \x{2603}", "shop/1.0 café", [], undef,
    ) {
        my $c = eval {
            WebService::Paymos->new(
                api_key    => 'pk_test_abc',
                api_secret => 'sk_test_xyz',
                user_agent => $bad_ua,
            );
        };
        my $err = $@;
        ok(!defined $c && ref($err) eq 'WebService::Paymos::Error', 'Rejected invalid user_agent');
        is($err->code, 'configuration_error', 'user_agent error code is configuration_error');
        is($err->field, 'user_agent', 'user_agent error field is user_agent');
    }

    my $ok_client = WebService::Paymos->new(
        api_key    => 'pk_test_abc',
        api_secret => 'sk_test_xyz',
        user_agent => 'my-shop/2.4 paymos-perl/1.0.0',
    );
    is($ok_client->user_agent, 'my-shop/2.4 paymos-perl/1.0.0', 'Valid custom user_agent accepted');
}

# 8. Base URL HTTPS enforcement, loopback allowlist, port & DNS label hardening (LOW-5)
{
    for my $ok_url (
        'https://api.paymos.io',
        'https://api.paymos.io/',
        'https://custom.example.org:8443',
        'http://localhost:8080',
        'http://127.0.0.1:5000',
        'http://[::1]:5000',
    ) {
        my $c = eval {
            WebService::Paymos->new(
                api_key    => 'pk_test_abc',
                api_secret => 'sk_test_xyz',
                base_url   => $ok_url,
            );
        };
        ok(!$@ && defined $c, "Allowed base_url accepted: $ok_url");
    }

    for my $bad_url (
        'http://api.paymos.io',
        'http://example.com',
        'http://localhost.evil.com',
        'http://127.0.0.1.evil.com',
        'https://api.paymos.io:0443',
        'http://localhost:080',
        'http://localhost:0',
        'https://-bad.example.com',
        'https://bad-.example.com',
        'https://a.-b.example.com',
        'https://api.paymos.io/v1',
        'https://api.paymos.io?foo=bar',
        'https://api.paymos.io#frag',
        'https://user:pass@api.paymos.io',
        'ftp://api.paymos.io',
        '',
    ) {
        my $c = eval {
            WebService::Paymos->new(
                api_key    => 'pk_test_abc',
                api_secret => 'sk_test_xyz',
                base_url   => $bad_url,
            );
        };
        my $err = $@;
        ok(!defined $c && ref($err) eq 'WebService::Paymos::Error', "Rejected invalid/insecure base_url: '$bad_url'");
    }
}

# 9. Invalid key prefix rejected at constructor time
{
    for my $bad_key ('', 'invalid_key', 'sk_test_123', 'pk_staging_123', 'pk_live_', "pk_test_a b") {
        my $c = eval {
            WebService::Paymos->new(
                api_key    => $bad_key,
                api_secret => 'sk_test_xyz',
            );
        };
        my $err = $@;
        ok(!defined $c && ref($err) eq 'WebService::Paymos::Error', "Rejected invalid api_key: '$bad_key'");
        is($err->code, 'invalid_api_key', "Error code is invalid_api_key for '$bad_key'");
    }
}

done_testing();
