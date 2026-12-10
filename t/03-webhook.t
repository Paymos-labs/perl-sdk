use 5.020;
use strict;
use warnings;
use utf8;

use B ();
use Data::Dumper ();
use Encode ();
use Test::More;
use WebService::Paymos::Webhook;

# 1. Official Paymos Conformance Webhook Vector (including dual v1= secret rotation)
my $secret   = 'whsec_test_secret';
my $ts       = 1700000000;
my $raw_body = '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
my $expected = '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';
my $dual_hdr = "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=$expected";

{
    my $computed = WebService::Paymos::Webhook->compute_signature(
        secret    => $secret,
        timestamp => $ts,
        payload   => $raw_body,
    );
    is($computed, $expected, 'compute_signature matches official conformance vector');

    ok(
        WebService::Paymos::Webhook->verify_signature(
            payload   => $raw_body,
            header    => $dual_hdr,
            secret    => $secret,
            tolerance => 300,
            now       => 1700000000,
        ),
        'verify_signature accepts dual v1= rotation header (class method)',
    );

    my $verifier = WebService::Paymos::Webhook->new(secret => $secret, tolerance => 300);
    is($verifier->compute_signature($ts, $raw_body), $expected, 'OO compute_signature matches');
    is($verifier->build_signature_header($ts, $raw_body), "t=$ts,v1=$expected", 'build_signature_header format');
    ok($verifier->verify_signature($raw_body, $dual_hdr, now => 1700000000), 'OO verify_signature accepts dual v1=');

    my $dumped = Data::Dumper::Dumper($verifier);
    unlike($dumped, qr/whsec_test_secret/, 'Data::Dumper on Webhook verifier never leaks secret');

    # parse_event returns decoded hashref and keeps version/occurred_at as pure JSON ints (NOTE-2)
    my $event = $verifier->parse_event($raw_body, $dual_hdr, now => 1700000000);
    is($event->{event_id}, 'evt_123', 'parse_event decoded event_id');
    is($event->{event_type}, 'invoice.paid', 'parse_event decoded event_type');
    is($event->{version}, 1, 'parse_event decoded version == 1');
    is($event->{data}{invoice_id}, 'inv_123', 'parse_event decoded nested data');
    my $ver_flags = B::svref_2object(\$event->{version})->FLAGS;
    ok(($ver_flags & B::SVf_IOK()) && !($ver_flags & B::SVf_POK()), 'parse_event preserves version as pure integer SV without setting POK');
    my $occ_flags = B::svref_2object(\$event->{occurred_at})->FLAGS;
    ok(($occ_flags & B::SVf_IOK()) && !($occ_flags & B::SVf_POK()), 'parse_event preserves occurred_at as pure integer SV without setting POK');
}

# 2. Official TON webhook conformance vectors (v1 accepted, v2 rejected by parse_event)
{
    my $ton_verifier = WebService::Paymos::Webhook->new(secret => 'whsec_sdk_fixture');

    my $ton_raw_body = '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}';
    my $ton_raw_hdr  = 't=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c';
    my $ton_event    = $ton_verifier->parse_event($ton_raw_body, $ton_raw_hdr, now => 1700000000);
    is($ton_event->{data}{payment}{network}, 'TON', 'TON invoice_raw conformance vector verified and parsed');

    my $ton_v2_body = '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}';
    my $ton_v2_hdr  = 't=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea';
    ok($ton_verifier->verify_signature($ton_v2_body, $ton_v2_hdr, now => 1700000000), 'v2 signature itself is cryptographically valid');
    eval { $ton_verifier->parse_event($ton_v2_body, $ton_v2_hdr, now => 1700000000) };
    my $err = $@;
    isa_ok($err, 'WebService::Paymos::Error', 'parse_event rejects version == 2');
    is($err->code, 'webhook_unsupported_version', 'parse_event error code is webhook_unsupported_version');
}

# 3. SvUTF8=1 header + raw UTF-8 payload octets (no Latin-1 upgrade corruption) & surrogate safety (HIGH-2)
{
    my $verifier = WebService::Paymos::Webhook->new(secret => $secret);
    my $utf8_octets = Encode::encode('UTF-8', '{"event_id":"evt_u","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"note":"Café €10"}}');
    ok(!utf8::is_utf8($utf8_octets), 'Payload is raw UTF-8 octets (SvUTF8=0)');

    my $hdr = $verifier->build_signature_header($ts, $utf8_octets);
    my $upgraded_hdr = $hdr;
    utf8::upgrade($upgraded_hdr);
    ok(utf8::is_utf8($upgraded_hdr), 'Header has SvUTF8=1');

    ok($verifier->verify_signature($utf8_octets, $upgraded_hdr, now => $ts), 'SvUTF8=1 header verifies raw UTF-8 octets without Latin-1 corruption');
    my $ev = $verifier->parse_event($utf8_octets, $upgraded_hdr, now => $ts);
    is($ev->{data}{note}, 'Café €10', 'parse_event decodes UTF-8 payload accurately');

    # Invalid Unicode lone surrogate or >0x10FFFF in payload NEVER crashes verify_signature
    {
        no warnings 'utf8';
        my $bad_surrogate = "bad\x{D800}payload";
        my $too_high      = "bad\x{110000}payload";
        is($verifier->verify_signature($bad_surrogate, $hdr, now => $ts), 0, 'Surrogate payload returns 0 safely (no Encode croak)');
        is($verifier->verify_signature($too_high, $hdr, now => $ts), 0, '>0x10FFFF payload returns 0 safely (no Encode croak)');

        eval { $verifier->assert_valid($bad_surrogate, $hdr, now => $ts) };
        isa_ok($@, 'WebService::Paymos::Error', 'assert_valid converts surrogate failure to structured Error');
    }
}

# 4. Replay window boundaries & timestamp/tolerance hardening (HIGH-3)
{
    my $verifier = WebService::Paymos::Webhook->new(secret => $secret);
    my $hdr      = "t=$ts,v1=$expected";

    ok($verifier->verify_signature($raw_body, $hdr, now => $ts + 300), 'Exact +300s boundary accepted');
    ok($verifier->verify_signature($raw_body, $hdr, now => $ts - 300), 'Exact -300s boundary accepted');
    ok(!$verifier->verify_signature($raw_body, $hdr, now => $ts + 301), '+301s stale timestamp rejected');
    ok(!$verifier->verify_signature($raw_body, $hdr, now => $ts - 301), '-301s future skew rejected');

    eval { $verifier->assert_valid($raw_body, $hdr, now => $ts + 301) };
    is($@->code, 'webhook_timestamp_expired', 'assert_valid reports webhook_timestamp_expired');

    # Overflow / leading-zero / negative / Inf tolerances rejected
    for my $bad_tol (-1, '0300', '100000000', '9' x 500, 'Inf', 'NaN', '3.5') {
        eval { WebService::Paymos::Webhook->new(secret => $secret, tolerance => $bad_tol) };
        isa_ok($@, 'WebService::Paymos::Error', "Invalid tolerance rejected: '$bad_tol'");
        is($@->code, 'webhook_invalid_tolerance', "Error code webhook_invalid_tolerance for '$bad_tol'");
    }

    # Overflow / leading-zero now rejected
    for my $bad_now ('01700000000', '253402300800', '9' x 500, '-1', 'Inf') {
        ok(!$verifier->verify_signature($raw_body, $hdr, now => $bad_now), "Invalid now rejected: '$bad_now'");
    }
}

# 5. Strict malformed header rejections (leading-zero t, overflow t, whitespace/NBSP/BOM, >16 v1, >4096 bytes) (HIGH-3)
{
    my $verifier = WebService::Paymos::Webhook->new(secret => $secret);

    my $seventeen_v1 = "t=$ts," . join(',', map { "v1=$expected" } 1 .. 17);
    my $oversized_hdr = "t=$ts," . join(',', map { "v1=$expected" } 1 .. 70);

    my @bad_headers = (
        [ 'empty header',          '' ],
        [ 'missing t',             "v1=$expected" ],
        [ 'missing v1',            "t=$ts" ],
        [ 'duplicate t',           "t=$ts,t=$ts,v1=$expected" ],
        [ 'zero t=0 (MEDIUM-2)',   "t=0,v1=$expected" ],
        [ 'leading zero t',        "t=0$ts,v1=$expected" ],
        [ 'double zero t',         "t=00,v1=$expected" ],
        [ 'overflow >9999 t',      "t=253402300800,v1=$expected" ],
        [ '500-digit Inf t',       't=' . ('9' x 500) . ",v1=$expected" ],
        [ 'non-digit t alpha',     "t=17000abc,v1=$expected" ],
        [ 'negative t',            "t=-1700000000,v1=$expected" ],
        [ 'decimal t',             "t=1700000000.5,v1=$expected" ],
        [ 'leading ASCII space',   " t=$ts,v1=$expected" ],
        [ 'space after comma',     "t=$ts, v1=$expected" ],
        [ 'trailing ASCII space',  "t=$ts,v1=$expected " ],
        [ 'Unicode NBSP',          "\x{00A0}t=$ts,v1=$expected" ],
        [ 'Unicode BOM',           "\x{FEFF}t=$ts,v1=$expected" ],
        [ 'uppercase hex v1',      "t=$ts,v1=" . uc($expected) ],
        [ 'short v1',              "t=$ts,v1=abcd" ],
        [ 'long v1',               "t=$ts,v1=${expected}00" ],
        [ 'non-hex v1',            "t=$ts,v1=" . ('g' x 64) ],
        [ 'bad v1 with good v1',   "t=$ts,v1=short,v1=$expected" ],
        [ '17 v1 signatures cap',  $seventeen_v1 ],
        [ '>4096 byte header cap', $oversized_hdr ],
        [ 'trailing comma',        "t=$ts,v1=$expected," ],
        [ 'trailing junk',         "t=$ts,v1=$expected,junk" ],
        [ 'unknown param',         "t=$ts,v1=$expected,foo=bar" ],
        [ 'control char',          "t=$ts,v1=$expected\n" ],
    );

    for my $case (@bad_headers) {
        my ($name, $hdr) = @{$case};
        ok(!$verifier->verify_signature($raw_body, $hdr, now => $ts), "verify_signature rejects: $name");
        eval { $verifier->assert_valid($raw_body, $hdr, now => $ts) };
        is($@->code, 'webhook_signature_malformed', "assert_valid error code malformed for: $name");
    }

    # Max 16 v1 signatures still accepted
    my $sixteen_v1 = "t=$ts," . join(',', (map { 'v1=' . ('f' x 64) } 1 .. 15), "v1=$expected");
    ok($verifier->verify_signature($raw_body, $sixteen_v1, now => $ts), 'Exactly 16 v1 signatures accepted');
}

# 6. Strict parse_event version & occurred_at type validation (HIGH-3)
{
    my $verifier = WebService::Paymos::Webhook->new(secret => $secret);

    for my $bad_ver_json (
        '{"event_id":"e1","event_type":"invoice.paid","version":"1","occurred_at":1700000000,"data":{}}',
        '{"event_id":"e1","event_type":"invoice.paid","version":"01","occurred_at":1700000000,"data":{}}',
        '{"event_id":"e1","event_type":"invoice.paid","version":1.0,"occurred_at":1700000000,"data":{}}',
        '{"event_id":"e1","event_type":"invoice.paid","version":true,"occurred_at":1700000000,"data":{}}',
    ) {
        my $hdr = $verifier->build_signature_header($ts, $bad_ver_json);
        eval { $verifier->parse_event($bad_ver_json, $hdr, now => $ts) };
        is($@->code, 'webhook_unsupported_version', "parse_event rejects non-integer version in: $bad_ver_json");
    }

    for my $bad_occ_json (
        '{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":"1700000000","data":{}}',
        '{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000.5,"data":{}}',
        '{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":-1,"data":{}}',
        '{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":253402300800,"data":{}}',
        '{"event_id":12345,"event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
        '{"event_id":"e1","event_type":42,"version":1,"occurred_at":1700000000,"data":{}}',
    ) {
        my $hdr = $verifier->build_signature_header($ts, $bad_occ_json);
        eval { $verifier->parse_event($bad_occ_json, $hdr, now => $ts) };
        is($@->code, 'webhook_invalid_envelope', "parse_event rejects invalid envelope in: $bad_occ_json");
    }

    # t=0 rejected in compute_signature and now (MEDIUM-2)
    eval { $verifier->compute_signature(0, $raw_body) };
    is($@->code, 'webhook_invalid_timestamp', 'compute_signature rejects t=0');
    ok(!$verifier->verify_signature($raw_body, "t=$ts,v1=$expected", now => 0), 'verify_signature rejects now=0');
}

# 7. Positional vs named-arg disambiguation & zero odd-arg warnings (LOW-1)
{
    my $verifier = WebService::Paymos::Webhook->new(secret => $secret, tolerance => 300);
    my $literal  = 'payload';
    my $lit_hdr  = $verifier->build_signature_header($ts, $literal);

    my @warnings;
    local $SIG{__WARN__} = sub { push @warnings, @_ };

    # 2-arg positional where payload literally equals 'payload'
    my $now_hdr = $verifier->build_signature_header(time(), $literal);
    ok($verifier->verify_signature('payload', $now_hdr), "2-arg positional works when payload literally equals 'payload'");
    ok($verifier->verify_signature('payload', $lit_hdr, now => $ts), "4-arg positional works when payload literally equals 'payload'");
    ok($verifier->verify_signature(payload => $literal, header => $lit_hdr, now => $ts), 'Named-arg call works on instance');
    ok($verifier->verify_signature({ payload => $literal, header => $lit_hdr, now => $ts }), 'Hashref call works on instance');

    # Odd-arg call raises clean Error with ZERO Perl hash-assignment warnings
    eval { $verifier->assert_valid($raw_body, $lit_hdr, 'orphan_odd_arg') };
    isa_ok($@, 'WebService::Paymos::Error', 'Odd-arg call throws structured Error');
    is(scalar @warnings, 0, 'Zero Perl warnings emitted on ambiguous/odd calls');
}

# 8. Empty secret, tampered body, > 1 MiB oversized body, and verify-before-JSON-decode
{
    eval { WebService::Paymos::Webhook->new(secret => '') };
    is($@->code, 'webhook_secret_missing', 'Constructor rejects empty secret');

    ok(
        !WebService::Paymos::Webhook->verify_signature(
            payload => $raw_body,
            header  => "t=$ts,v1=$expected",
            secret  => '',
            now     => $ts,
        ),
        'Class verify_signature rejects empty secret',
    );

    my $verifier = WebService::Paymos::Webhook->new(secret => $secret);
    ok(!$verifier->verify_signature($raw_body . ' ', "t=$ts,v1=$expected", now => $ts), 'Tampered body rejected');

    my $oversized = 'x' x (1_048_576 + 1);
    ok(!$verifier->verify_signature($oversized, "t=$ts,v1=$expected", now => $ts), 'Oversized body (>1 MiB) rejected');
    eval { $verifier->parse_event($oversized, "t=$ts,v1=$expected", now => $ts) };
    is($@->code, 'webhook_payload_too_large', 'parse_event rejects >1 MiB body with webhook_payload_too_large');

    my $not_json    = '{this is definitely not valid json';
    my $bad_sig_hdr = "t=$ts,v1=" . ('0' x 64);

    eval { $verifier->parse_event($not_json, $bad_sig_hdr, now => $ts) };
    is($@->code, 'webhook_signature_invalid', 'Invalid signature fails BEFORE JSON decoding on malformed JSON');

    my $good_sig_for_bad_json = $verifier->build_signature_header($ts, $not_json);
    eval { $verifier->parse_event($not_json, $good_sig_for_bad_json, now => $ts) };
    is($@->code, 'webhook_invalid_json', 'Valid signature with invalid JSON fails with webhook_invalid_json');
}

done_testing();
