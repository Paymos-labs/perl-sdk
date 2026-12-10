package WebService::Paymos::Webhook;

use 5.020;
use strict;
use warnings;

our $VERSION = 'v1.0.0';

use B ();
use Digest::SHA ();
use Encode ();
use JSON::PP ();
use Scalar::Util qw(blessed);
use WebService::Paymos::Error ();

use constant {
    DEFAULT_TOLERANCE_SECONDS => 300,
    MAX_TOLERANCE_SECONDS     => 99_999_999,
    MAX_UNIX_TIMESTAMP        => 253_402_300_799, # 9999-12-31T23:59:59Z
    MAX_HEADER_BYTES          => 4096,
    MAX_V1_SIGNATURES         => 16,
    MAX_PAYLOAD_BYTES         => 1_048_576,       # 1 MiB
    SUPPORTED_EVENT_VERSION   => 1,
};

my %NAMED_VERIFY_KEYS = map { $_ => 1 } qw(payload body header tolerance now);

sub new {
    my $class = shift;
    my %args  = _parse_even_args(\@_, 'new');

    my $secret    = delete $args{secret};
    my $tolerance = exists $args{tolerance} ? $args{tolerance} : DEFAULT_TOLERANCE_SECONDS;

    my $secret_bytes = _validate_secret_bytes($secret);
    _validate_tolerance($tolerance);

    # Keep secret material strictly inside a lexical closure so neither
    # Data::Dumper nor Perl stack traces ever expose the raw webhook secret.
    my $mac_fn = sub {
        my ($timestamp, $payload_bytes) = @_;
        my $prefix = "$timestamp.";
        utf8::downgrade($prefix);
        return Digest::SHA::hmac_sha256_hex($prefix . $payload_bytes, $secret_bytes);
    };

    my $self = {
        tolerance => int($tolerance),
        _mac      => $mac_fn,
    };

    return bless $self, $class;
}

sub tolerance {
    my ($self) = @_;
    return $self->{tolerance};
}

sub compute_signature {
    my $invocant = shift;

    if (blessed($invocant)) {
        if (@_ != 2) {
            die WebService::Paymos::Error->new(
                code   => 'validation_error',
                detail => 'compute_signature expects ($timestamp, $payload)',
            );
        }
        my ($timestamp, $payload) = @_;
        $timestamp = _validate_timestamp($timestamp, 'timestamp');
        my $payload_bytes = _validate_payload($payload);
        return $invocant->{_mac}->($timestamp, $payload_bytes);
    }

    my %args;
    if (@_ == 3 && !ref($_[0])) {
        %args = (secret => $_[0], timestamp => $_[1], payload => $_[2]);
    }
    else {
        %args = _parse_even_args(\@_, 'compute_signature');
    }

    my $secret_bytes  = _validate_secret_bytes($args{secret});
    my $timestamp     = _validate_timestamp($args{timestamp}, 'timestamp');
    my $payload       = exists $args{payload} ? $args{payload} : $args{body};
    my $payload_bytes = _validate_payload($payload);

    my $prefix = "$timestamp.";
    utf8::downgrade($prefix);
    return Digest::SHA::hmac_sha256_hex($prefix . $payload_bytes, $secret_bytes);
}

sub build_signature_header {
    my $invocant = shift;
    if (blessed($invocant)) {
        if (@_ != 2) {
            die WebService::Paymos::Error->new(
                code   => 'validation_error',
                detail => 'build_signature_header expects ($timestamp, $payload)',
            );
        }
        my ($timestamp, $payload) = @_;
        $timestamp = _validate_timestamp($timestamp, 'timestamp');
        my $sig = $invocant->compute_signature($timestamp, $payload);
        return "t=$timestamp,v1=$sig";
    }

    my %args      = _parse_even_args(\@_, 'build_signature_header');
    my $timestamp = defined $args{timestamp} ? $args{timestamp} : time();
    $timestamp    = _validate_timestamp($timestamp, 'timestamp');
    my $sig = $invocant->compute_signature(
        secret    => $args{secret},
        timestamp => $timestamp,
        payload   => (exists $args{payload} ? $args{payload} : $args{body}),
    );
    return "t=$timestamp,v1=$sig";
}

sub verify_signature {
    my $invocant = shift;

    my $ok = eval {
        local $SIG{__DIE__};
        $invocant->assert_valid(@_);
        1;
    };
    if ($ok) {
        return 1;
    }

    my $err = $@;
    if (blessed($err) && $err->isa('WebService::Paymos::Error')) {
        return 0;
    }
    die $err;
}

sub assert_valid {
    my $invocant = shift;
    my ($payload, $header, $tolerance, $now, $mac_fn) = _extract_verify_params($invocant, \@_);

    _validate_tolerance($tolerance);
    my $payload_bytes = _validate_payload($payload);

    my ($timestamp, $signatures) = _parse_header($header);

    my $current = defined $now ? _validate_timestamp($now, 'now') : time();
    if (abs($current - $timestamp) > $tolerance) {
        die WebService::Paymos::Error->new(
            code   => 'webhook_timestamp_expired',
            detail => 'Webhook timestamp is outside the allowed replay tolerance window',
        );
    }

    my $expected = $mac_fn->($timestamp, $payload_bytes);

    # Check every candidate v1 signature in constant time without short-circuiting
    # so dual-secret rotation does not leak which slot matched.
    my $matched = 0;
    for my $candidate (@{$signatures}) {
        $matched |= _constant_time_eq($expected, $candidate);
    }

    if (!$matched) {
        die WebService::Paymos::Error->new(
            code   => 'webhook_signature_invalid',
            detail => 'Webhook signature does not match payload',
        );
    }

    return 1;
}

sub parse_event {
    my $invocant = shift;
    my ($payload) = _extract_verify_params($invocant, \@_);

    # Strictly verify signature and size BEFORE invoking JSON::PP::decode_json.
    $invocant->assert_valid(@_);

    my $payload_bytes = _validate_payload($payload);
    my $decoded = eval {
        local $SIG{__DIE__};
        JSON::PP->new->utf8(1)->decode($payload_bytes);
    };
    if ($@ || ref($decoded) ne 'HASH') {
        die WebService::Paymos::Error->new(
            code   => 'webhook_invalid_json',
            detail => 'Webhook payload must be a valid JSON object',
        );
    }

    # Check strict JSON integer flags and compare numerically (never stringifying
    # so SVf_POK is not mutated on older Perls 5.20-5.34).
    if (
        !exists $decoded->{version}
        || !_is_strict_json_int($decoded->{version})
        || $decoded->{version} != SUPPORTED_EVENT_VERSION
    ) {
        die WebService::Paymos::Error->new(
            code   => 'webhook_unsupported_version',
            field  => 'version',
            detail => 'Unsupported webhook event schema version; expected integer version 1',
        );
    }

    # Verify event_id and event_type are strict JSON strings (rejecting JSON numbers),
    # occurred_at is a strict JSON integer in canonical Unix range, and data is a hashref.
    if (
        !exists $decoded->{event_id}
        || !_is_strict_json_str($decoded->{event_id})
        || $decoded->{event_id} !~ /\S/
        || !exists $decoded->{event_type}
        || !_is_strict_json_str($decoded->{event_type})
        || $decoded->{event_type} !~ /\S/
        || !exists $decoded->{occurred_at}
        || !_is_strict_json_int($decoded->{occurred_at})
        || ref($decoded->{data}) ne 'HASH'
    ) {
        die WebService::Paymos::Error->new(
            code   => 'webhook_invalid_envelope',
            detail => 'Webhook event envelope is missing or has invalid required fields (event_id, event_type, version, occurred_at, data)',
        );
    }

    if ($decoded->{occurred_at} < 0 || $decoded->{occurred_at} > MAX_UNIX_TIMESTAMP) {
        die WebService::Paymos::Error->new(
            code   => 'webhook_invalid_envelope',
            field  => 'occurred_at',
            detail => 'Webhook event occurred_at must be a canonical non-negative Unix timestamp integer',
        );
    }

    return $decoded;
}

sub _extract_verify_params {
    my ($invocant, $args_ref) = @_;
    my @args = @{$args_ref};

    my ($payload, $header, $tolerance, $now, $mac_fn);

    if (blessed($invocant)) {
        if (@args == 1 && ref($args[0]) eq 'HASH') {
            my $h = $args[0];
            $payload   = exists $h->{payload} ? $h->{payload} : $h->{body};
            $header    = $h->{header};
            $tolerance = exists $h->{tolerance} ? $h->{tolerance} : $invocant->{tolerance};
            $now       = $h->{now};
        }
        elsif (@args == 2) {
            # Always unambiguous positional ($payload, $header), even when $payload eq 'payload'.
            ($payload, $header) = @args;
            $tolerance = $invocant->{tolerance};
        }
        elsif (@args >= 4 && @args % 2 == 0 && _is_named_verify_list(\@args)) {
            my %opts = @args;
            $payload   = exists $opts{payload} ? $opts{payload} : $opts{body};
            $header    = $opts{header};
            $tolerance = exists $opts{tolerance} ? $opts{tolerance} : $invocant->{tolerance};
            $now       = $opts{now};
        }
        elsif (@args >= 4 && @args % 2 == 0) {
            $payload = shift @args;
            $header  = shift @args;
            my %opts = @args;
            $tolerance = exists $opts{tolerance} ? $opts{tolerance} : $invocant->{tolerance};
            $now       = $opts{now};
        }
        else {
            die WebService::Paymos::Error->new(
                code   => 'validation_error',
                detail => 'Invalid arguments: expected ($payload, $header, %opts) or named hash parameters',
            );
        }
        $mac_fn = $invocant->{_mac};
    }
    else {
        my %args = (@args == 1 && ref($args[0]) eq 'HASH')
            ? %{ $args[0] }
            : _parse_even_args(\@args, 'verify_signature');
        $payload   = exists $args{payload} ? $args{payload} : $args{body};
        $header    = $args{header};
        $tolerance = exists $args{tolerance} ? $args{tolerance} : DEFAULT_TOLERANCE_SECONDS;
        $now       = $args{now};

        my $secret_bytes = _validate_secret_bytes($args{secret});
        $mac_fn = sub {
            my ($ts, $bytes) = @_;
            my $prefix = "$ts.";
            utf8::downgrade($prefix);
            return Digest::SHA::hmac_sha256_hex($prefix . $bytes, $secret_bytes);
        };
    }

    return ($payload, $header, $tolerance, $now, $mac_fn);
}

sub _is_named_verify_list {
    my ($args_ref) = @_;
    my @args = @{$args_ref};
    return 0 if @args < 4 || @args % 2 != 0;

    my %seen;
    for (my $i = 0; $i < @args; $i += 2) {
        my $k = $args[$i];
        return 0 if !defined $k || ref($k) || !$NAMED_VERIFY_KEYS{$k};
        $seen{$k} = 1;
    }
    return ($seen{header} && ($seen{payload} || $seen{body})) ? 1 : 0;
}

sub _parse_even_args {
    my ($args_ref, $op) = @_;
    if (@{$args_ref} % 2 != 0) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            detail => "Odd number of arguments passed to $op",
        );
    }
    return @{$args_ref};
}

sub _parse_header {
    my ($header) = @_;

    if (!defined $header || ref($header) || !length($header)) {
        die WebService::Paymos::Error->new(
            code   => 'webhook_signature_malformed',
            detail => 'Webhook signature header is missing or malformed',
        );
    }

    # Reject any character outside printable non-whitespace ASCII (0x21..0x7E),
    # which blocks spaces, tabs, CR/LF, control chars, Unicode NBSP, and BOM.
    if ($header =~ /[^\x21-\x7E]/) {
        die WebService::Paymos::Error->new(
            code   => 'webhook_signature_malformed',
            detail => 'Webhook signature header must contain only printable ASCII without whitespace',
        );
    }

    my $ascii = "$header";
    utf8::downgrade($ascii);
    if (length($ascii) > MAX_HEADER_BYTES) {
        die WebService::Paymos::Error->new(
            code   => 'webhook_signature_malformed',
            detail => 'Webhook signature header exceeds maximum allowed length',
        );
    }

    # Limit=-1 preserves trailing empty fields so trailing commas are rejected.
    my @parts = split /,/, $ascii, -1;
    my $timestamp;
    my @signatures;

    for my $part (@parts) {
        if ($part !~ /\A(t|v1)=([A-Za-z0-9]+)\z/) {
            die WebService::Paymos::Error->new(
                code   => 'webhook_signature_malformed',
                detail => 'Webhook signature header contains malformed, unsupported, or trailing tokens',
            );
        }

        my ($key, $val) = ($1, $2);

        if ($key eq 't') {
            if (defined $timestamp) {
                die WebService::Paymos::Error->new(
                    code   => 'webhook_signature_malformed',
                    detail => 'Duplicate timestamp (t=) in webhook signature header',
                );
            }
            # Strictly positive canonical Unix seconds (matches server timestamp > 0).
            if ($val !~ /\A[1-9][0-9]{0,11}\z/ || $val > MAX_UNIX_TIMESTAMP) {
                die WebService::Paymos::Error->new(
                    code   => 'webhook_signature_malformed',
                    detail => 'Webhook signature timestamp must be a positive canonical Unix timestamp integer',
                );
            }
            $timestamp = $val;
        }
        else {
            if (@signatures >= MAX_V1_SIGNATURES) {
                die WebService::Paymos::Error->new(
                    code   => 'webhook_signature_malformed',
                    detail => 'Webhook signature header contains too many v1 signatures',
                );
            }
            # Strictly 64-character lowercase hexadecimal SHA-256 digest.
            if ($val !~ /\A[0-9a-f]{64}\z/) {
                die WebService::Paymos::Error->new(
                    code   => 'webhook_signature_malformed',
                    detail => 'Webhook v1 signature must be a 64-character lowercase hexadecimal SHA-256 digest',
                );
            }
            push @signatures, $val;
        }
    }

    if (!defined $timestamp || !@signatures) {
        die WebService::Paymos::Error->new(
            code   => 'webhook_signature_malformed',
            detail => 'Webhook signature header must contain both t and at least one v1 signature',
        );
    }

    return ($timestamp, \@signatures);
}

sub _constant_time_eq {
    my ($a, $b) = @_;
    return 0 unless defined $a && defined $b;
    use bytes;
    my $len_a = length($a);
    my $len_b = length($b);
    return 0 if $len_a != $len_b || $len_a != 64;

    my $diff = 0;
    for my $i (0 .. $len_a - 1) {
        $diff |= ord(substr($a, $i, 1)) ^ ord(substr($b, $i, 1));
    }
    return $diff == 0 ? 1 : 0;
}

sub _is_strict_json_int {
    my ($val) = @_;
    return 0 if !defined $val || ref($val);
    my $flags = B::svref_2object(\$val)->FLAGS;
    return 0 if $flags & B::SVf_POK();
    return 0 if $flags & B::SVf_NOK();
    return ($flags & B::SVf_IOK()) ? 1 : 0;
}

sub _is_strict_json_str {
    my ($val) = @_;
    return 0 if !defined $val || ref($val);
    my $flags = B::svref_2object(\$val)->FLAGS;
    return ($flags & B::SVf_POK()) ? 1 : 0;
}

sub _validate_secret_bytes {
    my ($secret) = @_;
    if (!defined $secret || ref($secret) || $secret !~ /\S/) {
        die WebService::Paymos::Error->new(
            code   => 'webhook_secret_missing',
            field  => 'secret',
            detail => 'Webhook signing secret must be a non-empty string',
        );
    }
    # Always UTF-8 encode text-domain secrets unconditionally (never branch on utf8::is_utf8).
    my $bytes = eval {
        local $SIG{__DIE__};
        Encode::encode('UTF-8', "$secret", Encode::FB_CROAK | Encode::LEAVE_SRC);
    };
    if ($@) {
        die WebService::Paymos::Error->new(
            code   => 'webhook_invalid_secret',
            field  => 'secret',
            detail => 'Webhook signing secret contains invalid Unicode characters',
        );
    }
    return $bytes;
}

sub _validate_tolerance {
    my ($tolerance) = @_;
    if (!defined $tolerance || ref($tolerance) || $tolerance !~ /\A(?:0|[1-9][0-9]{0,7})\z/) {
        die WebService::Paymos::Error->new(
            code   => 'webhook_invalid_tolerance',
            field  => 'tolerance',
            detail => 'Webhook replay tolerance must be a bounded non-negative integer (0..99999999 seconds)',
        );
    }
    return 1;
}

sub _validate_timestamp {
    my ($timestamp, $field) = @_;
    $field //= 'timestamp';
    if (!defined $timestamp || ref($timestamp) || $timestamp !~ /\A[1-9][0-9]{0,11}\z/ || $timestamp > MAX_UNIX_TIMESTAMP) {
        die WebService::Paymos::Error->new(
            code   => $field eq 'now' ? 'webhook_invalid_clock' : 'webhook_invalid_timestamp',
            field  => $field,
            detail => "$field must be a positive canonical Unix timestamp integer in seconds",
        );
    }
    my $ascii = "$timestamp";
    utf8::downgrade($ascii);
    return $ascii;
}

sub _validate_payload {
    my ($payload) = @_;
    if (!defined $payload || ref($payload)) {
        die WebService::Paymos::Error->new(
            code   => 'webhook_invalid_payload',
            field  => 'payload',
            detail => 'Raw webhook payload must be a defined byte or UTF-8 string',
        );
    }

    my $bytes;
    if (utf8::is_utf8($payload)) {
        $bytes = eval {
            local $SIG{__DIE__};
            Encode::encode('UTF-8', $payload, Encode::FB_CROAK | Encode::LEAVE_SRC);
        };
        if ($@) {
            die WebService::Paymos::Error->new(
                code   => 'webhook_invalid_payload',
                field  => 'payload',
                detail => 'Webhook payload contains invalid Unicode characters',
            );
        }
    }
    else {
        $bytes = $payload;
    }

    {
        use bytes;
        if (length($bytes) > MAX_PAYLOAD_BYTES) {
            die WebService::Paymos::Error->new(
                code   => 'webhook_payload_too_large',
                field  => 'payload',
                detail => 'Webhook payload exceeds the 1 MiB maximum allowed size',
            );
        }
    }
    return $bytes;
}

1;

__END__

=encoding utf8

=head1 NAME

WebService::Paymos::Webhook - Constant-time webhook signature verification and event parsing for Paymos

=head1 VERSION

Version v1.0.0

=head1 SYNOPSIS

    use WebService::Paymos::Webhook;

    # Object-oriented usage (recommended for PSGI / Mojolicious / Dancer2 apps)
    my $verifier = WebService::Paymos::Webhook->new(
        secret    => $ENV{PAYMOS_WEBHOOK_SECRET},
        tolerance => 300, # default: 300 seconds
    );

    my $is_valid = $verifier->verify_signature($raw_body, $signature_header);
    my $event    = $verifier->parse_event($raw_body, $signature_header);

    if ($event->{event_type} eq 'invoice.paid') {
        my $invoice_id = $event->{data}{invoice_id};
        # Fulfill order idempotently using $event->{event_id}
    }

    # Class-method usage with explicit parameters
    my $ok = WebService::Paymos::Webhook->verify_signature(
        payload   => $raw_body,
        header    => $signature_header,
        secret    => $ENV{PAYMOS_WEBHOOK_SECRET},
        tolerance => 300,
    );

=head1 DESCRIPTION

C<WebService::Paymos::Webhook> verifies incoming Paymos webhook deliveries signed with C<X-Webhook-Signature: t={unix_timestamp},v1={hmac_sha256_hex}> according to the official Paymos webhook verification specification at L<https://paymos.io/docs/webhooks/verify>.

Key security properties:

=over 4

=item * Constant-time byte-by-byte XOR comparison across the full 64-byte lowercase hexadecimal SHA-256 HMAC digest (never Perl C<eq>).

=item * Dual C<v1=> signature support for zero-downtime webhook secret rotation (capped at 16 signatures and 4096 header bytes to prevent CPU amplification), evaluating all candidate signatures without early exit.

=item * Strict header grammar validation that rejects duplicate C<t=> fields, zero/leading-zero/overflow timestamps, malformed or non-lowercase-64-hex C<v1=> signatures, unknown keys, trailing junk, and any ASCII or Unicode whitespace/BOM characters.

=item * Replay-window enforcement (C<abs($now - $t) E<lt>= $tolerance>, default 300 seconds, positive canonical Unix timestamps and bounded tolerances).

=item * 1 MiB maximum payload size enforcement before HMAC calculation or JSON decoding, preserving raw wire octets without Latin-1 upgrade corruption.

=item * Signature verification strictly precedes C<JSON::PP::decode_json> inside C<parse_event>, and strict JSON types (integer C<version == 1>, string C<event_id>/C<event_type>, integer C<occurred_at>, hash C<data>) are verified before returning the decoded hash reference.

=item * Instance secrets are kept inside a lexical closure so inspecting or dumping a verifier instance never exposes C<whsec_*> secrets.

=back

For complete event catalogs covering invoices, Payment Channel deposits, withdrawals, and refunds, see L<https://paymos.io/docs/webhooks>.

=head1 CONSTRUCTOR

=head2 new

    my $verifier = WebService::Paymos::Webhook->new(
        secret    => 'whsec_...',
        tolerance => 300, # optional, default 300 seconds
    );

Creates a reusable webhook verifier instance. Throws L<WebService::Paymos::Error> if C<secret> is empty or invalid Unicode, or C<tolerance> is not a bounded non-negative integer.

=head1 METHODS

=head2 verify_signature

    # Instance call
    my $ok = $verifier->verify_signature($raw_body, $signature_header, %opts);

    # Class call
    my $ok = WebService::Paymos::Webhook->verify_signature(
        payload   => $raw_body,
        header    => $signature_header,
        secret    => $secret,
        tolerance => 300,   # optional
        now       => time,  # optional, useful in tests
    );

Returns C<1> when the signature and replay timestamp are valid, and C<0> otherwise (including malformed headers, missing/empty secrets, invalid Unicode payloads, oversized payloads exceeding 1 MiB, stale timestamps, or mismatched signatures). Always pass the exact raw HTTP request body bytes before any JSON parsing or re-encoding.

=head2 assert_valid

    $verifier->assert_valid($raw_body, $signature_header, %opts);

Performs the exact same checks as C<verify_signature>, but throws a structured L<WebService::Paymos::Error> on failure.

=head2 parse_event

    # Instance call
    my $event = $verifier->parse_event($raw_body, $signature_header, %opts);

    # Class call
    my $event = WebService::Paymos::Webhook->parse_event(
        payload   => $raw_body,
        header    => $signature_header,
        secret    => $secret,
        tolerance => 300,
        now       => time,
    );

Verifies the C<X-Webhook-Signature> header first (before invoking C<JSON::PP::decode_json>), decodes the UTF-8 JSON body, verifies strict JSON integer C<version == 1> and required envelope keys (C<event_id>, C<event_type>, C<version>, C<occurred_at>, C<data>), and returns the decoded hash reference. Throws L<WebService::Paymos::Error> on any signature, JSON, version, or envelope failure.

=head2 compute_signature

    # Instance call
    my $hex = $verifier->compute_signature($timestamp, $raw_body);

    # Class call (named or positional)
    my $hex = WebService::Paymos::Webhook->compute_signature(
        secret    => $secret,
        timestamp => $timestamp,
        payload   => $raw_body,
    );

Computes the lowercase 64-character hexadecimal HMAC-SHA256 digest over C<"$timestamp.$raw_body"> as used by Paymos webhook signing.

=head2 build_signature_header

    my $header = $verifier->build_signature_header($timestamp, $raw_body);

Builds a formatted C<t={timestamp},v1={hex}> header value, primarily useful for local webhook handler unit tests.

=head2 tolerance

    my $seconds = $verifier->tolerance;

Returns the configured replay tolerance in seconds on an instance.

=head1 SEE ALSO

=over 4

=item * L<WebService::Paymos>

=item * L<WebService::Paymos::Error>

=item * Paymos Webhooks Documentation: L<https://paymos.io/docs/webhooks>

=item * Paymos Webhook Verification Guide: L<https://paymos.io/docs/webhooks/verify>

=item * Paymos Platform: L<https://paymos.io>

=back

=head1 AUTHOR

Alex Volkov C<< <alex@paymos.io> >>

Paymos Labs C<< <support@paymos.io> >>

=head1 COPYRIGHT AND LICENSE

Copyright (c) 2026 Paymos Labs.

This software is licensed under the MIT License. See the F<LICENSE> file distributed with this package.

=cut
