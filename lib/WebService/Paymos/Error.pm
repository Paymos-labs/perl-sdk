package WebService::Paymos::Error;

use 5.020;
use strict;
use warnings;

our $VERSION = 'v1.0.0';

use Encode ();
use JSON::PP ();
use overload
    '""'     => \&as_string,
    fallback => 1;

my %STATUS_CATEGORY = (
    400 => 'validation',
    401 => 'authentication',
    403 => 'permission',
    404 => 'not_found',
    409 => 'conflict',
    410 => 'gone',
    429 => 'rate_limit',
    500 => 'server',
    503 => 'unavailable',
);

my %HTTP_MONTH = (
    Jan => 1, Feb => 2, Mar => 3, Apr => 4, May => 5, Jun => 6,
    Jul => 7, Aug => 8, Sep => 9, Oct => 10, Nov => 11, Dec => 12,
);

sub new {
    my ($class, %args) = @_;

    my @secrets = ();
    if (ref($args{redact_secrets}) eq 'ARRAY') {
        @secrets = grep { defined $_ && !ref($_) && length($_) > 0 } @{ $args{redact_secrets} };
    }

    my $scrub_cb = sub {
        my ($s) = @_;
        return _redact($s, \@secrets);
    };

    my $status = defined $args{status} ? int($args{status}) : undef;
    my $code   = defined $args{code}       ? $scrub_cb->("$args{code}")       : '';
    my $field  = defined $args{field}      ? $scrub_cb->("$args{field}")      : undef;
    my $detail = defined $args{detail}     ? $scrub_cb->("$args{detail}")     : '';
    my $type   = defined $args{type}       ? $scrub_cb->("$args{type}")       : undef;
    my $title  = defined $args{title}      ? $scrub_cb->("$args{title}")      : undef;
    my $req_id = defined $args{request_id} ? $scrub_cb->("$args{request_id}") : undef;
    my $retry  = defined $args{retry_after} ? $args{retry_after}              : undef;

    my $errors = [];
    if (ref($args{errors}) eq 'ARRAY') {
        $errors = _scrub_recursive($args{errors}, $scrub_cb);
    }

    my $self = {
        status      => $status,
        code        => $code,
        field       => $field,
        detail      => $detail,
        errors      => $errors,
        type        => $type,
        title       => $title,
        request_id  => $req_id,
        retry_after => $retry,
    };

    return bless $self, $class;
}

sub from_http_response {
    my ($class, $status, $body, $headers, $redact_secrets, $now) = @_;

    $status  = defined $status ? int($status) : 0;
    $body    = defined $body ? $body : '';
    $headers = ref($headers) eq 'HASH' ? $headers : {};

    my @secrets = ref($redact_secrets) eq 'ARRAY'
        ? (grep { defined $_ && !ref($_) && length($_) > 0 } @{$redact_secrets})
        : ();

    my $scrub_cb = sub {
        my ($s) = @_;
        return _redact($s, \@secrets);
    };

    return $class->_from_http_response_with_scrubber($status, $body, $headers, $scrub_cb, $now);
}

sub _from_http_response_with_scrubber {
    my ($class, $status, $body, $headers, $scrub_cb, $now) = @_;

    $status  = defined $status ? int($status) : 0;
    $body    = defined $body ? $body : '';
    $headers = ref($headers) eq 'HASH' ? $headers : {};

    my $request_id  = _header_first($headers, 'x-request-id') // _header_first($headers, 'request-id');
    my $retry_after = parse_retry_after(_header_first($headers, 'retry-after'), $now);

    # Convert byte/character response body safely to raw UTF-8 octets before
    # passing to JSON::PP->new->utf8(1)->decode so SvUTF8=1 Unicode JSON never fails.
    my $body_bytes = _to_utf8_bytes_lossy($body);

    my $problem;
    if (length($body_bytes) > 0) {
        my $decoded = eval {
            local $SIG{__DIE__};
            JSON::PP->new->utf8(1)->decode($body_bytes);
        };
        if (!$@ && ref($decoded) eq 'HASH') {
            $problem = $decoded;
        }
    }

    my $type   = ($problem && defined $problem->{type}   && !ref($problem->{type}))   ? "$problem->{type}"   : 'about:blank';
    my $title  = ($problem && defined $problem->{title}  && !ref($problem->{title}))  ? "$problem->{title}"  : undef;
    my $code   = ($problem && defined $problem->{code}   && !ref($problem->{code}))   ? "$problem->{code}"   : '';
    my $field  = ($problem && defined $problem->{field}  && !ref($problem->{field}))  ? "$problem->{field}"  : undef;
    my $detail = ($problem && defined $problem->{detail} && !ref($problem->{detail})) ? "$problem->{detail}" : undef;

    if (!defined $request_id && $problem) {
        for my $k (qw(request_id trace_id)) {
            if (defined $problem->{$k} && !ref($problem->{$k}) && length($problem->{$k})) {
                $request_id = "$problem->{$k}";
                last;
            }
        }
    }

    my $raw_errors = ($problem && ref($problem->{errors}) eq 'ARRAY') ? $problem->{errors} : [];

    my $scrubbed_detail;
    if (defined $detail && length($detail)) {
        $scrubbed_detail = $scrub_cb->($detail);
    }
    elsif (length($code)) {
        $scrubbed_detail = $scrub_cb->($code);
    }
    elsif (defined $title && length($title)) {
        $scrubbed_detail = $scrub_cb->($title);
    }
    elsif (length($body_bytes)) {
        # Scrub the ENTIRE raw body ONCE BEFORE truncation so secrets straddling
        # byte 256 are never partially leaked and escapes are never re-decoded.
        my $body_text = utf8::is_utf8($body)
            ? "$body"
            : eval {
                local $SIG{__DIE__};
                Encode::decode('UTF-8', $body_bytes, Encode::FB_DEFAULT);
            } // $body_bytes;
        my $scrubbed_body = $scrub_cb->($body_text);
        $scrubbed_detail = length($scrubbed_body) > 256
            ? substr($scrubbed_body, 0, 256) . '...'
            : $scrubbed_body;
    }
    else {
        $scrubbed_detail = "HTTP $status error";
    }

    my $self = {
        status      => $status,
        code        => $scrub_cb->($code),
        field       => defined $field      ? $scrub_cb->($field)      : undef,
        detail      => $scrubbed_detail,
        errors      => _scrub_recursive($raw_errors, $scrub_cb),
        type        => $scrub_cb->($type),
        title       => defined $title      ? $scrub_cb->($title)      : undef,
        request_id  => defined $request_id ? $scrub_cb->($request_id) : undef,
        retry_after => $retry_after,
    };

    return bless $self, $class;
}

sub redact {
    my ($class, $text, $secrets) = @_;
    return '' unless defined $text;
    my @list = ref($secrets) eq 'ARRAY' ? @{$secrets} : ();
    return _redact("$text", \@list);
}

sub parse_retry_after {
    my ($val, $now) = @_;
    return undef unless defined $val && !ref($val);
    my $s = "$val";
    $s =~ s/\A[ \t]+|[ \t]+\z//g;
    return undef unless length($s);

    # Canonical delay-seconds: bounded integer 0..9_999_999 (rejects leading zeros & Inf overflow).
    if ($s =~ /\A(?:0|[1-9][0-9]{0,6})\z/) {
        return int($s);
    }

    # RFC 9110 IMF-fixdate HTTP-date: e.g. "Sun, 06 Nov 1994 08:49:37 GMT"
    if ($s =~ /\A(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), ([0-9]{2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ([0-9]{4}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) GMT\z/) {
        my ($day, $mon_name, $year, $hour, $min, $sec) = (int($1), $2, int($3), int($4), int($5), int($6));
        my $mon = $HTTP_MONTH{$mon_name};
        my @dim = (0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31);
        $dim[2] = 29 if ($year % 4 == 0 && $year % 100 != 0) || $year % 400 == 0;
        return undef if $day < 1 || $day > $dim[$mon] || $hour > 23 || $min > 59 || $sec > 59;

        my $days  = _civil_to_days($year, $mon, $day);
        my $epoch = $days * 86400 + $hour * 3600 + $min * 60 + $sec;
        my $cur   = defined $now ? int($now) : time();
        my $delta = $epoch - $cur;
        return $delta > 0 ? $delta : 0;
    }

    return undef;
}

sub status      { return $_[0]->{status}; }
sub code        { return $_[0]->{code}; }
sub field       { return $_[0]->{field}; }
sub detail      { return $_[0]->{detail}; }
sub errors      { return $_[0]->{errors}; }
sub type        { return $_[0]->{type}; }
sub title       { return $_[0]->{title}; }
sub request_id  { return $_[0]->{request_id}; }
sub retry_after { return $_[0]->{retry_after}; }

sub category {
    my ($self) = @_;
    my $status = $self->{status};
    return 'client' unless defined $status && $status > 0;
    return $STATUS_CATEGORY{$status} if exists $STATUS_CATEGORY{$status};
    return 'server' if $status >= 500;
    return 'api';
}

sub is_retryable {
    my ($self) = @_;
    my $status = $self->{status};
    return 0 unless defined $status;
    return ($status == 429 || $status >= 500) ? 1 : 0;
}

sub as_string {
    my ($self) = @_;
    my @tags;
    push @tags, "HTTP $self->{status}" if defined $self->{status} && $self->{status} > 0;
    push @tags, $self->{code}          if defined $self->{code}   && length($self->{code});
    my $header = @tags ? '[' . join(' ', @tags) . ']' : '[error]';

    my $msg = defined $self->{detail} && length($self->{detail})
        ? $self->{detail}
        : (defined $self->{title} && length($self->{title}) ? $self->{title} : 'Paymos error');

    my @meta;
    push @meta, "field: $self->{field}"           if defined $self->{field}      && length($self->{field});
    push @meta, "request_id: $self->{request_id}" if defined $self->{request_id} && length($self->{request_id});

    my $suffix = @meta ? ' (' . join(', ', @meta) . ')' : '';
    return "WebService::Paymos::Error $header $msg$suffix\n";
}

sub _header_first {
    my ($headers, $name) = @_;
    my $target = lc($name);
    for my $k (keys %{$headers}) {
        next unless lc($k) eq $target;
        my $v = $headers->{$k};
        return ref($v) eq 'ARRAY' ? $v->[0] : $v;
    }
    return undef;
}

sub _scrub_recursive {
    my ($value, $scrub_cb) = @_;
    return undef unless defined $value;

    my $r = ref($value);
    if ($r eq 'HASH') {
        my %out;
        for my $k (keys %{$value}) {
            my $clean_k = $scrub_cb->("$k");
            $out{$clean_k} = _scrub_recursive($value->{$k}, $scrub_cb);
        }
        return \%out;
    }
    if ($r eq 'ARRAY') {
        return [ map { _scrub_recursive($_, $scrub_cb) } @{$value} ];
    }
    if (!$r) {
        return $scrub_cb->("$value");
    }
    # Preserve JSON::PP::Boolean and similar scalar-like objects untouched.
    return $value;
}

# Bounded fixed-point decode of printable ASCII JSON \u00XX escapes (0x20..0x7E)
# so multi-level escapes such as \u005cu006d collapse completely BEFORE scrubbing.
sub _decode_ascii_json_escapes {
    my ($text) = @_;
    return '' unless defined $text;
    my $out = "$text";
    for (1 .. 8) {
        last unless $out =~ s/\\u00(2[0-9a-fA-F]|[3-6][0-9a-fA-F]|7[0-9a-eA-E])/chr(hex($1))/ge;
    }
    return $out;
}

# Pattern-only redaction (NEVER decodes escapes after caller secret scrubbing).
sub _redact_patterns_only {
    my ($text) = @_;
    return '' unless defined $text;
    my $out = "$text";
    $out =~ s/HMAC-SHA256\s+[^\s,;]+/HMAC-SHA256 [REDACTED]/gi;
    $out =~ s/(?:sk_(?:live|test)_|whsec_)[A-Za-z0-9._-]+/[REDACTED]/g;
    return $out;
}

sub _redact {
    my ($text, $secrets) = @_;
    return '' unless defined $text;

    my $out = _decode_ascii_json_escapes($text);

    for my $secret (@{$secrets}) {
        next unless defined $secret && length($secret) > 0;
        my $pat = quotemeta($secret);
        $out =~ s/$pat/[REDACTED]/g;
    }

    return _redact_patterns_only($out);
}

sub _to_utf8_bytes_lossy {
    my ($value) = @_;
    return '' unless defined $value;
    return $value unless utf8::is_utf8($value);
    return Encode::encode('UTF-8', $value, Encode::FB_DEFAULT | Encode::LEAVE_SRC);
}

sub _civil_to_days {
    my ($y, $m, $d) = @_;
    $y -= ($m <= 2) ? 1 : 0;
    my $era = int($y >= 0 ? $y / 400 : ($y - 399) / 400);
    my $yoe = $y - $era * 400;
    my $doy = int((153 * ($m + ($m > 2 ? -3 : 9)) + 2) / 5) + $d - 1;
    my $doe = $yoe * 365 + int($yoe / 4) - int($yoe / 100) + $doy;
    return $era * 146097 + $doe - 719468;
}

1;

__END__

=encoding utf8

=head1 NAME

WebService::Paymos::Error - Structured RFC 9457 ProblemDetails exceptions for WebService::Paymos

=head1 VERSION

Version v1.0.0

=head1 SYNOPSIS

    use WebService::Paymos;
    use Scalar::Util qw(blessed);

    my $client = WebService::Paymos->new(
        api_key    => $ENV{PAYMOS_PAYMENT_KEY},
        api_secret => $ENV{PAYMOS_PAYMENT_SECRET},
    );

    my $invoice = eval {
        $client->create_invoice({
            project_id        => 'prj_123',
            amount            => '49.00',
            currency          => 'USD',
            external_order_id => 'order-1001',
        });
    };
    if (my $err = $@) {
        if (blessed($err) && $err->isa('WebService::Paymos::Error')) {
            warn sprintf(
                "Paymos error: status=%s code=%s field=%s detail=%s request_id=%s\n",
                $err->status // 'local',
                $err->code,
                $err->field // '-',
                $err->detail,
                $err->request_id // '-',
            );
            for my $item (@{ $err->errors }) {
                warn "  - $item->{field}: $item->{code} ($item->{message})\n";
            }
        }
        else {
            die $err;
        }
    }

=head1 DESCRIPTION

C<WebService::Paymos::Error> represents both RFC 9457 C<ProblemDetails> responses returned by the Paymos Merchant API (L<https://paymos.io/docs/overview>) and local client-side validation, scope-isolation, transport, or webhook-verification errors raised by L<WebService::Paymos> and L<WebService::Paymos::Webhook>.

All error fields, nested validation error arrays/hashes (including keys), and raw non-JSON fallback bodies are normalized (including bounded fixed-point decoding of printable ASCII C<\u00XX> escapes) and recursively scrubbed before truncation so that neither C<api_secret>, C<webhook_secret>, multi-level escaped secret tokens, nor signed C<HMAC-SHA256> authorization headers are ever exposed in exception attributes or stringified error messages.

=head1 CONSTRUCTORS

=head2 new

    my $err = WebService::Paymos::Error->new(
        status         => 400,
        code           => 'validation_failed',
        field          => 'amount',
        detail         => 'amount must be a positive decimal string',
        errors         => [ { code => 'field_required', field => 'address', message => 'Required.' } ],
        type           => 'about:blank',
        title          => 'Bad Request',
        request_id     => 'req_01J...',
        retry_after    => undef,
        redact_secrets => [ $secret ],
    );

Constructs a new structured exception object. If C<redact_secrets> is passed, every occurrence of those secret strings is scrubbed recursively from all string fields and nested C<errors> entries before storage; the C<redact_secrets> list itself is never retained on the object.

=head2 from_http_response

    my $err = WebService::Paymos::Error->from_http_response($status, $raw_body, \%headers, \@secrets);

Parses an RFC 9457 C<ProblemDetails> JSON response body and HTTP response headers into a C<WebService::Paymos::Error> object. Non-JSON or empty error bodies are scrubbed in full prior to truncation without leaking secrets.

=head2 redact

    my $safe = WebService::Paymos::Error->redact($message, \@secrets);

Performs bounded fixed-point decoding of printable ASCII JSON C<\u00XX> escapes and scrubs supplied secret strings, C<HMAC-SHA256 ...> authorization headers, and C<sk_live_*>, C<sk_test_*>, and C<whsec_*> tokens from arbitrary diagnostic text.

=head2 parse_retry_after

    my $seconds = WebService::Paymos::Error::parse_retry_after($header_value, $now);

Parses a bounded integer C<Retry-After> delay-seconds value (0..9,999,999, rejecting leading zeros and overflow) or an RFC 9110 GMT HTTP-date into a non-negative integer number of seconds, or C<undef> if invalid.

=head1 ACCESSORS

=over 4

=item * C<status> - HTTP status code (e.g., C<400>, C<401>, C<403>, C<404>, C<409>, C<410>, C<429>, C<500>, C<503>), or C<undef> for local validation/transport errors.

=item * C<code> - Machine-readable Paymos error code (e.g., C<validation_failed>, C<conflict>, C<payment_key_required>, C<payout_key_required>).

=item * C<field> - Optional offending request field name when a single field caused the error.

=item * C<detail> - Human-readable description of the error.

=item * C<errors> - Array reference of field-level validation error hash references (each typically containing C<code>, C<field>, and C<message>); always returns an array reference (C<[]> when none).

=item * C<type> - RFC 9457 problem type URI (commonly C<about:blank>).

=item * C<title> - RFC 9457 short problem summary.

=item * C<request_id> - Request correlation identifier from the C<X-Request-Id> header or problem body, when present.

=item * C<retry_after> - Non-negative integer retry delay in seconds parsed from the C<Retry-After> response header, when present.

=item * C<category> - Normalized error category (C<validation>, C<authentication>, C<permission>, C<not_found>, C<conflict>, C<gone>, C<rate_limit>, C<server>, C<unavailable>, C<client>, or C<api>).

=item * C<is_retryable> - Returns true for HTTP 429 or 5xx responses, false otherwise.

=item * C<as_string> - Formats a concise single-line summary used automatically via stringification overloading (C<overload '""'>).

=back

=head1 SEE ALSO

=over 4

=item * L<WebService::Paymos>

=item * L<WebService::Paymos::Webhook>

=item * Paymos Platform: L<https://paymos.io>

=item * Merchant API Overview: L<https://paymos.io/docs/overview>

=item * Server SDKs: L<https://paymos.io/docs/server-sdks>

=back

=head1 AUTHOR

Alex Volkov C<< <alex@paymos.io> >>

Paymos Labs C<< <support@paymos.io> >>

=head1 COPYRIGHT AND LICENSE

Copyright (c) 2026 Paymos Labs.

This software is licensed under the MIT License. See the F<LICENSE> file distributed with this package.

=cut
