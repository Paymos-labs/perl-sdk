package WebService::Paymos;

use 5.020;
use strict;
use warnings;

our $VERSION = 'v1.0.0';

use Digest::SHA ();
use Encode ();
use HTTP::Tiny ();
use JSON::PP ();
use MIME::Base64 ();
use Scalar::Util qw(blessed refaddr);
use WebService::Paymos::Error ();
use WebService::Paymos::Webhook ();

use constant {
    DEFAULT_BASE_URL           => 'https://api.paymos.io',
    DEFAULT_TIMEOUT            => 30,
    DEFAULT_MAX_RETRIES        => 2,
    DEFAULT_BASE_DELAY         => 0.150,
    DEFAULT_MAX_RETRY_DELAY    => 60,
    DEFAULT_MAX_RESPONSE_BYTES => 4_194_304, # 4 MiB
    MAX_ID_LENGTH              => 128,
    MAX_REASON_LENGTH          => 500,
    MAX_LIST_LIMIT             => 100,
    MAX_UNIX_TIMESTAMP         => 253_402_300_799,
};

my %SAFE_METHODS = map { $_ => 1 } qw(GET HEAD OPTIONS);

my %SANDBOX_PAYMENT_OUTCOMES = map { $_ => 1 } qw(paid overpaid underpay cancel paid_late);
my %CHANNEL_SIM_STAGES       = map { $_ => 1 } qw(confirming reorged confirmed);
my %REFUND_MODES             = map { $_ => 1 } qw(full overpayment);
my %REFUND_SIM_STATUSES      = map { $_ => 1 } qw(completed failed cancelled);

my %CREATE_INVOICE_ALLOWED = map { $_ => 1 } qw(
    project_id amount currency network external_order_id
    customer_fee_percent client_id products
);
my %CREATE_REFUND_ALLOWED = map { $_ => 1 } qw(
    invoice_id mode external_order_id
);
my %CREATE_CHANNEL_ALLOWED = map { $_ => 1 } qw(
    project_id external_id
);
my %CREATE_WITHDRAWAL_ALLOWED = map { $_ => 1 } qw(
    destination_address network currency amount external_order_id
);
my %CONFIRM_PAYMENT_ALLOWED = map { $_ => 1 } qw(
    currency network
);
my %INVOICE_LIST_ALLOWED = map { $_ => 1 } qw(
    limit cursor status external_order_id project_id created_from created_to
);
my %CHANNEL_LIST_ALLOWED = map { $_ => 1 } qw(
    limit cursor status external_id project_id
);
my %DEPOSIT_LIST_ALLOWED = map { $_ => 1 } qw(
    limit cursor project_id payment_channel_id confirmed_from
);
my %REFUND_LIST_ALLOWED = map { $_ => 1 } qw(
    limit cursor invoice_id status created_from created_to
);
my %WITHDRAWAL_LIST_ALLOWED = map { $_ => 1 } qw(
    limit cursor status external_order_id created_from created_to
);

sub new {
    my $class = shift;
    if (@_ % 2 != 0) {
        die WebService::Paymos::Error->new(
            code   => 'configuration_error',
            detail => 'Odd number of arguments passed to WebService::Paymos->new',
        );
    }
    my %args = @_;

    my $api_key    = delete $args{api_key};
    my $api_secret = delete $args{api_secret};

    my ($key_type, $environment) = _parse_api_key($api_key);

    if (!defined $api_secret || ref($api_secret) || $api_secret !~ /\S/ || $api_secret =~ /[\x00-\x1F\x7F]/) {
        die WebService::Paymos::Error->new(
            code   => 'configuration_error',
            field  => 'api_secret',
            detail => 'api_secret must be a non-empty string without control characters',
        );
    }
    my $secret_copy  = "$api_secret";
    my $secret_bytes = _encode_utf8_text($secret_copy, 'api_secret', 1);

    my $base_url = exists $args{base_url} ? $args{base_url} : DEFAULT_BASE_URL;
    $base_url = _validate_base_url($base_url);

    my $timeout = exists $args{timeout} ? $args{timeout} : DEFAULT_TIMEOUT;
    if (!defined $timeout || ref($timeout) || $timeout !~ /\A(?:[0-9]{1,6}(?:\.[0-9]{1,6})?|\.[0-9]{1,6})\z/ || $timeout <= 0) {
        die WebService::Paymos::Error->new(
            code   => 'configuration_error',
            field  => 'timeout',
            detail => 'timeout must be a finite positive number of seconds',
        );
    }

    my $max_retries = exists $args{max_retries} ? $args{max_retries} : DEFAULT_MAX_RETRIES;
    if (!defined $max_retries || ref($max_retries) || $max_retries !~ /\A(?:0|[1-9][0-9]?)\z/ || $max_retries > 20) {
        die WebService::Paymos::Error->new(
            code   => 'configuration_error',
            field  => 'max_retries',
            detail => 'max_retries must be an integer between 0 and 20',
        );
    }

    my $base_delay = exists $args{base_delay} ? $args{base_delay} : DEFAULT_BASE_DELAY;
    if (!defined $base_delay || ref($base_delay) || $base_delay !~ /\A(?:0|[1-9][0-9]{0,4})(?:\.[0-9]{1,6})?\z/) {
        die WebService::Paymos::Error->new(
            code   => 'configuration_error',
            field  => 'base_delay',
            detail => 'base_delay must be a finite non-negative number of seconds',
        );
    }

    my $max_retry_delay = exists $args{max_retry_delay} ? $args{max_retry_delay} : DEFAULT_MAX_RETRY_DELAY;
    if (!defined $max_retry_delay || ref($max_retry_delay) || $max_retry_delay !~ /\A(?:0|[1-9][0-9]{0,5})(?:\.[0-9]{1,6})?\z/) {
        die WebService::Paymos::Error->new(
            code   => 'configuration_error',
            field  => 'max_retry_delay',
            detail => 'max_retry_delay must be a finite non-negative number of seconds',
        );
    }

    my $max_response_bytes = exists $args{max_response_bytes}
        ? $args{max_response_bytes}
        : DEFAULT_MAX_RESPONSE_BYTES;
    if (!defined $max_response_bytes || ref($max_response_bytes) || $max_response_bytes !~ /\A[1-9][0-9]{0,8}\z/) {
        die WebService::Paymos::Error->new(
            code   => 'configuration_error',
            field  => 'max_response_bytes',
            detail => 'max_response_bytes must be a positive bounded integer (1..999999999 bytes)',
        );
    }

    my $ua_ver = $VERSION;
    $ua_ver =~ s/\Av//;
    my $user_agent;
    if (exists $args{user_agent}) {
        my $ua = $args{user_agent};
        if (!defined $ua || ref($ua) || $ua !~ /\S/ || $ua =~ /[^\x20-\x7E]/ || $ua =~ /\A | \z/) {
            die WebService::Paymos::Error->new(
                code   => 'configuration_error',
                field  => 'user_agent',
                detail => 'user_agent must be a non-empty printable ASCII string without leading or trailing whitespace',
            );
        }
        $user_agent = "$ua";
        utf8::downgrade($user_agent);
    }
    else {
        $user_agent = "paymos-perl/$ua_ver";
    }

    my $transport = $args{transport};
    if (defined $transport && ref($transport) ne 'CODE') {
        die WebService::Paymos::Error->new(
            code   => 'configuration_error',
            field  => 'transport',
            detail => 'transport must be a CODE reference',
        );
    }

    my $clock = $args{clock} // sub { time() };
    if (ref($clock) ne 'CODE') {
        die WebService::Paymos::Error->new(
            code   => 'configuration_error',
            field  => 'clock',
            detail => 'clock must be a CODE reference',
        );
    }

    my $sleeper = $args{sleeper} // sub {
        my ($seconds) = @_;
        select(undef, undef, undef, $seconds) if defined $seconds && $seconds > 0;
    };
    if (ref($sleeper) ne 'CODE') {
        die WebService::Paymos::Error->new(
            code   => 'configuration_error',
            field  => 'sleeper',
            detail => 'sleeper must be a CODE reference',
        );
    }

    my $key_copy   = "$api_key";
    my $secret_pat = quotemeta($secret_copy);

    # Compute HMAC and scrub secrets directly inside lexical closures so the
    # raw secret is NEVER passed in @_ to any Perl subroutine (protecting
    # against Carp::confess / $SIG{__DIE__} / Devel::StackTrace leaks) and is
    # never stored on the blessed hash reference.
    my $auth_fn = sub {
        my ($timestamp, $method, $path, $query, $body_bytes) = @_;
        my $canonical       = _build_canonical_string($timestamp, $method, $path, $query, $body_bytes);
        my $canonical_bytes = _encode_utf8_text($canonical, 'canonical', 0);
        my $sig = MIME::Base64::encode_base64(
            Digest::SHA::hmac_sha256($canonical_bytes, $secret_bytes),
            '',
        );
        return "HMAC-SHA256 $key_copy:$sig";
    };

    # Fixed-point escape decoding runs FIRST, then $secret_pat redaction, then
    # pattern-only redaction (NEVER decoding escapes again after $secret_pat).
    my $scrub_fn = sub {
        my ($text) = @_;
        return '' unless defined $text;
        my $out = WebService::Paymos::Error::_decode_ascii_json_escapes($text);
        $out =~ s/$secret_pat/[REDACTED]/g if length($secret_pat);
        return WebService::Paymos::Error::_redact_patterns_only($out);
    };

    my $self = {
        api_key            => $key_copy,
        key_type           => $key_type,
        environment        => $environment,
        base_url           => $base_url,
        timeout            => 0 + $timeout,
        max_retries        => int($max_retries),
        base_delay         => 0 + $base_delay,
        max_retry_delay    => 0 + $max_retry_delay,
        max_response_bytes => int($max_response_bytes),
        user_agent         => $user_agent,
        _transport         => $transport,
        _clock             => $clock,
        _sleeper           => $sleeper,
        _auth_fn           => $auth_fn,
        _scrub_fn          => $scrub_fn,
        _http_client       => undef,
    };

    return bless $self, $class;
}

# ── Accessors (api_secret is intentionally never exposed) ──────────────────

sub api_key            { return $_[0]->{api_key}; }
sub key_type           { return $_[0]->{key_type}; }
sub environment        { return $_[0]->{environment}; }
sub is_sandbox         { return $_[0]->{environment} eq 'sandbox' ? 1 : 0; }
sub base_url           { return $_[0]->{base_url}; }
sub user_agent         { return $_[0]->{user_agent}; }
sub timeout            { return $_[0]->{timeout}; }
sub max_retries        { return $_[0]->{max_retries}; }
sub max_retry_delay    { return $_[0]->{max_retry_delay}; }
sub max_response_bytes { return $_[0]->{max_response_bytes}; }

sub http_client {
    my ($self) = @_;
    if (!defined $self->{_http_client}) {
        # CRITICAL: HTTP::Tiny defaults verify_SSL => 0 and max_redirect => 5,
        # and only runs data_callback on 2xx responses. Passing max_size here
        # enforces max_response_bytes natively on all non-2xx responses too.
        $self->{_http_client} = HTTP::Tiny->new(
            verify_SSL   => 1,
            max_redirect => 0,
            max_size     => $self->{max_response_bytes},
            timeout      => $self->{timeout},
            agent        => $self->{user_agent},
        );
    }
    return $self->{_http_client};
}

# ── Canonical Signing & Query Encoding (Class & Helper Methods) ────────────

sub rfc3986_encode {
    my ($invocant, $value) = @_ == 2 ? @_ : (undef, $_[0]);
    return '' unless defined $value;
    if (ref($value)) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => 'query',
            detail => 'rfc3986_encode expects a scalar string',
        );
    }
    # Always UTF-8 encode text-domain strings unconditionally so Latin-1 SvUTF8=0
    # strings (e.g. "Caf\xe9") encode consistently to "Caf%C3%A9".
    my $bytes = _encode_utf8_text("$value", 'query', 0);
    $bytes =~ s/([^A-Za-z0-9._~-])/sprintf('%%%02X', ord($1))/ge;
    return $bytes;
}

sub build_query {
    my ($invocant, $params) = @_ == 2 ? @_ : (undef, $_[0]);
    return '' unless defined $params;

    if (ref($params) ne 'HASH') {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            detail => 'Query parameters must be a hash reference',
        );
    }

    my @parts;
    for my $key (sort { $a cmp $b } keys %{$params}) {
        my $raw = $params->{$key};
        next unless defined $raw;

        my @vals;
        if (ref($raw) eq 'ARRAY') {
            if (!@{$raw}) {
                die WebService::Paymos::Error->new(
                    code   => 'validation_error',
                    field  => $key,
                    detail => "Query filter '$key' cannot be an empty array",
                );
            }
            for my $item (@{$raw}) {
                if (!defined $item || ref($item) || !length("$item")) {
                    die WebService::Paymos::Error->new(
                        code   => 'validation_error',
                        field  => $key,
                        detail => "Query filter '$key' values must be non-empty scalars",
                    );
                }
                push @vals, "$item";
            }
            @vals = sort { $a cmp $b } @vals;
        }
        elsif (!ref($raw)) {
            if (!length("$raw")) {
                die WebService::Paymos::Error->new(
                    code   => 'validation_error',
                    field  => $key,
                    detail => "Query filter '$key' cannot be empty",
                );
            }
            @vals = ("$raw");
        }
        else {
            die WebService::Paymos::Error->new(
                code   => 'validation_error',
                field  => $key,
                detail => "Query filter '$key' has an unsupported value type",
            );
        }

        my $enc_key = rfc3986_encode($key);
        for my $v (@vals) {
            push @parts, $enc_key . '=' . rfc3986_encode($v);
        }
    }

    return @parts ? '?' . join('&', @parts) : '';
}

sub canonical_string {
    my ($class, %args) = @_;
    return _build_canonical_string(
        $args{timestamp},
        $args{method},
        $args{path},
        $args{query},
        $args{body},
    );
}

sub sign_request {
    my ($class, %args) = @_;

    my $secret = $args{api_secret};
    if (!defined $secret || ref($secret) || !length($secret) || $secret =~ /[\x00-\x1F\x7F]/) {
        die WebService::Paymos::Error->new(
            code   => 'configuration_error',
            field  => 'api_secret',
            detail => 'api_secret is required and must not contain control characters',
        );
    }

    my $canonical       = _build_canonical_string($args{timestamp}, $args{method}, $args{path}, $args{query}, $args{body});
    my $canonical_bytes = _encode_utf8_text($canonical, 'canonical', 0);
    my $secret_bytes    = _encode_utf8_text("$secret", 'api_secret', 1);

    return MIME::Base64::encode_base64(
        Digest::SHA::hmac_sha256($canonical_bytes, $secret_bytes),
        '',
    );
}

sub authorization_header {
    my ($class, %args) = @_;

    my $api_key = $args{api_key};
    if (!defined $api_key || ref($api_key) || !length($api_key) || $api_key =~ /[\s:\x00-\x1F\x7F]/) {
        die WebService::Paymos::Error->new(
            code   => 'configuration_error',
            field  => 'api_key',
            detail => 'api_key is required and must not contain whitespace, colons, or control characters',
        );
    }

    my $sig = $class->sign_request(%args);
    return "HMAC-SHA256 $api_key:$sig";
}

# ── System Endpoint (Anonymous) ────────────────────────────────────────────

sub get_time {
    my ($self) = @_;
    return $self->_request('GET', '/v1/time', anonymous => 1);
}

# ── Payment Endpoints (pk_live_* / pk_test_*) ──────────────────────────────

sub create_invoice {
    my ($self, $params) = @_;
    $self->_require_payment_key('Invoices require a Payment (pk_) API key');

    my $in = _require_hashref($params, 'create_invoice');
    _reject_unknown_keys($in, \%CREATE_INVOICE_ALLOWED, 'create_invoice');

    my $project_id        = _require_non_empty_string($in->{project_id}, 'project_id', 128);
    my $amount            = _require_positive_decimal_string($in->{amount}, 'amount');
    my $currency          = _require_non_empty_string($in->{currency}, 'currency', 32);
    my $external_order_id = _require_non_empty_string($in->{external_order_id}, 'external_order_id', 128);

    if ($external_order_id =~ /\Awgt_/) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => 'external_order_id',
            detail => 'external_order_id must not start with the reserved wgt_ widget prefix',
        );
    }

    my %payload = (
        project_id        => "$project_id",
        amount            => "$amount",
        currency          => "$currency",
        external_order_id => "$external_order_id",
    );

    if (defined $in->{network}) {
        $payload{network} = '' . _require_non_empty_string($in->{network}, 'network', 32);
    }

    if (defined $in->{customer_fee_percent}) {
        my $pct = $in->{customer_fee_percent};
        if (ref($pct) || $pct !~ /\A(?:0|[1-9][0-9]*)\z/ || $pct < 0 || $pct > 100) {
            die WebService::Paymos::Error->new(
                code   => 'validation_error',
                field  => 'customer_fee_percent',
                detail => 'customer_fee_percent must be an integer between 0 and 100',
            );
        }
        $payload{customer_fee_percent} = int($pct) + 0;
    }

    if (defined $in->{client_id}) {
        $payload{client_id} = '' . _require_non_empty_string($in->{client_id}, 'client_id', 200);
    }

    if (defined $in->{products}) {
        $payload{products} = _validate_invoice_products($in->{products});
    }

    return $self->_request('POST', '/v1/invoices', payload => \%payload);
}

sub get_invoice {
    my ($self, $invoice_id) = @_;
    $self->_require_payment_key('Invoices require a Payment (pk_) API key');
    my $id = _validate_path_id($invoice_id, 'invoice_id');
    return $self->_request('GET', "/v1/invoices/$id");
}

sub list_invoices {
    my ($self, $filters) = @_;
    $self->_require_payment_key('Invoices require a Payment (pk_) API key');
    my $clean = _validate_unix_list_filters($filters, \%INVOICE_LIST_ALLOWED, 'list_invoices');
    my $query = build_query($clean);
    return $self->_request('GET', '/v1/invoices', query => $query);
}

sub cancel_invoice {
    my ($self, $invoice_id, $reason_or_params) = @_;
    $self->_require_payment_key('Invoices require a Payment (pk_) API key');
    my $id     = _validate_path_id($invoice_id, 'invoice_id');
    my $reason = _extract_reason($reason_or_params);
    return $self->_request('POST', "/v1/invoices/$id/cancel", payload => { reason => "$reason" });
}

sub confirm_payment {
    my ($self, $invoice_id, $params) = @_;
    $self->_require_payment_key('Invoices require a Payment (pk_) API key');
    my $id = _validate_path_id($invoice_id, 'invoice_id');
    my $in = _require_hashref($params, 'confirm_payment');
    _reject_unknown_keys($in, \%CONFIRM_PAYMENT_ALLOWED, 'confirm_payment');

    my $currency = _require_non_empty_string($in->{currency}, 'currency', 32);
    my $network  = _require_non_empty_string($in->{network},  'network',  32);

    return $self->_request(
        'POST',
        "/v1/invoices/$id/confirm-payment",
        payload => { currency => "$currency", network => "$network" },
    );
}

sub simulate_sandbox_payment {
    my ($self, $invoice_id, $outcome_or_params) = @_;
    $self->_require_sandbox_payment_key('Sandbox payment simulation requires a Sandbox Payment (pk_test_) API key');
    my $id = _validate_path_id($invoice_id, 'invoice_id');

    my $outcome;
    if (ref($outcome_or_params) eq 'HASH') {
        for my $k (keys %{$outcome_or_params}) {
            if ($k ne 'outcome' && $k ne 'stage') {
                die WebService::Paymos::Error->new(
                    code   => 'validation_error',
                    field  => $k,
                    detail => "Unsupported parameter '$k' for simulate_sandbox_payment",
                );
            }
        }
        if (defined $outcome_or_params->{outcome} && defined $outcome_or_params->{stage}
            && $outcome_or_params->{outcome} ne $outcome_or_params->{stage}) {
            die WebService::Paymos::Error->new(
                code   => 'validation_error',
                field  => 'outcome',
                detail => 'Conflicting outcome and stage parameters supplied',
            );
        }
        $outcome = defined $outcome_or_params->{outcome}
            ? $outcome_or_params->{outcome}
            : $outcome_or_params->{stage};
    }
    else {
        $outcome = $outcome_or_params;
    }

    if (!defined $outcome || ref($outcome) || !$SANDBOX_PAYMENT_OUTCOMES{$outcome}) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => 'outcome',
            detail => 'Sandbox payment outcome must be one of: paid, overpaid, underpay, cancel, paid_late',
        );
    }

    return $self->_request(
        'POST',
        "/v1/sandbox/invoices/$id/simulate-payment",
        payload => { stage => "$outcome" },
    );
}

sub create_payment_channel {
    my ($self, $params) = @_;
    $self->_require_payment_key('Payment channels require a Payment (pk_) API key');
    my $in = _require_hashref($params, 'create_payment_channel');
    _reject_unknown_keys($in, \%CREATE_CHANNEL_ALLOWED, 'create_payment_channel');

    my $project_id  = _require_non_empty_string($in->{project_id},  'project_id',  128);
    my $external_id = _require_non_empty_string($in->{external_id}, 'external_id', 128);

    return $self->_request(
        'POST',
        '/v1/payment-channels',
        payload => { project_id => "$project_id", external_id => "$external_id" },
    );
}

sub get_payment_channel {
    my ($self, $channel_id) = @_;
    $self->_require_payment_key('Payment channels require a Payment (pk_) API key');
    my $id = _validate_path_id($channel_id, 'payment_channel_id');
    return $self->_request('GET', "/v1/payment-channels/$id");
}

sub list_payment_channels {
    my ($self, $filters) = @_;
    $self->_require_payment_key('Payment channels require a Payment (pk_) API key');
    my $clean = _validate_unix_list_filters($filters, \%CHANNEL_LIST_ALLOWED, 'list_payment_channels');
    my $query = build_query($clean);
    return $self->_request('GET', '/v1/payment-channels', query => $query);
}

sub block_payment_channel {
    my ($self, $channel_id) = @_;
    $self->_require_payment_key('Payment channels require a Payment (pk_) API key');
    my $id = _validate_path_id($channel_id, 'payment_channel_id');
    return $self->_request('POST', "/v1/payment-channels/$id/block");
}

sub unblock_payment_channel {
    my ($self, $channel_id) = @_;
    $self->_require_payment_key('Payment channels require a Payment (pk_) API key');
    my $id = _validate_path_id($channel_id, 'payment_channel_id');
    return $self->_request('POST', "/v1/payment-channels/$id/unblock");
}

sub simulate_payment_channel_deposit {
    my ($self, $channel_id, $params) = @_;
    $self->_require_sandbox_payment_key('Sandbox channel deposit simulation requires a Sandbox Payment (pk_test_) API key');
    my $id = _validate_path_id($channel_id, 'payment_channel_id');
    my $in = _require_hashref($params, 'simulate_payment_channel_deposit');

    my %allowed = map { $_ => 1 } qw(amount currency network stage);
    _reject_unknown_keys($in, \%allowed, 'simulate_payment_channel_deposit');

    my $amount   = _require_positive_decimal_string($in->{amount}, 'amount');
    my $currency = _require_non_empty_string($in->{currency}, 'currency', 32);
    my $network  = _require_non_empty_string($in->{network},  'network',  32);

    my %payload = (
        amount   => "$amount",
        currency => "$currency",
        network  => "$network",
    );

    if (defined $in->{stage}) {
        if (ref($in->{stage}) || !$CHANNEL_SIM_STAGES{$in->{stage}}) {
            die WebService::Paymos::Error->new(
                code   => 'validation_error',
                field  => 'stage',
                detail => 'stage must be one of: confirming, reorged, confirmed',
            );
        }
        $payload{stage} = "$in->{stage}";
    }

    return $self->_request(
        'POST',
        "/v1/sandbox/payment-channels/$id/simulate-deposit",
        payload => \%payload,
    );
}

sub list_payment_channel_deposits {
    my ($self, $filters) = @_;
    $self->_require_payment_key('Payment channel deposits require a Payment (pk_) API key');
    my $clean = _validate_unix_list_filters($filters, \%DEPOSIT_LIST_ALLOWED, 'list_payment_channel_deposits');
    my $query = build_query($clean);
    return $self->_request('GET', '/v1/payment-channel-deposits', query => $query);
}

sub get_payment_channel_deposit {
    my ($self, $deposit_id) = @_;
    $self->_require_payment_key('Payment channel deposits require a Payment (pk_) API key');
    my $id = _validate_path_id($deposit_id, 'deposit_id');
    return $self->_request('GET', "/v1/payment-channel-deposits/$id");
}

sub create_refund {
    my ($self, $params) = @_;
    $self->_require_payment_key('Refunds require a Payment (pk_) API key');
    my $in = _require_hashref($params, 'create_refund');

    # Strictly enforce { invoice_id, mode, external_order_id } — amount, currency,
    # network, and destination address are server-calculated by Paymos.
    _reject_unknown_keys($in, \%CREATE_REFUND_ALLOWED, 'create_refund');

    my $invoice_id        = _validate_path_id($in->{invoice_id}, 'invoice_id');
    my $external_order_id = _require_non_empty_string($in->{external_order_id}, 'external_order_id', 200);
    my $mode              = $in->{mode};

    if (!defined $mode || ref($mode) || !$REFUND_MODES{$mode}) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => 'mode',
            detail => 'Refund mode must be either full or overpayment',
        );
    }

    return $self->_request(
        'POST',
        '/v1/refunds',
        payload => {
            invoice_id        => "$invoice_id",
            mode              => "$mode",
            external_order_id => "$external_order_id",
        },
    );
}

sub get_refund {
    my ($self, $refund_id) = @_;
    $self->_require_payment_key('Refunds require a Payment (pk_) API key');
    my $id = _validate_path_id($refund_id, 'refund_id');
    return $self->_request('GET', "/v1/refunds/$id");
}

sub list_refunds {
    my ($self, $filters) = @_;
    $self->_require_payment_key('Refunds require a Payment (pk_) API key');

    my $clean = {};
    if (defined $filters) {
        my $in = _require_hashref($filters, 'list_refunds');
        _reject_unknown_keys($in, \%REFUND_LIST_ALLOWED, 'list_refunds');

        $clean = _validate_common_list_filters($in);

        if (defined $in->{invoice_id}) {
            $clean->{invoice_id} = _validate_path_id($in->{invoice_id}, 'invoice_id');
        }

        my ($from_epoch, $from_frac);
        my ($to_epoch, $to_frac);

        if (defined $in->{created_from}) {
            ($from_epoch, $from_frac) = _validate_rfc3339($in->{created_from}, 'created_from');
            $clean->{created_from} = "$in->{created_from}";
        }
        if (defined $in->{created_to}) {
            ($to_epoch, $to_frac) = _validate_rfc3339($in->{created_to}, 'created_to');
            $clean->{created_to} = "$in->{created_to}";
        }
        if (defined $from_epoch && defined $to_epoch) {
            my $cmp = ($from_epoch <=> $to_epoch) || ($from_frac cmp $to_frac);
            if ($cmp >= 0) {
                die WebService::Paymos::Error->new(
                    code   => 'validation_error',
                    field  => 'created_to',
                    detail => 'created_to must be later than created_from',
                );
            }
        }
    }

    my $query = build_query($clean);
    return $self->_request('GET', '/v1/refunds', query => $query);
}

sub simulate_refund {
    my ($self, $refund_id, $status_or_params) = @_;
    $self->_require_sandbox_payment_key('Sandbox refund simulation requires a Sandbox Payment (pk_test_) API key');
    my $id = _validate_path_id($refund_id, 'refund_id');

    my $status = ref($status_or_params) eq 'HASH' ? $status_or_params->{status} : $status_or_params;
    if (ref($status_or_params) eq 'HASH') {
        _reject_unknown_keys($status_or_params, { status => 1 }, 'simulate_refund');
    }
    if (!defined $status || ref($status) || !$REFUND_SIM_STATUSES{$status}) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => 'status',
            detail => 'Sandbox refund status must be one of: completed, failed, cancelled',
        );
    }

    return $self->_request(
        'POST',
        "/v1/sandbox/refunds/$id/simulate",
        payload => { status => "$status" },
    );
}

# ── Payout Endpoints (rk_live_* / rk_test_*) ───────────────────────────────

sub get_balances {
    my ($self) = @_;
    $self->_require_payout_key('Balances require a Payout (rk_) API key');
    return $self->_request('GET', '/v1/balances');
}

sub create_withdrawal {
    my ($self, $params) = @_;
    $self->_require_payout_key('Withdrawals require a Payout (rk_) API key');
    my $in = _require_hashref($params, 'create_withdrawal');
    _reject_unknown_keys($in, \%CREATE_WITHDRAWAL_ALLOWED, 'create_withdrawal');

    my $destination = _require_non_empty_string($in->{destination_address}, 'destination_address', 256);
    my $network     = _require_non_empty_string($in->{network},             'network',             32);
    my $currency    = _require_non_empty_string($in->{currency},            'currency',            32);
    my $amount      = _require_positive_decimal_string($in->{amount},       'amount');
    my $ext_id      = _require_non_empty_string($in->{external_order_id},   'external_order_id',   200);

    return $self->_request(
        'POST',
        '/v1/withdrawals',
        payload => {
            destination_address => "$destination",
            network             => "$network",
            currency            => "$currency",
            amount              => "$amount",
            external_order_id   => "$ext_id",
        },
    );
}

sub get_withdrawal {
    my ($self, $withdrawal_id) = @_;
    $self->_require_payout_key('Withdrawals require a Payout (rk_) API key');
    my $id = _validate_path_id($withdrawal_id, 'withdrawal_id');
    return $self->_request('GET', "/v1/withdrawals/$id");
}

sub list_withdrawals {
    my ($self, $filters) = @_;
    $self->_require_payout_key('Withdrawals require a Payout (rk_) API key');
    my $clean = _validate_unix_list_filters($filters, \%WITHDRAWAL_LIST_ALLOWED, 'list_withdrawals');
    my $query = build_query($clean);
    return $self->_request('GET', '/v1/withdrawals', query => $query);
}

sub cancel_withdrawal {
    my ($self, $withdrawal_id, $reason_or_params) = @_;
    $self->_require_payout_key('Withdrawals require a Payout (rk_) API key');
    my $id     = _validate_path_id($withdrawal_id, 'withdrawal_id');
    my $reason = _extract_reason($reason_or_params);
    return $self->_request('POST', "/v1/withdrawals/$id/cancel", payload => { reason => "$reason" });
}

sub simulate_withdrawal_completion {
    my ($self, $withdrawal_id) = @_;
    $self->_require_sandbox_payout_key('Sandbox withdrawal completion requires a Sandbox Payout (rk_test_) API key');
    my $id = _validate_path_id($withdrawal_id, 'withdrawal_id');
    return $self->_request('POST', "/v1/sandbox/withdrawals/$id/simulate-completion");
}

# ── Internal Transport & Retry Engine ──────────────────────────────────────

sub _request {
    my ($self, $method, $path, %opts) = @_;

    $method = uc($method);
    my $query     = defined $opts{query}     ? $opts{query}     : '';
    my $anonymous = $opts{anonymous} ? 1 : 0;

    my $body_bytes = '';
    if (exists $opts{payload} && defined $opts{payload}) {
        $body_bytes = JSON::PP->new->utf8(1)->canonical(1)->encode($opts{payload});
    }

    my $url      = $self->{base_url} . $path . $query;
    my $attempts = 0;

    while (1) {
        my $now = int($self->{_clock}->());

        my %headers = (
            'Accept'     => 'application/json',
            'User-Agent' => $self->{user_agent},
        );
        if (!$anonymous) {
            my $timestamp = '' . $now;
            $headers{'Authorization'}       = $self->{_auth_fn}->($timestamp, $method, $path, $query, $body_bytes);
            $headers{'X-Request-Timestamp'} = $timestamp;
        }
        if (length($body_bytes) > 0) {
            $headers{'Content-Type'} = 'application/json';
        }

        my $res = $self->_dispatch_http($method, $url, \%headers, $body_bytes);

        my $status = defined $res->{status} ? int($res->{status}) : 599;
        my $raw    = defined $res->{content} ? $res->{content} : '';
        my $rhdr   = ref($res->{headers}) eq 'HASH' ? $res->{headers} : {};

        # HTTP::Tiny signals local transport/TLS/DNS/timeout failure with status 599.
        if ($status == 599) {
            if ($attempts < $self->{max_retries} && $SAFE_METHODS{$method}) {
                $self->_sleep_backoff($attempts, undef, $now);
                $attempts++;
                next;
            }
            my $safe_detail = $self->{_scrub_fn}->(length($raw) ? $raw : 'HTTP transport failure');
            die WebService::Paymos::Error->new(
                status => undef,
                code   => 'transport_error',
                detail => $safe_detail,
            );
        }

        # Enforce max_response_bytes on custom transports as well as HTTP::Tiny.
        my $raw_bytes = _to_wire_bytes($raw, 'response');
        {
            use bytes;
            if (length($raw_bytes) > $self->{max_response_bytes}) {
                die WebService::Paymos::Error->new(
                    status => undef,
                    code   => 'response_too_large',
                    detail => "Paymos API response exceeded maximum allowed size of $self->{max_response_bytes} bytes",
                );
            }
        }

        if ($attempts < $self->{max_retries} && _is_retryable_status($method, $status)) {
            my $retry_after = _header_value($rhdr, 'retry-after');
            $self->_sleep_backoff($attempts, $retry_after, $now);
            $attempts++;
            next;
        }

        if ($status < 200 || $status > 299) {
            # Pass client's private scrubber closure directly (secret never enters @_).
            die WebService::Paymos::Error->_from_http_response_with_scrubber(
                $status,
                $raw_bytes,
                $rhdr,
                $self->{_scrub_fn},
                $now,
            );
        }

        if (!length($raw_bytes)) {
            die WebService::Paymos::Error->new(
                status => $status,
                code   => 'empty_response',
                detail => 'Paymos API returned an empty response body',
            );
        }

        my $decoded = eval {
            local $SIG{__DIE__};
            JSON::PP->new->utf8(1)->decode($raw_bytes);
        };
        if ($@) {
            die WebService::Paymos::Error->new(
                status => $status,
                code   => 'invalid_json_response',
                detail => 'Paymos API returned invalid JSON',
            );
        }

        return $decoded;
    }
}

sub _dispatch_http {
    my ($self, $method, $url, $headers, $body_bytes) = @_;

    if (defined $self->{_transport}) {
        my $res = eval {
            local $SIG{__DIE__};
            $self->{_transport}->({
                method  => $method,
                url     => $url,
                headers => $headers,
                content => length($body_bytes) > 0 ? $body_bytes : undef,
                timeout => $self->{timeout},
            });
        };
        if (my $err = $@) {
            if (blessed($err) && $err->isa('WebService::Paymos::Error')) {
                die $err;
            }
            return {
                success => '',
                status  => 599,
                reason  => 'Transport Exception',
                content => $self->{_scrub_fn}->("$err"),
                headers => {},
            };
        }
        if (ref($res) ne 'HASH' || !defined $res->{status}) {
            die WebService::Paymos::Error->new(
                code   => 'transport_error',
                detail => 'Custom HTTP transport must return a hashref with a status key',
            );
        }
        return $res;
    }

    my $limit         = $self->{max_response_bytes};
    my $buf           = '';
    my $total         = 0;
    my $too_large     = 0;
    my $saw_data_cb   = 0;
    # Hold strong ref to previous $meta hashref so Perl cannot reuse its
    # refaddr during an internal HTTP::Tiny GET retry.
    my $last_meta_ref = undef;

    my %options = (
        headers       => $headers,
        data_callback => sub {
            my ($chunk, $meta) = @_;
            if (!defined $last_meta_ref || !defined $meta || refaddr($meta) != refaddr($last_meta_ref)) {
                $buf           = '';
                $total         = 0;
                $too_large     = 0;
                $last_meta_ref = $meta;
                $saw_data_cb   = 1;
                if (ref($meta) eq 'HASH' && ref($meta->{headers}) eq 'HASH') {
                    my $cl = _header_value($meta->{headers}, 'content-length');
                    if (defined $cl && !ref($cl) && $cl =~ /\A[0-9]+\z/ && $cl > $limit) {
                        $too_large = 1;
                        local $SIG{__DIE__};
                        die "__PAYMOS_RESPONSE_TOO_LARGE__\n";
                    }
                }
            }
            {
                use bytes;
                $total += length($chunk);
            }
            if ($total > $limit) {
                $too_large = 1;
                local $SIG{__DIE__};
                die "__PAYMOS_RESPONSE_TOO_LARGE__\n";
            }
            $buf .= $chunk;
            return;
        },
    );
    if (length($body_bytes) > 0) {
        $options{content} = $body_bytes;
    }

    my $res = do {
        local $SIG{__DIE__};
        $self->http_client->request($method, $url, \%options);
    };

    if (
        $too_large
        || (
            defined $res->{status}
            && int($res->{status}) == 599
            && defined $res->{content}
            && $res->{content} =~ /Size of response body exceeds the maximum allowed/
        )
    ) {
        die WebService::Paymos::Error->new(
            status => undef,
            code   => 'response_too_large',
            detail => "Paymos API response exceeded maximum allowed size of $limit bytes",
        );
    }

    # HTTP::Tiny only invokes data_callback on 2xx responses; bind $buf strictly
    # to the exact returned $res hashref so an empty 200 OK on an internal GET
    # retry never inherits a stale $buf from an earlier failed attempt.
    if (
        $saw_data_cb
        && defined $last_meta_ref
        && ref($res) eq 'HASH'
        && refaddr($res) == refaddr($last_meta_ref)
        && defined $res->{status}
        && int($res->{status}) >= 200
        && int($res->{status}) <= 299
    ) {
        $res->{content} = $buf;
    }

    return $res;
}

sub _is_retryable_status {
    my ($method, $status) = @_;
    return 1 if $status == 429 && ($SAFE_METHODS{$method} || $method eq 'POST');
    return 1 if $status >= 500 && $status < 599 && $SAFE_METHODS{$method};
    return 0;
}

sub _sleep_backoff {
    my ($self, $attempt, $retry_after_header, $now) = @_;
    my $delay = $self->{base_delay} * (2 ** $attempt);
    my $parsed_ra = WebService::Paymos::Error::parse_retry_after($retry_after_header, $now);
    if (defined $parsed_ra && $parsed_ra > $delay) {
        $delay = $parsed_ra;
    }
    if ($delay > $self->{max_retry_delay}) {
        $delay = $self->{max_retry_delay};
    }
    $self->{_sleeper}->($delay);
    return;
}

sub _header_value {
    my ($headers, $name) = @_;
    my $target = lc($name);
    for my $k (keys %{$headers}) {
        next unless lc($k) eq $target;
        my $v = $headers->{$k};
        return ref($v) eq 'ARRAY' ? $v->[0] : $v;
    }
    return undef;
}

sub _build_canonical_string {
    my ($timestamp, $method, $path, $query, $body) = @_;

    for my $check (
        [ 'timestamp', $timestamp ],
        [ 'method',    $method    ],
        [ 'path',      $path      ],
        [ 'query',     $query     ],
        [ 'body',      $body      ],
    ) {
        my ($field, $raw) = @{$check};
        if (defined $raw && ref($raw)) {
            die WebService::Paymos::Error->new(
                code   => 'validation_error',
                field  => $field,
                detail => "$field must be a scalar string",
            );
        }
    }

    my $ts = defined $timestamp ? "$timestamp" : '';
    my $m  = uc(defined $method ? "$method" : '');
    my $p  = defined $path      ? "$path"   : '';
    my $q  = defined $query     ? "$query"  : '';

    for my $pair (
        [ 'timestamp', $ts ],
        [ 'method',    $m  ],
        [ 'path',      $p  ],
        [ 'query',     $q  ],
    ) {
        my ($field, $val) = @{$pair};
        if ($val =~ /[\x00-\x1F\x7F]/) {
            die WebService::Paymos::Error->new(
                code   => 'validation_error',
                field  => $field,
                detail => "$field must not contain control or newline characters",
            );
        }
    }
    if ($m !~ /\A[A-Z]+\z/) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => 'method',
            detail => 'HTTP method must contain only ASCII letters',
        );
    }

    my $body_bytes = defined $body ? _to_wire_bytes($body, 'body') : '';
    my $body_hash;
    {
        use bytes;
        # Bodyless requests MUST sign an empty string body_hash (never sha256("")).
        $body_hash = length($body_bytes) > 0
            ? Digest::SHA::sha256_hex($body_bytes)
            : '';
    }

    return join("\n", $ts, $m, $p, $q, $body_hash);
}

# ── Scope Isolation Guards ─────────────────────────────────────────────────

sub _require_payment_key {
    my ($self, $detail) = @_;
    if ($self->{key_type} ne 'payment') {
        die WebService::Paymos::Error->new(
            status => 403,
            code   => 'payment_key_required',
            detail => $detail,
        );
    }
    return 1;
}

sub _require_sandbox_payment_key {
    my ($self, $detail) = @_;
    $self->_require_payment_key('Payment endpoints require a Payment (pk_) API key');
    if ($self->{environment} ne 'sandbox') {
        die WebService::Paymos::Error->new(
            status => 403,
            code   => 'sandbox_key_required',
            detail => $detail,
        );
    }
    return 1;
}

sub _require_payout_key {
    my ($self, $detail) = @_;
    if ($self->{key_type} ne 'payout') {
        die WebService::Paymos::Error->new(
            status => 403,
            code   => 'payout_key_required',
            detail => $detail,
        );
    }
    return 1;
}

sub _require_sandbox_payout_key {
    my ($self, $detail) = @_;
    $self->_require_payout_key('Withdrawals require a Payout (rk_) API key');
    if ($self->{environment} ne 'sandbox') {
        die WebService::Paymos::Error->new(
            status => 403,
            code   => 'sandbox_key_required',
            detail => $detail,
        );
    }
    return 1;
}

# ── Input Validation Helpers ───────────────────────────────────────────────

sub _parse_api_key {
    my ($api_key) = @_;

    if (!defined $api_key || ref($api_key) || $api_key !~ /\A(pk|rk)_(live|test)_[A-Za-z0-9._-]+\z/) {
        die WebService::Paymos::Error->new(
            code   => 'invalid_api_key',
            field  => 'api_key',
            detail => 'api_key must start with pk_live_, pk_test_, rk_live_, or rk_test_',
        );
    }

    my $key_type    = $1 eq 'pk' ? 'payment' : 'payout';
    my $environment = $2 eq 'live' ? 'production' : 'sandbox';
    return ($key_type, $environment);
}

sub _validate_base_url {
    my ($url) = @_;

    if (!defined $url || ref($url) || !length($url) || $url =~ /[\s\x00-\x1F\x7F]/) {
        die WebService::Paymos::Error->new(
            code   => 'configuration_error',
            field  => 'base_url',
            detail => 'base_url must be a valid absolute origin URL',
        );
    }

    # Reject userinfo (@), query (?), fragment (#), leading-zero ports, or non-empty paths.
    if ($url !~ m{\A(https?)://(\[::1\]|[A-Za-z0-9.-]+)(?::([1-9][0-9]{0,4}))?/?\z}i) {
        die WebService::Paymos::Error->new(
            code   => 'configuration_error',
            field  => 'base_url',
            detail => 'base_url must be an absolute http(s) origin without path, query, fragment, userinfo, or leading-zero port',
        );
    }

    my ($scheme, $host, $port) = (lc($1), lc($2), $3);

    if (defined $port && $port > 65535) {
        die WebService::Paymos::Error->new(
            code   => 'configuration_error',
            field  => 'base_url',
            detail => 'base_url port must be between 1 and 65535',
        );
    }

    if ($host ne '[::1]') {
        if (length($host) > 253 || $host =~ /\A\./ || $host =~ /\.\z/ || $host =~ /\.\./) {
            die WebService::Paymos::Error->new(
                code   => 'configuration_error',
                field  => 'base_url',
                detail => 'base_url contains an invalid host',
            );
        }
        for my $label (split /\./, $host, -1) {
            if ($label !~ /\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/) {
                die WebService::Paymos::Error->new(
                    code   => 'configuration_error',
                    field  => 'base_url',
                    detail => 'base_url contains an invalid host label',
                );
            }
        }
    }

    my $is_loopback = ($host eq 'localhost' || $host eq '127.0.0.1' || $host eq '[::1]') ? 1 : 0;

    if ($scheme eq 'http' && !$is_loopback) {
        die WebService::Paymos::Error->new(
            code   => 'insecure_base_url',
            field  => 'base_url',
            detail => 'HTTPS is required for all non-loopback base_url origins (HTTP is allowed only for localhost, 127.0.0.1, or [::1])',
        );
    }

    my $normalized = "$scheme://$host" . (defined $port ? ":$port" : '');
    return $normalized;
}

sub _validate_path_id {
    my ($id, $field) = @_;
    if (!defined $id || ref($id) || $id !~ /\A[A-Za-z0-9_-]{1,128}\z/) {
        die WebService::Paymos::Error->new(
            code   => 'invalid_resource_id',
            field  => $field,
            detail => "$field must match [A-Za-z0-9_-] (1..128 chars) with no slashes, dots, or control characters",
        );
    }
    return "$id";
}

sub _require_hashref {
    my ($val, $op) = @_;
    if (ref($val) ne 'HASH') {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            detail => "$op expects a hash reference of parameters",
        );
    }
    return $val;
}

sub _reject_unknown_keys {
    my ($hash, $allowed, $op) = @_;
    for my $k (sort keys %{$hash}) {
        if (!$allowed->{$k}) {
            die WebService::Paymos::Error->new(
                code   => 'validation_error',
                field  => $k,
                detail => "Unsupported field '$k' for $op",
            );
        }
    }
    return 1;
}

sub _require_non_empty_string {
    my ($val, $field, $max_len) = @_;
    if (!defined $val || ref($val) || $val !~ /\S/ || $val =~ /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => $field,
            detail => "$field must be a non-empty string",
        );
    }
    my $str = "$val";
    _encode_utf8_text($str, $field, 0);
    if (defined $max_len && length($str) > $max_len) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => $field,
            detail => "$field exceeds maximum length of $max_len characters",
        );
    }
    return $str;
}

sub _require_positive_decimal_string {
    my ($val, $field) = @_;
    if (!defined $val || ref($val)) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => $field,
            detail => "$field must be a positive decimal string (for example, '50.00')",
        );
    }
    my $str = "$val";
    if ($str !~ /\A(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\z/ || $str !~ /[1-9]/) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => $field,
            detail => "$field must be a positive decimal string (for example, '50.00')",
        );
    }
    return $str;
}

sub _require_non_negative_decimal_string {
    my ($val, $field) = @_;
    if (!defined $val || ref($val)) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => $field,
            detail => "$field must be a non-negative decimal string",
        );
    }
    my $str = "$val";
    if ($str !~ /\A(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\z/) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => $field,
            detail => "$field must be a non-negative decimal string",
        );
    }
    return $str;
}

sub _validate_invoice_products {
    my ($products) = @_;
    if (ref($products) ne 'ARRAY' || @{$products} < 1 || @{$products} > 50) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => 'products',
            detail => 'products must be an array reference with 1 to 50 line items',
        );
    }

    my %item_allowed = map { $_ => 1 } qw(title description quantity unit_amount);
    my @out;
    for my $item (@{$products}) {
        if (ref($item) ne 'HASH') {
            die WebService::Paymos::Error->new(
                code   => 'validation_error',
                field  => 'products',
                detail => 'Each product entry must be a hash reference',
            );
        }
        _reject_unknown_keys($item, \%item_allowed, 'create_invoice.products');

        my $title = _require_non_empty_string($item->{title}, 'products.title', 200);
        my $qty   = $item->{quantity};
        if (!defined $qty || ref($qty) || $qty !~ /\A[1-9][0-9]{0,9}\z/ || $qty > 2_147_483_647) {
            die WebService::Paymos::Error->new(
                code   => 'validation_error',
                field  => 'products.quantity',
                detail => 'Product quantity must be a positive 32-bit integer',
            );
        }
        my $unit = _require_non_negative_decimal_string($item->{unit_amount}, 'products.unit_amount');

        my %clean_item = (
            title       => "$title",
            quantity    => int($qty) + 0,
            unit_amount => "$unit",
        );
        if (defined $item->{description}) {
            if (ref($item->{description})) {
                die WebService::Paymos::Error->new(
                    code   => 'validation_error',
                    field  => 'products.description',
                    detail => 'Product description must be a string up to 2000 characters',
                );
            }
            my $desc = "$item->{description}";
            _encode_utf8_text($desc, 'products.description', 0);
            if (length($desc) > 2000) {
                die WebService::Paymos::Error->new(
                    code   => 'validation_error',
                    field  => 'products.description',
                    detail => 'Product description must be a string up to 2000 characters',
                );
            }
            $clean_item{description} = $desc;
        }
        push @out, \%clean_item;
    }

    return \@out;
}

sub _extract_reason {
    my ($reason_or_params) = @_;
    my $reason;
    if (ref($reason_or_params) eq 'HASH') {
        _reject_unknown_keys($reason_or_params, { reason => 1 }, 'cancel');
        $reason = $reason_or_params->{reason};
    }
    else {
        $reason = $reason_or_params;
    }

    if (!defined $reason || ref($reason) || $reason !~ /\S/ || length($reason) > MAX_REASON_LENGTH) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => 'reason',
            detail => 'Cancellation reason must be a non-empty string between 1 and 500 characters',
        );
    }
    my $str = "$reason";
    _encode_utf8_text($str, 'reason', 0);
    return $str;
}

sub _validate_common_list_filters {
    my ($in) = @_;
    my %clean;

    if (defined $in->{limit}) {
        my $limit = $in->{limit};
        if (ref($limit) || $limit !~ /\A[1-9][0-9]{0,2}\z/ || $limit > MAX_LIST_LIMIT) {
            die WebService::Paymos::Error->new(
                code   => 'validation_error',
                field  => 'limit',
                detail => 'limit must be an integer between 1 and 100',
            );
        }
        $clean{limit} = '' . int($limit);
    }

    if (exists $in->{cursor} && defined $in->{cursor}) {
        $clean{cursor} = _require_non_empty_string($in->{cursor}, 'cursor');
    }

    if (defined $in->{status}) {
        my $st = $in->{status};
        if (ref($st) eq 'ARRAY') {
            if (!@{$st}) {
                die WebService::Paymos::Error->new(
                    code   => 'validation_error',
                    field  => 'status',
                    detail => 'status array must not be empty',
                );
            }
            my %seen;
            my @list;
            for my $item (@{$st}) {
                my $s = _require_non_empty_string($item, 'status', 64);
                if ($seen{$s}++) {
                    die WebService::Paymos::Error->new(
                        code   => 'validation_error',
                        field  => 'status',
                        detail => "Duplicate status filter '$s' is not allowed",
                    );
                }
                push @list, $s;
            }
            $clean{status} = \@list;
        }
        else {
            $clean{status} = _require_non_empty_string($st, 'status', 64);
        }
    }

    for my $str_field (qw(external_order_id external_id project_id payment_channel_id)) {
        if (defined $in->{$str_field}) {
            $clean{$str_field} = _require_non_empty_string($in->{$str_field}, $str_field, 200);
        }
    }

    return \%clean;
}

sub _validate_unix_list_filters {
    my ($filters, $allowed, $op) = @_;
    return {} unless defined $filters;

    my $in = _require_hashref($filters, $op);
    _reject_unknown_keys($in, $allowed, $op);

    my $clean = _validate_common_list_filters($in);

    for my $ts_field (qw(created_from created_to confirmed_from)) {
        next unless defined $in->{$ts_field};
        my $v = $in->{$ts_field};
        if (ref($v) || $v !~ /\A(?:0|[1-9][0-9]{0,11})\z/ || $v > MAX_UNIX_TIMESTAMP) {
            die WebService::Paymos::Error->new(
                code   => 'validation_error',
                field  => $ts_field,
                detail => "$ts_field must be a canonical non-negative Unix timestamp integer in seconds",
            );
        }
        $clean->{$ts_field} = "$v";
    }

    if (defined $clean->{created_from} && defined $clean->{created_to}
        && $clean->{created_from} >= $clean->{created_to}) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => 'created_to',
            detail => 'created_to must be later than created_from',
        );
    }

    return $clean;
}

sub _validate_rfc3339 {
    my ($val, $field) = @_;

    if (
        !defined $val || ref($val)
        || $val !~ /\A([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?(?:([Zz])|([+-])([0-9]{2}):([0-9]{2}))\z/
    ) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => $field,
            detail => "$field must be a valid RFC 3339 timestamp with timezone (for example, '2026-01-15T00:00:00Z')",
        );
    }

    my ($year, $mon, $day, $hour, $min, $sec, $frac, $z, $sign, $tz_h, $tz_m)
        = (int($1), int($2), int($3), int($4), int($5), int($6), $7 // '', $8, $9, $10, $11);

    my @dim = (0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31);
    if (($year % 4 == 0 && $year % 100 != 0) || $year % 400 == 0) {
        $dim[2] = 29;
    }

    if ($mon < 1 || $mon > 12 || $day < 1 || $day > $dim[$mon]
        || $hour > 23 || $min > 59 || $sec > 59) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => $field,
            detail => "$field contains an out-of-range calendar date or time",
        );
    }

    my $offset_seconds = 0;
    if (!defined $z) {
        $tz_h = int($tz_h);
        $tz_m = int($tz_m);
        if ($tz_h > 23 || $tz_m > 59) {
            die WebService::Paymos::Error->new(
                code   => 'validation_error',
                field  => $field,
                detail => "$field contains an invalid RFC 3339 timezone offset",
            );
        }
        $offset_seconds = ($tz_h * 3600) + ($tz_m * 60);
        $offset_seconds = -$offset_seconds if $sign eq '-';
    }

    # Pure integer proleptic Gregorian civil-to-days UTC epoch calculation:
    # avoids Time::Local 2-digit year ambiguity and 32-bit time_t limits.
    my $days  = _civil_to_days($year, $mon, $day);
    my $epoch = $days * 86400 + $hour * 3600 + $min * 60 + $sec - $offset_seconds;

    my $padded_frac = substr($frac . ('0' x 9), 0, 9);
    return ($epoch, $padded_frac);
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

sub _encode_utf8_text {
    my ($value, $field, $is_secret) = @_;
    return '' unless defined $value;
    my $bytes = eval {
        local $SIG{__DIE__};
        Encode::encode('UTF-8', "$value", Encode::FB_CROAK | Encode::LEAVE_SRC);
    };
    if ($@) {
        die WebService::Paymos::Error->new(
            code   => $is_secret ? 'configuration_error' : 'validation_error',
            field  => $field,
            detail => "$field contains invalid Unicode characters",
        );
    }
    return $bytes;
}

sub _to_wire_bytes {
    my ($value, $field) = @_;
    return '' unless defined $value;
    if (ref($value)) {
        die WebService::Paymos::Error->new(
            code   => 'validation_error',
            field  => $field,
            detail => "$field must be a scalar byte or UTF-8 string",
        );
    }
    return $value unless utf8::is_utf8($value);
    my $bytes = eval {
        local $SIG{__DIE__};
        Encode::encode('UTF-8', $value, Encode::FB_CROAK | Encode::LEAVE_SRC);
    };
    if ($@) {
        die WebService::Paymos::Error->new(
            code   => 'invalid_utf8',
            field  => $field,
            detail => "$field contains invalid Unicode characters",
        );
    }
    return $bytes;
}

1;

__END__

=encoding utf8

=head1 NAME

WebService::Paymos - Official Perl client for the Paymos Merchant API v1

=head1 VERSION

Version v1.0.0

=head1 SYNOPSIS

    use WebService::Paymos;
    use WebService::Paymos::Webhook;

    # 1. Accept payments with a Payment key (pk_live_* or pk_test_*)
    my $payments = WebService::Paymos->new(
        api_key    => $ENV{PAYMOS_PAYMENT_KEY},
        api_secret => $ENV{PAYMOS_PAYMENT_SECRET},
    );

    my $invoice = $payments->create_invoice({
        project_id           => 'prj_74BPZFhr9qy9Uz2fbRkdJX',
        amount               => '49.00',
        currency             => 'USD',
        external_order_id    => 'order-10042',
        customer_fee_percent => 0,
    });
    print "Checkout URL: $invoice->{payment_url}\n";

    # 2. Verify incoming webhooks in constant time
    my $webhook = WebService::Paymos::Webhook->new(
        secret => $ENV{PAYMOS_WEBHOOK_SECRET},
    );
    my $event = $webhook->parse_event($raw_body, $signature_header);

    # 3. Send payouts & inspect balances with a separate Payout key (rk_live_* or rk_test_*)
    my $payouts = WebService::Paymos->new(
        api_key    => $ENV{PAYMOS_PAYOUT_KEY},
        api_secret => $ENV{PAYMOS_PAYOUT_SECRET},
    );

    my $balances = $payouts->get_balances();
    my $withdrawal = $payouts->create_withdrawal({
        destination_address => 'TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE',
        network             => 'TRC20',
        currency            => 'USDT',
        amount              => '25.00',
        external_order_id   => 'payout-20091',
    });

=head1 DESCRIPTION

C<WebService::Paymos> is the official Perl SDK for the Paymos crypto payment processor Merchant API v1 (L<https://paymos.io>). It provides canonical HMAC-SHA256 request signing, strict key-scope isolation between Payment (C<pk_*>) and Payout (C<rk_*>) keys, constant-time webhook verification (L<WebService::Paymos::Webhook>), and structured RFC 9457 C<ProblemDetails> exception handling (L<WebService::Paymos::Error>) using Perl core modules plus TLS certificate verification.

Both Production (C<pk_live_*> / C<rk_live_*>) and Sandbox (C<pk_test_*> / C<rk_test_*>) credentials talk to the single API origin C<https://api.paymos.io>.

For complete API guides and references, see:

=over 4

=item * Platform Home: L<https://paymos.io>

=item * API Overview: L<https://paymos.io/docs/overview>

=item * Server SDKs: L<https://paymos.io/docs/server-sdks>

=item * Webhooks Reference: L<https://paymos.io/docs/webhooks>

=item * Webhook Verification Guide: L<https://paymos.io/docs/webhooks/verify>

=item * Supported Currencies and Networks: L<https://paymos.io/docs/supported-currencies>

=item * Pricing: L<https://paymos.io/pricing>

=back

=head1 SUPPORTED ASSETS AND NETWORKS

Paymos is a custodial crypto payment processor supporting B<4 stablecoins> (C<USDT>, C<USDC>, C<USD1>, C<DAI>) and B<1 gold-backed asset> (C<XAUT>) with unified merchant balances per asset.

=over 4

=item * B<13 Mainnet Deposit Networks:> C<TRC20>, C<ERC20>, C<BEP20>, C<POLYGON>, C<ARBITRUM>, C<OPTIMISM>, C<BASE>, C<AVAX>, C<SOL>, C<TON>, C<NEAR>, C<SUI>, and C<PLASMA>.

=item * B<11 Mainnet Withdrawal Networks:> C<TRC20>, C<ERC20>, C<BEP20>, C<POLYGON>, C<ARBITRUM>, C<OPTIMISM>, C<BASE>, C<AVAX>, C<SOL>, C<TON>, and C<PLASMA>. C<NEAR> and C<SUI> are deposit-only and cannot be used as withdrawal destinations.

=back

Full asset-by-network availability is maintained at L<https://paymos.io/docs/supported-currencies>.

=head1 PRICING AND FEES

=over 4

=item * B<Incoming Processing Fee:> Standard B<1.0%> per settled incoming transfer (floored, configurable C<0-100%> pass-through to the payer via C<customer_fee_percent> or project defaults; Enterprise B<0.3%> rate available on request).

=item * B<Withdrawals:> B<0% Paymos withdrawal commission>. Only the route's disclosed, subsidised network fee applies; failed or cancelled payouts return 100% of C<amount + fee> to the available balance.

=back

See L<https://paymos.io/pricing> for current terms.

=head1 CONSTRUCTOR

=head2 new

    my $client = WebService::Paymos->new(
        api_key            => $ENV{PAYMOS_PAYMENT_KEY},    # required: pk_live_*, pk_test_*, rk_live_*, or rk_test_*
        api_secret         => $ENV{PAYMOS_PAYMENT_SECRET}, # required
        base_url           => 'https://api.paymos.io',     # optional; HTTPS enforced for non-loopback hosts
        timeout            => 30,                          # optional; finite positive seconds (default: 30)
        max_retries        => 2,                           # optional; 0..20 (default: 2)
        base_delay         => 0.150,                       # optional; exponential backoff base in seconds
        max_retry_delay    => 60,                          # optional; upper cap for Retry-After/backoff sleep
        max_response_bytes => 4_194_304,                   # optional; maximum HTTP response size (default: 4 MiB)
        user_agent         => 'paymos-perl/1.0.0',         # optional; non-empty printable ASCII
    );

Creates a configured Paymos API client. Validates the key prefix, C<base_url>, C<user_agent>, and numeric bounds immediately:

=over 4

=item * Non-loopback C<base_url> origins MUST use C<https://>. Plain C<http://> is accepted ONLY for loopback testing origins (C<localhost>, C<127.0.0.1>, or C<[::1]>).

=item * The default C<HTTP::Tiny> transport is explicitly configured with C<< verify_SSL => 1 >>, C<< max_redirect => 0 >>, C<< max_size => $max_response_bytes >> (for non-2xx error bodies), and a streaming C<data_callback> enforcing C<max_response_bytes> (for 2xx bodies) so TLS certificates are always validated, signed C<Authorization> headers are never leaked across redirects, RFC 9457 error bodies are preserved intact, and oversized responses are aborted before exhausting memory.

=item * C<api_secret> is kept exclusively inside private lexical closures (never stored on the blessed hash and never passed as a Perl subroutine argument) and scrubbed from all error paths before truncation.

=back

Optional test-only hooks C<transport>, C<clock>, and C<sleeper> (each a C<CODE> reference) may be supplied for deterministic unit tests without network I/O.

=head1 PAYMENT METHODS (pk_live_* / pk_test_*)

All payment methods enforce Payment key scope (C<pk_*>) before making any network request and throw L<WebService::Paymos::Error> (C<payment_key_required>) if called with a Payout (C<rk_*>) key.

=head2 create_invoice

    my $invoice = $payments->create_invoice({
        project_id           => 'prj_...',
        amount               => '47.00',             # positive decimal string
        currency             => 'USD',               # fiat code or supported crypto asset
        external_order_id    => 'order-1234',        # idempotency key; must not start with wgt_
        network              => 'TRC20',             # optional; locks crypto invoice to network
        customer_fee_percent => 0,                   # optional integer 0..100
        client_id            => 'cust-42',           # optional
        products             => [                    # optional 1..50 checkout line items
            {
                title       => 'Studio Pro',
                description => 'One-month access',
                quantity    => 2,
                unit_amount => '24.50',
            },
        ],
    });

Calls C<POST /v1/invoices>. Rejects C<external_order_id> starting with the reserved C<wgt_> prefix, invalid decimal strings, or out-of-range C<customer_fee_percent> before any network request.

=head2 get_invoice

    my $invoice = $payments->get_invoice($invoice_id);

Calls C<GET /v1/invoices/{id}>.

=head2 list_invoices

    my $page = $payments->list_invoices({
        limit             => 50,
        cursor            => $cursor,
        project_id        => 'prj_...',
        external_order_id => 'order-1234',
        status            => [ 'paid', 'paid_over' ],
        created_from      => 1700000000,
        created_to        => 1700086400,
    });

Calls C<GET /v1/invoices> with deterministic sorted RFC 3986 query parameters.

=head2 cancel_invoice

    my $invoice = $payments->cancel_invoice($invoice_id, 'Customer cancelled order');
    # or:
    my $invoice = $payments->cancel_invoice($invoice_id, { reason => 'Customer cancelled order' });

Calls C<POST /v1/invoices/{id}/cancel>. Validates C<reason> is 1 to 500 non-whitespace characters.

=head2 confirm_payment

    my $invoice = $payments->confirm_payment($invoice_id, {
        currency => 'USDT',
        network  => 'TRC20',
    });

Calls C<POST /v1/invoices/{id}/confirm-payment> to lock the rate and allocate a deposit address for Host-to-Host checkouts.

=head2 simulate_sandbox_payment

    my $invoice = $payments->simulate_sandbox_payment($invoice_id, { outcome => 'paid' });
    # Also accepts 'paid' directly or { stage => 'paid' }

Calls C<POST /v1/sandbox/invoices/{id}/simulate-payment>. Strictly requires a Sandbox Payment key (C<pk_test_*>) and rejects both C<pk_live_*> and C<rk_*> before any network request. Valid outcomes: C<paid>, C<overpaid>, C<underpay>, C<cancel>, C<paid_late>.

=head2 create_payment_channel

    my $channel = $payments->create_payment_channel({
        project_id  => 'prj_...',
        external_id => 'customer-42',
    });

Calls C<POST /v1/payment-channels>. Idempotent per C<(project_id, external_id)> within the key's environment.

=head2 get_payment_channel

    my $channel = $payments->get_payment_channel($channel_id);

Calls C<GET /v1/payment-channels/{id}>.

=head2 list_payment_channels

    my $page = $payments->list_payment_channels({
        limit       => 20,
        cursor      => $cursor,
        project_id  => 'prj_...',
        external_id => 'customer-42',
        status      => 'active',
    });

Calls C<GET /v1/payment-channels>.

=head2 block_payment_channel

    my $channel = $payments->block_payment_channel($channel_id);

Calls bodyless C<POST /v1/payment-channels/{id}/block>.

=head2 unblock_payment_channel

    my $channel = $payments->unblock_payment_channel($channel_id);

Calls bodyless C<POST /v1/payment-channels/{id}/unblock>.

=head2 simulate_payment_channel_deposit

    my $deposit = $payments->simulate_payment_channel_deposit($channel_id, {
        amount   => '25.00',
        currency => 'USDT',
        network  => 'TRC20',
        stage    => 'confirmed', # optional: confirming, reorged, confirmed
    });

Calls C<POST /v1/sandbox/payment-channels/{id}/simulate-deposit>. Strictly requires C<pk_test_*>.

=head2 list_payment_channel_deposits

    my $feed = $payments->list_payment_channel_deposits({
        limit              => 50,
        cursor             => $cursor,
        project_id         => 'prj_...',
        payment_channel_id => 'pc_...',
        confirmed_from     => 1700000000,
    });

Calls C<GET /v1/payment-channel-deposits> to poll the confirmed-deposit integration feed.

=head2 get_payment_channel_deposit

    my $deposit = $payments->get_payment_channel_deposit($deposit_id);

Calls C<GET /v1/payment-channel-deposits/{id}>.

=head2 create_refund

    my $refund = $payments->create_refund({
        invoice_id        => 'inv_...',
        mode              => 'full',          # 'full' or 'overpayment'
        external_order_id => 'refund-ord-1',
    });

Calls C<POST /v1/refunds>. Strictly accepts ONLY C<invoice_id>, C<mode> (C<full> or C<overpayment>), and C<external_order_id>; amount and destination are server-calculated by Paymos and extra fields are rejected locally.

=head2 get_refund

    my $refund = $payments->get_refund($refund_id);

Calls C<GET /v1/refunds/{id}>.

=head2 list_refunds

    my $page = $payments->list_refunds({
        limit        => 20,
        cursor       => $cursor,
        invoice_id   => 'inv_...',
        status       => [ 'created', 'completed' ],
        created_from => '2026-01-01T00:00:00Z',      # RFC 3339 timestamp with timezone
        created_to   => '2026-02-01T00:00:00Z',      # RFC 3339 timestamp with timezone
    });

Calls C<GET /v1/refunds>. Validates that C<created_from> and C<created_to> are valid RFC 3339 timestamps with explicit timezone offsets and that C<created_to> is later than C<created_from>.

=head2 simulate_refund

    my $refund = $payments->simulate_refund($refund_id, 'completed');

Calls C<POST /v1/sandbox/refunds/{id}/simulate>. Strictly requires C<pk_test_*>. Status must be C<completed>, C<failed>, or C<cancelled>.

=head1 PAYOUT METHODS (rk_live_* / rk_test_*)

All payout methods enforce Payout key scope (C<rk_*>) before making any network request and throw L<WebService::Paymos::Error> (C<payout_key_required>) if called with a Payment (C<pk_*>) key.

=head2 get_balances

    my $balances = $payouts->get_balances();

Calls C<GET /v1/balances> and returns an array reference of unified merchant asset balances.

=head2 create_withdrawal

    my $withdrawal = $payouts->create_withdrawal({
        destination_address => 'TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE',
        network             => 'TRC20',          # one of the 11 payout networks (NEAR and SUI are deposit-only)
        currency            => 'USDT',
        amount              => '100.00',         # positive decimal string
        external_order_id   => 'payout-5001',
    });

Calls C<POST /v1/withdrawals>.

=head2 get_withdrawal

    my $withdrawal = $payouts->get_withdrawal($withdrawal_id);

Calls C<GET /v1/withdrawals/{id}>.

=head2 list_withdrawals

    my $page = $payouts->list_withdrawals({
        limit             => 50,
        cursor            => $cursor,
        status            => 'completed',
        external_order_id => 'payout-5001',
        created_from      => 1700000000,
        created_to        => 1700086400,
    });

Calls C<GET /v1/withdrawals>.

=head2 cancel_withdrawal

    my $withdrawal = $payouts->cancel_withdrawal($withdrawal_id, 'Duplicate payout');

Calls C<POST /v1/withdrawals/{id}/cancel>. Validates C<reason> is 1 to 500 non-whitespace characters.

=head2 simulate_withdrawal_completion

    my $withdrawal = $payouts->simulate_withdrawal_completion($withdrawal_id);

Calls bodyless C<POST /v1/sandbox/withdrawals/{id}/simulate-completion>. Strictly requires a Sandbox Payout key (C<rk_test_*>).

=head1 SYSTEM AND SIGNING HELPERS

=head2 get_time

    my $server_time = $client->get_time();

Calls anonymous C<GET /v1/time> (without C<Authorization> or C<X-Request-Timestamp> headers) to read the Merchant API server clock.

=head2 canonical_string

    my $canonical = WebService::Paymos->canonical_string(
        timestamp => '1700000000',
        method    => 'POST',
        path      => '/v1/invoices',
        query     => '',
        body      => '{"amount":"10.00"}',
    );

Builds the canonical string C<"$timestamp\n$method\n$path\n$query\n$body_hash">. For bodyless requests (including bodyless C<POST> calls such as C<block_payment_channel>), C<$body_hash> is the empty string C<""> and never the SHA-256 hash of an empty string.

=head2 sign_request

    my $b64_sig = WebService::Paymos->sign_request(
        api_secret => $secret,
        timestamp  => '1700000000',
        method     => 'POST',
        path       => '/v1/invoices',
        query      => '',
        body       => '{"amount":"10.00"}',
    );

Computes the Base64-encoded HMAC-SHA256 signature over C<canonical_string>.

=head2 authorization_header

    my $auth = WebService::Paymos->authorization_header(
        api_key    => $api_key,
        api_secret => $api_secret,
        timestamp  => '1700000000',
        method     => 'GET',
        path       => '/v1/invoices',
        query      => '?limit=50',
        body       => '',
    );

Returns C<"HMAC-SHA256 $api_key:$signature">.

=head2 build_query

    my $query = WebService::Paymos->build_query({
        limit      => 50,
        project_id => 'prj/a',
        status     => [ 'paid_over', 'paid' ],
    });
    # '?limit=50&project_id=prj%2Fa&status=paid&status=paid_over'

Encodes and sorts query keys and repeated values using strict RFC 3986 percent-encoding.

=head2 rfc3986_encode

    my $encoded = WebService::Paymos->rfc3986_encode('prj/a');

Percent-encodes UTF-8 octets according to RFC 3986 unreserved characters.

=head1 ACCESSORS

C<api_key>, C<key_type> (C<payment> or C<payout>), C<environment> (C<production> or C<sandbox>), C<is_sandbox>, C<base_url>, C<user_agent>, C<timeout>, C<max_retries>, C<max_retry_delay>, C<max_response_bytes>, and C<http_client>.

=head1 SECURITY

=over 4

=item * B<TLS Verification & Redirect Protection:> Default C<HTTP::Tiny> instances are always constructed with C<< verify_SSL => 1 >>, C<< max_redirect => 0 >>, and C<< max_size => $max_response_bytes >>.

=item * B<Bounded I/O & Retries:> Both 2xx (via streaming C<data_callback>) and non-2xx (via native C<HTTP::Tiny> C<max_size>) response bodies are bounded by C<max_response_bytes> (default 4 MiB), and retry sleeps (including C<Retry-After>) are capped by C<max_retry_delay> (default 60 seconds).

=item * B<Key-Scope Isolation:> Payment (C<pk_*>) and Payout (C<rk_*>) scopes, as well as Sandbox simulation (C<pk_test_*> / C<rk_test_*>), are enforced locally before any network I/O.

=item * B<Path Injection Prevention:> Every path identifier is strictly validated against C<\A[A-Za-z0-9_-]{1,128}\z> prior to URL interpolation.

=item * B<Secret Hygiene:> C<api_secret> is held only inside lexical closures, never passed in Perl subroutine C<@_> frames, and scrubbed recursively (with fixed-point escape normalization) from all diagnostic and exception paths prior to truncation.

=back

=head1 SEE ALSO

=over 4

=item * L<WebService::Paymos::Webhook>

=item * L<WebService::Paymos::Error>

=item * Paymos Platform: L<https://paymos.io>

=item * API Overview: L<https://paymos.io/docs/overview>

=item * Server SDKs: L<https://paymos.io/docs/server-sdks>

=item * Supported Currencies: L<https://paymos.io/docs/supported-currencies>

=item * Pricing: L<https://paymos.io/pricing>

=back

=head1 AUTHOR

Alex Volkov C<< <alex@paymos.io> >>

Paymos Labs C<< <support@paymos.io> >>

=head1 COPYRIGHT AND LICENSE

Copyright (c) 2026 Paymos Labs.

This software is licensed under the MIT License. See the F<LICENSE> file distributed with this package.

=cut
