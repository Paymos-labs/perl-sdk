# WebService::Paymos

Official CPAN-ready Perl SDK for the [Paymos](https://paymos.io) Merchant API v1.

Built on Perl core modules (`HTTP::Tiny`, `Digest::SHA`, `MIME::Base64`, `JSON::PP`, `Encode`, `Scalar::Util`, `B`) with mandatory TLS verification (`IO::Socket::SSL >= 1.56`, `Mozilla::CA`, and `verify_SSL => 1`) and zero heavy runtime frameworks.

## Overview

Paymos is a custodial crypto payment processor accepting **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) with unified merchant balances per asset:

- **13 mainnet deposit networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVAX`, `SOL`, `TON`, `NEAR`, `SUI`, `PLASMA`.
- **11 mainnet withdrawal networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVAX`, `SOL`, `TON`, `PLASMA` (`NEAR` and `SUI` are deposit-only).
- **Incoming processing fee:** Standard **1.0%** per settled incoming transfer (floored, configurable `0-100%` pass-through to the payer; Enterprise **0.3%** on request).
- **Withdrawals:** **0% Paymos withdrawal commission** — only the route's disclosed, subsidised network fee applies.
- **Single API origin:** Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) credentials use `https://api.paymos.io`.

Documentation links:

- Platform: https://paymos.io
- API Overview: https://paymos.io/docs/overview
- Server SDKs: https://paymos.io/docs/server-sdks
- Webhooks: https://paymos.io/docs/webhooks
- Webhook Verification: https://paymos.io/docs/webhooks/verify
- Supported Currencies: https://paymos.io/docs/supported-currencies
- Pricing: https://paymos.io/pricing

## Installation

```bash
cpanm WebService::Paymos
```

Or install from source:

```bash
perl Makefile.PL
make
make test
make install
```

## Quick Start

### Accepting Payments (`pk_live_*` / `pk_test_*`)

```perl
use strict;
use warnings;
use WebService::Paymos;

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

print "Pay at: $invoice->{payment_url}\n";
```

### Verifying Webhooks (`WebService::Paymos::Webhook`)

```perl
use strict;
use warnings;
use WebService::Paymos::Webhook;

my $verifier = WebService::Paymos::Webhook->new(
    secret    => $ENV{PAYMOS_WEBHOOK_SECRET},
    tolerance => 300,
);

# Pass the exact raw HTTP request body bytes before JSON decoding
my $event = $verifier->parse_event($raw_body, $signature_header);

if ($event->{event_type} eq 'invoice.paid') {
    my $invoice_id = $event->{data}{invoice_id};
    # Process order idempotently using $event->{event_id}
}
```

### Balances and Withdrawals (`rk_live_*` / `rk_test_*`)

```perl
use strict;
use warnings;
use WebService::Paymos;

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
```

### Error Handling (`WebService::Paymos::Error`)

```perl
use Scalar::Util qw(blessed);

my $res = eval { $payments->get_invoice('inv_missing') };
if (my $err = $@) {
    if (blessed($err) && $err->isa('WebService::Paymos::Error')) {
        warn "HTTP ", ($err->status // 'local'), " [", $err->code, "]: ", $err->detail, "\n";
        warn "Field: ", $err->field, "\n" if defined $err->field;
        warn "Request ID: ", $err->request_id, "\n" if defined $err->request_id;
    }
    else {
        die $err;
    }
}
```

## Security Guarantees

- **Explicit TLS & Redirect Hardening:** `HTTP::Tiny` defaults to `verify_SSL => 0`; `WebService::Paymos` unconditionally constructs `HTTP::Tiny` with `verify_SSL => 1` and `max_redirect => 0` so TLS certificates are verified and signed `Authorization` headers are never forwarded across redirects.
- **Bounded Responses & Retry Delays:** Responses are capped by `max_response_bytes` (default 4 MiB) via `HTTP::Tiny` streaming `data_callback`, and retry sleeps (including `Retry-After`) are bounded by `max_retry_delay` (default 60 seconds).
- **HTTPS-Only Origins:** Rejects plain `http://` base URLs except loopback testing hosts (`localhost`, `127.0.0.1`, `[::1]`).
- **Client-Side Key-Scope Isolation:** Rejects `rk_*` on payment endpoints, `pk_*` on payout endpoints, and `pk_live_*` / `rk_live_*` on sandbox simulation endpoints before any network I/O.
- **Path Injection Defense:** Validates every path identifier strictly against `\A[A-Za-z0-9_-]{1,128}\z`.
- **Constant-Time Webhook Verification:** Uses byte-by-byte XOR comparison across the full 64-byte lowercase hex HMAC-SHA256 digest, supports dual `v1=` secret rotation (capped at 16 signatures / 4096 header bytes), rejects malformed/duplicate/whitespace/leading-zero/trailing header tokens and payloads over 1 MiB, and verifies the signature before calling `JSON::PP::decode_json`.
- **Secret Hygiene:** `api_secret` and `webhook_secret` are captured inside lexical closures, never passed in Perl subroutine `@_` frames, and recursively scrubbed from error bodies prior to truncation.

## Development & Testing

```bash
perl Makefile.PL
make test
make distcheck
make disttest
```

## License

MIT License. Copyright (c) 2026 Paymos Labs. See [LICENSE](LICENSE).
