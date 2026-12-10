use 5.020;
use strict;
use warnings;
use utf8;

use IO::Socket::INET ();
use JSON::PP ();
use Test::More;
use WebService::Paymos;

sub make_mock_client {
    my (%opts) = @_;
    my $calls    = [];
    my $sleeps   = [];
    my $handler  = delete $opts{handler};
    my $now_ref  = $opts{now_ref} || do { my $t = 1700000000; \$t };
    delete $opts{now_ref};

    my $client = WebService::Paymos->new(
        api_key            => $opts{api_key}    // 'pk_test_clientkey',
        api_secret         => $opts{api_secret} // 'sk_test_clientsecret',
        base_url           => $opts{base_url}   // 'https://api.paymos.io',
        max_retries        => exists $opts{max_retries} ? $opts{max_retries} : 2,
        base_delay         => 0.01,
        (exists $opts{max_retry_delay}    ? (max_retry_delay    => $opts{max_retry_delay})    : ()),
        (exists $opts{max_response_bytes} ? (max_response_bytes => $opts{max_response_bytes}) : ()),
        clock              => sub { return ${$now_ref}; },
        sleeper            => sub { push @{$sleeps}, $_[0]; ${$now_ref} += 1; },
        transport          => sub {
            my ($req) = @_;
            push @{$calls}, $req;
            if ($handler) {
                return $handler->($req, scalar @{$calls});
            }
            return {
                status  => 200,
                content => '{"ok":true}',
                headers => { 'content-type' => 'application/json' },
            };
        },
    );

    return ($client, $calls, $sleeps);
}

# 1. Full Payment API methods (pk_test_*)
{
    my ($client, $calls) = make_mock_client(
        api_key => 'pk_test_pay',
        handler => sub {
            my ($req) = @_;
            return {
                status  => 200,
                content => JSON::PP::encode_json({
                    method => $req->{method},
                    url    => $req->{url},
                }),
                headers => {},
            };
        },
    );

    # create_invoice with decimal string amount, integer customer_fee_percent, and products
    $client->create_invoice({
        project_id           => 'prj_123',
        amount               => '47.00',
        currency             => 'USD',
        external_order_id    => 'order-100',
        customer_fee_percent => 50,
        client_id            => 'cust_1',
        products             => [
            {
                title       => 'Studio Pro',
                description => 'One-month access',
                quantity    => 2,
                unit_amount => '24.50',
            },
        ],
    });
    my $r = $calls->[-1];
    is($r->{method}, 'POST', 'create_invoice uses POST');
    is($r->{url}, 'https://api.paymos.io/v1/invoices', 'create_invoice URL');
    like($r->{content}, qr/"amount":"47\.00"/, 'amount serialized as exact JSON decimal string');
    like($r->{content}, qr/"customer_fee_percent":50\b/, 'customer_fee_percent serialized as JSON integer');
    like($r->{content}, qr/"quantity":2\b/, 'product quantity serialized as JSON integer');
    like($r->{content}, qr/"unit_amount":"24\.50"/, 'product unit_amount serialized as JSON string');
    is($r->{headers}{'X-Request-Timestamp'}, '1700000000', 'X-Request-Timestamp header set');
    like($r->{headers}{'Authorization'}, qr/\AHMAC-SHA256 pk_test_pay:[A-Za-z0-9+\/]+=*\z/, 'Authorization header format');
    is($r->{headers}{'Content-Type'}, 'application/json', 'POST with body sends Content-Type');

    # get_invoice
    $client->get_invoice('inv_abc123');
    is($calls->[-1]{method}, 'GET', 'get_invoice uses GET');
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/invoices/inv_abc123', 'get_invoice URL');
    ok(!defined $calls->[-1]{content}, 'GET has no request body');
    ok(!exists $calls->[-1]{headers}{'Content-Type'}, 'Bodyless GET omits Content-Type');

    # list_invoices
    $client->list_invoices({
        limit        => 25,
        project_id   => 'prj_123',
        status       => [ 'paid_over', 'paid' ],
        created_from => 1700000000,
        created_to   => 1700086400,
    });
    is(
        $calls->[-1]{url},
        'https://api.paymos.io/v1/invoices?created_from=1700000000&created_to=1700086400&limit=25&project_id=prj_123&status=paid&status=paid_over',
        'list_invoices deterministic sorted query string',
    );

    # cancel_invoice
    $client->cancel_invoice('inv_abc123', 'Customer changed mind');
    is($calls->[-1]{method}, 'POST', 'cancel_invoice uses POST');
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/invoices/inv_abc123/cancel', 'cancel_invoice URL');
    is($calls->[-1]{content}, '{"reason":"Customer changed mind"}', 'cancel_invoice body');

    # confirm_payment
    $client->confirm_payment('inv_abc123', { currency => 'USDT', network => 'TRC20' });
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/invoices/inv_abc123/confirm-payment', 'confirm_payment URL');
    is($calls->[-1]{content}, '{"currency":"USDT","network":"TRC20"}', 'confirm_payment body');

    # simulate_sandbox_payment (paid, overpaid, paid_late) (MEDIUM-2)
    $client->simulate_sandbox_payment('inv_abc123', { outcome => 'paid' });
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/sandbox/invoices/inv_abc123/simulate-payment', 'simulate_sandbox_payment URL');
    is($calls->[-1]{content}, '{"stage":"paid"}', 'simulate_sandbox_payment wire payload uses stage');

    $client->simulate_sandbox_payment('inv_abc123', 'overpaid');
    is($calls->[-1]{content}, '{"stage":"overpaid"}', 'simulate_sandbox_payment accepts scalar outcome');

    $client->simulate_sandbox_payment('inv_abc123', { outcome => 'paid_late' });
    is($calls->[-1]{content}, '{"stage":"paid_late"}', 'simulate_sandbox_payment supports paid_late stage');

    # payment channels (canonical pc_ prefix, MEDIUM-4)
    $client->create_payment_channel({ project_id => 'prj_123', external_id => 'cust-42' });
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/payment-channels', 'create_payment_channel URL');
    is($calls->[-1]{content}, '{"external_id":"cust-42","project_id":"prj_123"}', 'create_payment_channel body');

    $client->get_payment_channel('pc_99');
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/payment-channels/pc_99', 'get_payment_channel URL');

    $client->list_payment_channels({ project_id => 'prj_123', status => 'active', limit => 10 });
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/payment-channels?limit=10&project_id=prj_123&status=active', 'list_payment_channels URL');

    $client->block_payment_channel('pc_99');
    is($calls->[-1]{method}, 'POST', 'block_payment_channel uses POST');
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/payment-channels/pc_99/block', 'block_payment_channel URL');
    ok(!defined $calls->[-1]{content}, 'block_payment_channel is bodyless');

    $client->unblock_payment_channel('pc_99');
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/payment-channels/pc_99/unblock', 'unblock_payment_channel URL');
    ok(!defined $calls->[-1]{content}, 'unblock_payment_channel is bodyless');

    $client->simulate_payment_channel_deposit('pc_99', {
        amount => '15.00', currency => 'USDT', network => 'TRC20', stage => 'confirmed',
    });
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/sandbox/payment-channels/pc_99/simulate-deposit', 'simulate_payment_channel_deposit URL');

    # payment channel deposits
    $client->list_payment_channel_deposits({
        limit              => 50,
        payment_channel_id => 'pc_99',
        confirmed_from     => 1700000000,
    });
    is(
        $calls->[-1]{url},
        'https://api.paymos.io/v1/payment-channel-deposits?confirmed_from=1700000000&limit=50&payment_channel_id=pc_99',
        'list_payment_channel_deposits URL',
    );

    $client->get_payment_channel_deposit('pcd_77');
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/payment-channel-deposits/pcd_77', 'get_payment_channel_deposit URL');

    # refunds
    $client->create_refund({
        invoice_id        => 'inv_abc123',
        mode              => 'full',
        external_order_id => 'ref-order-1',
    });
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/refunds', 'create_refund URL');
    is(
        $calls->[-1]{content},
        '{"external_order_id":"ref-order-1","invoice_id":"inv_abc123","mode":"full"}',
        'create_refund strict body',
    );

    $client->get_refund('wdr_ref1');
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/refunds/wdr_ref1', 'get_refund URL');

    $client->list_refunds({
        invoice_id   => 'inv_abc123',
        status       => [ 'created', 'completed' ],
        created_from => '2026-01-01T00:00:00Z',
        created_to   => '2026-01-31T23:59:59Z',
        limit        => 20,
    });
    is(
        $calls->[-1]{url},
        'https://api.paymos.io/v1/refunds?created_from=2026-01-01T00%3A00%3A00Z&created_to=2026-01-31T23%3A59%3A59Z&invoice_id=inv_abc123&limit=20&status=completed&status=created',
        'list_refunds RFC 3339 query URL',
    );

    # RFC 3339 pure-integer civil-to-days far-past / post-2038 dates (LOW-4)
    $client->list_refunds({
        created_from => '0001-01-01T00:00:00Z',
        created_to   => '2099-12-31T23:59:59Z',
    });
    like($calls->[-1]{url}, qr/created_from=0001-01-01T00%3A00%3A00Z/, 'RFC 3339 supports year 0001 and post-2038 dates cleanly');

    $client->simulate_refund('wdr_ref1', 'completed');
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/sandbox/refunds/wdr_ref1/simulate', 'simulate_refund URL');
    is($calls->[-1]{content}, '{"status":"completed"}', 'simulate_refund payload');

    # Anonymous GET /v1/time MUST omit Authorization and X-Request-Timestamp (LOW-3)
    $client->get_time();
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/time', 'get_time URL');
    ok(!exists $calls->[-1]{headers}{'Authorization'}, 'get_time omits Authorization header');
    ok(!exists $calls->[-1]{headers}{'X-Request-Timestamp'}, 'get_time omits X-Request-Timestamp header');
}

# 2. Full Payout API methods (rk_test_*)
{
    my ($client, $calls) = make_mock_client(api_key => 'rk_test_payout');

    $client->get_balances();
    is($calls->[-1]{method}, 'GET', 'get_balances uses GET');
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/balances', 'get_balances URL');

    $client->create_withdrawal({
        destination_address => 'TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE',
        network             => 'TRC20',
        currency            => 'USDT',
        amount              => '100.00',
        external_order_id   => 'wdr-order-1',
    });
    is($calls->[-1]{method}, 'POST', 'create_withdrawal uses POST');
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/withdrawals', 'create_withdrawal URL');
    like($calls->[-1]{content}, qr/"amount":"100\.00"/, 'withdrawal amount is decimal string');

    $client->get_withdrawal('wdr_55');
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/withdrawals/wdr_55', 'get_withdrawal URL');

    $client->list_withdrawals({ status => 'completed', limit => 10 });
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/withdrawals?limit=10&status=completed', 'list_withdrawals URL');

    $client->cancel_withdrawal('wdr_55', 'Duplicate request');
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/withdrawals/wdr_55/cancel', 'cancel_withdrawal URL');
    is($calls->[-1]{content}, '{"reason":"Duplicate request"}', 'cancel_withdrawal body');

    $client->simulate_withdrawal_completion('wdr_55');
    is($calls->[-1]{url}, 'https://api.paymos.io/v1/sandbox/withdrawals/wdr_55/simulate-completion', 'simulate_withdrawal_completion URL');
    ok(!defined $calls->[-1]{content}, 'simulate_withdrawal_completion is bodyless POST');
}

# 3. Strict key-scope isolation BEFORE any network call
{
    my ($rk_client, $rk_calls) = make_mock_client(api_key => 'rk_live_payout');
    my @payment_ops = (
        [ 'create_invoice', sub { $rk_client->create_invoice({ project_id => 'prj_1', amount => '10.00', currency => 'USD', external_order_id => 'o1' }) } ],
        [ 'get_invoice', sub { $rk_client->get_invoice('inv_1') } ],
        [ 'list_invoices', sub { $rk_client->list_invoices({}) } ],
        [ 'cancel_invoice', sub { $rk_client->cancel_invoice('inv_1', 'no') } ],
        [ 'confirm_payment', sub { $rk_client->confirm_payment('inv_1', { currency => 'USDT', network => 'TRC20' }) } ],
        [ 'simulate_sandbox_payment', sub { $rk_client->simulate_sandbox_payment('inv_1', 'paid') } ],
        [ 'create_payment_channel', sub { $rk_client->create_payment_channel({ project_id => 'prj_1', external_id => 'c1' }) } ],
        [ 'get_payment_channel', sub { $rk_client->get_payment_channel('pc_1') } ],
        [ 'list_payment_channels', sub { $rk_client->list_payment_channels({}) } ],
        [ 'block_payment_channel', sub { $rk_client->block_payment_channel('pc_1') } ],
        [ 'unblock_payment_channel', sub { $rk_client->unblock_payment_channel('pc_1') } ],
        [ 'list_payment_channel_deposits', sub { $rk_client->list_payment_channel_deposits({}) } ],
        [ 'get_payment_channel_deposit', sub { $rk_client->get_payment_channel_deposit('pcd_1') } ],
        [ 'create_refund', sub { $rk_client->create_refund({ invoice_id => 'inv_1', mode => 'full', external_order_id => 'r1' }) } ],
        [ 'get_refund', sub { $rk_client->get_refund('wdr_1') } ],
        [ 'list_refunds', sub { $rk_client->list_refunds({}) } ],
    );
    for my $case (@payment_ops) {
        eval { $case->[1]->() };
        my $err = $@;
        isa_ok($err, 'WebService::Paymos::Error', "rk_* rejected on $case->[0]");
        is($err->code, 'payment_key_required', "rk_* error code on $case->[0]");
    }
    is(scalar @{$rk_calls}, 0, 'Zero network calls made when rk_* rejected on payment endpoints');

    my ($pk_live, $pk_live_calls) = make_mock_client(api_key => 'pk_live_prod');
    eval { $pk_live->simulate_sandbox_payment('inv_1', 'paid') };
    is($@->code, 'sandbox_key_required', 'pk_live_* rejected on simulate_sandbox_payment');
    eval { $pk_live->simulate_payment_channel_deposit('pc_1', { amount => '10.00', currency => 'USDT', network => 'TRC20' }) };
    is($@->code, 'sandbox_key_required', 'pk_live_* rejected on simulate_payment_channel_deposit');
    eval { $pk_live->simulate_refund('wdr_1', 'completed') };
    is($@->code, 'sandbox_key_required', 'pk_live_* rejected on simulate_refund');

    for my $case (
        [ 'get_balances', sub { $pk_live->get_balances() } ],
        [ 'create_withdrawal', sub { $pk_live->create_withdrawal({ destination_address => 'T1', network => 'TRC20', currency => 'USDT', amount => '10.00', external_order_id => 'w1' }) } ],
        [ 'get_withdrawal', sub { $pk_live->get_withdrawal('wdr_1') } ],
        [ 'list_withdrawals', sub { $pk_live->list_withdrawals({}) } ],
        [ 'cancel_withdrawal', sub { $pk_live->cancel_withdrawal('wdr_1', 'cancel') } ],
    ) {
        eval { $case->[1]->() };
        my $err = $@;
        isa_ok($err, 'WebService::Paymos::Error', "pk_* rejected on $case->[0]");
        is($err->code, 'payout_key_required', "pk_* error code on $case->[0]");
    }
    is(scalar @{$pk_live_calls}, 0, 'Zero network calls made when pk_live_* rejected on sandbox/payout endpoints');

    eval { $rk_client->simulate_withdrawal_completion('wdr_1') };
    is($@->code, 'sandbox_key_required', 'rk_live_* rejected on simulate_withdrawal_completion');
    is(scalar @{$rk_calls}, 0, 'Zero network calls made when rk_live_* rejected on sandbox withdrawal');
}

# 4. Strict parameter validation BEFORE network call
{
    my ($pk, $calls) = make_mock_client(api_key => 'pk_test_val');

    eval {
        $pk->create_invoice({
            project_id => 'prj_1', amount => '10.00', currency => 'USD',
            external_order_id => 'wgt_reserved_1',
        });
    };
    is($@->field, 'external_order_id', 'create_invoice rejects wgt_ external_order_id');

    for my $bad_amt ('0', '0.00', '-5.00', '+5.00', '1e5', '10.00 ', 'abc', '') {
        eval {
            $pk->create_invoice({
                project_id => 'prj_1', amount => $bad_amt, currency => 'USD',
                external_order_id => 'ord_1',
            });
        };
        is($@->field, 'amount', "create_invoice rejects invalid amount '$bad_amt'");
    }

    for my $bad_fee (-1, 101, 12.5, 'abc') {
        eval {
            $pk->create_invoice({
                project_id => 'prj_1', amount => '10.00', currency => 'USD',
                external_order_id => 'ord_1', customer_fee_percent => $bad_fee,
            });
        };
        is($@->field, 'customer_fee_percent', "create_invoice rejects customer_fee_percent '$bad_fee'");
    }

    for my $bad_reason ('', '   ', 'a' x 501) {
        eval { $pk->cancel_invoice('inv_1', $bad_reason) };
        is($@->field, 'reason', 'cancel_invoice rejects invalid reason length/content');
    }

    eval { $pk->simulate_sandbox_payment('inv_1', { outcome => 'expired' }) };
    is($@->field, 'outcome', 'simulate_sandbox_payment rejects invalid outcome');

    for my $forbidden (qw(amount currency network destination_address address parts)) {
        eval {
            $pk->create_refund({
                invoice_id => 'inv_1', mode => 'full', external_order_id => 'ref_1',
                $forbidden => 'bad',
            });
        };
        is($@->field, $forbidden, "create_refund rejects disallowed field '$forbidden'");
    }
    eval {
        $pk->create_refund({ invoice_id => 'inv_1', mode => 'partial', external_order_id => 'ref_1' });
    };
    is($@->field, 'mode', 'create_refund rejects invalid mode');

    for my $bad_ts ('1700000000', '2026-01-01', '2026-01-01T00:00:00', '2026-02-30T00:00:00Z') {
        eval { $pk->list_refunds({ created_from => $bad_ts }) };
        is($@->field, 'created_from', "list_refunds rejects non-RFC3339 timestamp '$bad_ts'");
    }
    eval {
        $pk->list_refunds({
            created_from => '2026-02-01T00:00:00Z',
            created_to   => '2026-01-01T00:00:00Z',
        });
    };
    is($@->field, 'created_to', 'list_refunds rejects created_to <= created_from');

    # Timezone-normalized equality rejected (2026-01-01T02:00:00+02:00 == 2026-01-01T00:00:00Z) (LOW-4)
    eval {
        $pk->list_refunds({
            created_from => '2026-01-01T00:00:00Z',
            created_to   => '2026-01-01T02:00:00+02:00',
        });
    };
    is($@->field, 'created_to', 'list_refunds rejects timezone-equal created_to == created_from');

    for my $bad_id ('', '../etc', 'inv_1/cancel', 'inv_1?x=1', 'inv_1#frag', 'inv 1', 'inv.1', "inv_1\n", 'inv%2F1') {
        eval { $pk->get_invoice($bad_id) };
        is($@->code, 'invalid_resource_id', "Path ID rejected: '$bad_id'");
    }

    # Lone surrogates and >0x10FFFF rejected before JSON::PP->encode (LOW-4)
    {
        no warnings 'utf8';
        eval {
            $pk->create_invoice({
                project_id => 'prj_1', amount => '10.00', currency => 'USD',
                external_order_id => "ord_\x{D800}",
            });
        };
        is($@->field, 'external_order_id', 'Surrogate in external_order_id rejected before JSON encode');

        eval {
            $pk->create_invoice({
                project_id => 'prj_1', amount => '10.00', currency => 'USD',
                external_order_id => 'ord_ok',
                products => [ { title => 'Item', description => "desc_\x{110000}", quantity => 1, unit_amount => '5.00' } ],
            });
        };
        is($@->field, 'products.description', 'Super-Unicode in products.description rejected before JSON encode');

        eval { $pk->cancel_invoice('inv_1', "reason_\x{D800}") };
        is($@->field, 'reason', 'Surrogate in cancel reason rejected before JSON encode');
    }

    is(scalar @{$calls}, 0, 'Zero network calls made across all local validation rejections');
}

# 5. Retry policy, bounded Retry-After cap, and HTTP-date Retry-After (HIGH-4)
{
    my ($pk, $calls, $sleeps) = make_mock_client(
        api_key     => 'pk_test_retry',
        max_retries => 2,
        handler     => sub {
            my ($req, $attempt) = @_;
            if ($attempt == 1) {
                return { status => 503, content => '{"code":"unavailable"}', headers => {} };
            }
            if ($attempt == 2) {
                return { status => 599, content => 'Connection reset', headers => {} };
            }
            return { status => 200, content => '{"invoice_id":"inv_ok"}', headers => {} };
        },
    );
    my $inv = $pk->get_invoice('inv_ok');
    is($inv->{invoice_id}, 'inv_ok', 'GET succeeds after retrying 503 and 599');
    is(scalar @{$calls}, 3, 'GET made 3 attempts total');
    is(scalar @{$sleeps}, 2, 'GET slept twice between retries');
    isnt($calls->[0]{headers}{'X-Request-Timestamp'}, $calls->[2]{headers}{'X-Request-Timestamp'}, 'Retry refreshes X-Request-Timestamp');

    # POST retries 429 honoring Retry-After and capping huge Retry-After at max_retry_delay (HIGH-4)
    my ($pk429, $calls429, $sleeps429) = make_mock_client(
        api_key         => 'pk_test_retry',
        max_retries     => 2,
        max_retry_delay => 5,
        handler         => sub {
            my ($req, $attempt) = @_;
            if ($attempt == 1) {
                return { status => 429, content => '{"code":"rate_limited"}', headers => { 'Retry-After' => '9999999' } };
            }
            if ($attempt == 2) {
                # 400-digit overflow Retry-After is ignored safely (falls back to exponential backoff, never Inf)
                return { status => 429, content => '{"code":"rate_limited"}', headers => { 'Retry-After' => ('9' x 400) } };
            }
            return { status => 201, content => '{"invoice_id":"inv_429"}', headers => {} };
        },
    );
    my $created = $pk429->create_invoice({
        project_id => 'prj_1', amount => '10.00', currency => 'USD', external_order_id => 'ord_429',
    });
    is($created->{invoice_id}, 'inv_429', 'POST retries HTTP 429 and succeeds');
    is($sleeps429->[0], 5, 'Huge Retry-After capped at max_retry_delay (5s)');
    ok($sleeps429->[1] < 1, '400-digit Inf Retry-After ignored safely in favor of bounded backoff');

    # RFC 9110 HTTP-date Retry-After supported (1700000000 = Tue, 14 Nov 2023 22:13:20 GMT -> +10s)
    my ($pk_date, undef, $sleeps_date) = make_mock_client(
        api_key         => 'pk_test_retry',
        max_retries     => 1,
        max_retry_delay => 60,
        handler         => sub {
            my ($req, $attempt) = @_;
            if ($attempt == 1) {
                return {
                    status  => 429,
                    content => '{"code":"rate_limited"}',
                    headers => { 'Retry-After' => 'Tue, 14 Nov 2023 22:13:30 GMT' },
                };
            }
            return { status => 200, content => '{"ok":true}', headers => {} };
        },
    );
    $pk_date->get_invoice('inv_date');
    is($sleeps_date->[0], 10, 'RFC 9110 GMT HTTP-date Retry-After parsed accurately');

    # POST does NOT retry HTTP 500
    my ($pk500, $calls500) = make_mock_client(
        api_key     => 'pk_test_retry',
        max_retries => 2,
        handler     => sub {
            return { status => 500, content => '{"type":"about:blank","title":"Server Error","status":500,"detail":"Oops","code":"internal_error"}', headers => {} };
        },
    );
    eval {
        $pk500->create_invoice({
            project_id => 'prj_1', amount => '10.00', currency => 'USD', external_order_id => 'ord_500',
        });
    };
    is($@->status, 500, 'POST fails immediately on 500');
    is(scalar @{$calls500}, 1, 'POST never retries HTTP 500');

    # Redirect 302 is surfaced as error, not followed
    my ($pk302, $calls302) = make_mock_client(
        api_key => 'pk_test_retry',
        handler => sub {
            return { status => 302, content => '', headers => { location => 'https://evil.example/steal' } };
        },
    );
    eval { $pk302->get_invoice('inv_1') };
    is($@->status, 302, '302 redirect surfaces as Error rather than being followed');
    is(scalar @{$calls302}, 1, '302 redirect makes only 1 request');
}

# 6. Real HTTP::Tiny loopback tests: non-2xx RFC 9457 preservation (CRITICAL-1),
#    2xx & non-2xx max_response_bytes caps (HIGH-1), stale $buf reset on GET retry (MEDIUM-1),
#    and $SIG{__DIE__} sentinel isolation (LOW-1), safely skipped on MSWin32 (MEDIUM-4)
{
    my ($pk_small) = make_mock_client(
        api_key            => 'pk_test_cap',
        max_retries        => 0,
        max_response_bytes => 64,
        handler            => sub {
            return { status => 200, content => '{"data":"' . ('A' x 100) . '"}', headers => {} };
        },
    );
    eval { $pk_small->get_invoice('inv_big') };
    my $err = $@;
    isa_ok($err, 'WebService::Paymos::Error', 'Oversized custom transport response throws Error');
    is($err->code, 'response_too_large', 'Oversized custom transport error code is response_too_large');
    is($err->status, undef, 'Local response_too_large error has status => undef (LOW-1)');

    sub run_loopback_server {
        my ($responses) = @_;
        my $srv = IO::Socket::INET->new(
            LocalAddr => '127.0.0.1',
            LocalPort => 0,
            Proto     => 'tcp',
            Listen    => 5,
            ReuseAddr => 1,
        );
        return (undef, undef) unless $srv;
        my $port = $srv->sockport;
        my $pid  = fork();
        return (undef, undef) unless defined $pid;

        if ($pid == 0) {
            local $SIG{PIPE} = 'IGNORE' if exists $SIG{PIPE};
            for my $resp (@{$responses}) {
                my $conn = $srv->accept();
                last unless $conn;
                while (my $line = <$conn>) {
                    last if $line eq "\r\n" || $line eq "\n";
                }
                print $conn $resp;
                close $conn;
            }
            close $srv;
            POSIX::_exit(0) if eval { require POSIX; 1 };
            exit(0);
        }

        close $srv;
        return ($port, $pid);
    }

    SKIP: {
        skip 'Loopback fork tests skipped on MSWin32', 17 if $^O eq 'MSWin32';

        # (a) CRITICAL-1: Real HTTP/1.1 400 Bad Request RFC 9457 JSON body preserved intact
        {
            my $body = JSON::PP::encode_json({
                type   => 'about:blank',
                title  => 'Bad Request',
                status => 400,
                detail => 'Amount is invalid.',
                code   => 'validation_failed',
                field  => 'amount',
                errors => [ { code => 'field_range', field => 'amount', message => 'Too small.' } ],
            });
            my $raw_http = "HTTP/1.1 400 Bad Request\r\n"
                . "Content-Type: application/problem+json\r\n"
                . "X-Request-Id: req_loopback_400\r\n"
                . "Content-Length: " . length($body) . "\r\n"
                . "Connection: close\r\n\r\n$body";

            my ($port, $pid) = run_loopback_server([$raw_http]);
            skip 'Unable to start loopback server', 17 unless defined $port;

            my $real_client = WebService::Paymos->new(
                api_key     => 'pk_test_loopback',
                api_secret  => 'sk_test_loopback',
                base_url    => "http://127.0.0.1:$port",
                max_retries => 0,
                timeout     => 5,
            );
            eval { $real_client->get_invoice('inv_bad400') };
            my $e = $@;
            waitpid($pid, 0);

            isa_ok($e, 'WebService::Paymos::Error', 'Real HTTP::Tiny 400 returns Paymos::Error');
            is($e->status, 400, 'Real HTTP::Tiny 400 status preserved');
            is($e->code, 'validation_failed', 'Real HTTP::Tiny 400 RFC 9457 code preserved');
            is($e->field, 'amount', 'Real HTTP::Tiny 400 RFC 9457 field preserved');
            is($e->detail, 'Amount is invalid.', 'Real HTTP::Tiny 400 RFC 9457 detail preserved');
            is($e->request_id, 'req_loopback_400', 'Real HTTP::Tiny 400 X-Request-Id preserved');
            is($e->errors->[0]{code}, 'field_range', 'Real HTTP::Tiny 400 RFC 9457 errors[] preserved');
        }

        # (b) HIGH-1: Real oversized HTTP/1.1 500 aborted via HTTP::Tiny max_size without retry
        {
            my $big_500 = "HTTP/1.1 500 Internal Server Error\r\n"
                . "Content-Type: text/plain\r\n"
                . "Connection: close\r\n\r\n"
                . ('E' x 4096);

            my ($port, $pid) = run_loopback_server([$big_500]);
            my @sentinel_dies;
            local $SIG{__DIE__} = sub { push @sentinel_dies, "$_[0]" if "$_[0]" =~ /__PAYMOS_RESPONSE_TOO_LARGE__/ };

            my $real_client = WebService::Paymos->new(
                api_key            => 'pk_test_loopback',
                api_secret         => 'sk_test_loopback',
                base_url           => "http://127.0.0.1:$port",
                max_retries        => 2,
                base_delay         => 0,
                max_response_bytes => 128,
                timeout            => 5,
            );
            eval { $real_client->get_invoice('inv_big500') };
            my $e = $@;
            waitpid($pid, 0);

            isa_ok($e, 'WebService::Paymos::Error', 'Real HTTP::Tiny oversized 500 throws Paymos::Error');
            is($e->code, 'response_too_large', 'Real HTTP::Tiny oversized 500 aborts with response_too_large (not retried)');
            is($e->status, undef, 'HTTP::Tiny oversized 500 error has status => undef (LOW-1)');
            is_deeply(\@sentinel_dies, [], 'Host $SIG{__DIE__} never sees internal sentinel (LOW-1)');
        }

        # (c) HIGH-1: Real oversized HTTP/1.1 200 streaming aborted via data_callback
        {
            my $big_200 = "HTTP/1.1 200 OK\r\n"
                . "Content-Type: application/json\r\n"
                . "Connection: close\r\n\r\n"
                . '{"data":"' . ('B' x 4096) . '"}';

            my ($port, $pid) = run_loopback_server([$big_200]);
            my @sentinel_dies;
            local $SIG{__DIE__} = sub { push @sentinel_dies, "$_[0]" if "$_[0]" =~ /__PAYMOS_RESPONSE_TOO_LARGE__/ };

            my $real_client = WebService::Paymos->new(
                api_key            => 'pk_test_loopback',
                api_secret         => 'sk_test_loopback',
                base_url           => "http://127.0.0.1:$port",
                max_retries        => 0,
                max_response_bytes => 128,
                timeout            => 5,
            );
            eval { $real_client->get_invoice('inv_stream_big') };
            my $e = $@;
            waitpid($pid, 0);

            isa_ok($e, 'WebService::Paymos::Error', 'HTTP::Tiny streaming data_callback aborts oversized 200');
            is($e->code, 'response_too_large', 'HTTP::Tiny oversized 200 error code is response_too_large');
            is_deeply(\@sentinel_dies, [], 'Host $SIG{__DIE__} never sees internal sentinel on 200 abort (LOW-1)');
        }

        # (d) MEDIUM-1: Partial chunked disconnect on attempt 1 + clean retry on attempt 2 (no stale $buf)
        {
            my $partial_chunked = "HTTP/1.1 200 OK\r\n"
                . "Content-Type: application/json\r\n"
                . "Transfer-Encoding: chunked\r\n"
                . "Connection: close\r\n\r\n"
                . "6\r\n{\"inv\"\r\n"; # truncated before 0\r\n\r\n terminator!
            my $ok_body = '{"invoice_id":"inv_1"}';
            my $clean_ok = "HTTP/1.1 200 OK\r\n"
                . "Content-Type: application/json\r\n"
                . "Content-Length: " . length($ok_body) . "\r\n"
                . "Connection: close\r\n\r\n$ok_body";

            my ($port, $pid) = run_loopback_server([$partial_chunked, $clean_ok]);
            my $real_client = WebService::Paymos->new(
                api_key     => 'pk_test_loopback',
                api_secret  => 'sk_test_loopback',
                base_url    => "http://127.0.0.1:$port",
                max_retries => 2,
                base_delay  => 0,
                timeout     => 5,
            );
            my $inv = $real_client->get_invoice('inv_1');
            waitpid($pid, 0);

            is($inv->{invoice_id}, 'inv_1', 'GET succeeds cleanly after partial chunked disconnect without stale $buf corruption');
        }

        # (e) Round-3 MEDIUM-1: Attempt 1 partial chunked {"invoice_id":"stale"} + drop,
        #     Attempt 2 empty 200 OK (Content-Length: 0) MUST throw empty_response (never return stale $buf)
        {
            my $stale_body = '{"invoice_id":"stale"}';
            my $partial_stale = "HTTP/1.1 200 OK\r\n"
                . "Content-Type: application/json\r\n"
                . "Transfer-Encoding: chunked\r\n"
                . "Connection: close\r\n\r\n"
                . sprintf("%x\r\n%s\r\n", length($stale_body), $stale_body); # truncated before 0\r\n\r\n
            my $empty_ok = "HTTP/1.1 200 OK\r\n"
                . "Content-Type: application/json\r\n"
                . "Content-Length: 0\r\n"
                . "Connection: close\r\n\r\n";

            my ($port, $pid) = run_loopback_server([$partial_stale, $empty_ok]);
            my $real_client = WebService::Paymos->new(
                api_key     => 'pk_test_loopback',
                api_secret  => 'sk_test_loopback',
                base_url    => "http://127.0.0.1:$port",
                max_retries => 2,
                base_delay  => 0,
                timeout     => 5,
            );
            eval { $real_client->get_invoice('inv_1') };
            my $e = $@;
            waitpid($pid, 0);

            isa_ok($e, 'WebService::Paymos::Error', 'Empty 200 after partial chunked attempt throws Error (never returns stale body)');
            is($e->code, 'empty_response', 'Empty 200 after partial chunked attempt yields empty_response');
        }
    }
}

# 7. SvUTF8=1 Unicode JSON response decoded cleanly by client (HIGH-2)
{
    my ($pk_uni) = make_mock_client(
        api_key => 'pk_test_uni',
        handler => sub {
            my $utf8_flagged = '{"invoice_id":"inv_u1","note":"Café Оплата"}';
            utf8::upgrade($utf8_flagged);
            return { status => 200, content => $utf8_flagged, headers => {} };
        },
    );
    my $res = $pk_uni->get_invoice('inv_u1');
    is($res->{note}, 'Café Оплата', 'SvUTF8=1 Unicode JSON response decoded cleanly');
}

done_testing();
