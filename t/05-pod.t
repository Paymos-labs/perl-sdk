use 5.020;
use strict;
use warnings;

use Pod::Checker ();
use Pod::Simple::Checker ();
use Test::More;

my @pod_files = (
    'lib/WebService/Paymos.pm',
    'lib/WebService/Paymos/Webhook.pm',
    'lib/WebService/Paymos/Error.pm',
);

for my $file (@pod_files) {
    ok(-f $file, "POD file exists: $file");

    # 1. Pod::Checker (0 errors and 0 warnings)
    my $checker = Pod::Checker->new();
    my $diag    = '';
    open my $fh, '>', \$diag or die "Cannot open scalar fh: $!";
    $checker->parse_from_file($file, $fh);
    close $fh;

    is($checker->num_errors(),   0, "$file has 0 Pod::Checker errors")   or diag($diag);
    is($checker->num_warnings(), 0, "$file has 0 Pod::Checker warnings") or diag($diag);

    # 2. Pod::Simple::Checker (0 errata)
    my $simple = Pod::Simple::Checker->new();
    my $s_out  = '';
    $simple->output_string(\$s_out);
    $simple->parse_file($file);
    ok(!$simple->any_errata_seen(), "$file has 0 Pod::Simple errata") or diag($s_out);
}

# 3. Verify all required Paymos documentation links exist as direct POD L<https://...> links
#    and verify canonical prefixes / status examples (MEDIUM-4)
my $combined_pod = '';
for my $file (@pod_files) {
    open my $in, '<:encoding(UTF-8)', $file or die "Cannot read $file: $!";
    local $/;
    $combined_pod .= <$in>;
    close $in;
}

for my $url (
    'https://paymos.io',
    'https://paymos.io/docs/overview',
    'https://paymos.io/docs/server-sdks',
    'https://paymos.io/docs/webhooks',
    'https://paymos.io/docs/webhooks/verify',
    'https://paymos.io/docs/supported-currencies',
    'https://paymos.io/pricing',
) {
    like($combined_pod, qr/L<\Q$url\E>/, "Direct POD L<$url> link present for MetaCPAN");
}

unlike($combined_pod, qr/\bpch_/, 'No obsolete pch_ prefix in POD (canonical pc_ used)');
like($combined_pod, qr/'created',\s*'completed'/, 'Refund list POD uses valid created/completed status examples');

done_testing();
