use 5.020;
use strict;
use warnings;
use ExtUtils::MakeMaker;

WriteMakefile(
    NAME               => 'WebService::Paymos',
    AUTHOR             => 'Alex Volkov <alex@paymos.io>',
    VERSION_FROM       => 'lib/WebService/Paymos.pm',
    ABSTRACT_FROM      => 'lib/WebService/Paymos.pm',
    LICENSE            => 'mit',
    MIN_PERL_VERSION   => '5.020',
    CONFIGURE_REQUIRES => {
        'ExtUtils::MakeMaker' => '6.64',
    },
    PREREQ_PM => {
        'B'               => 0,
        'Digest::SHA'     => 0,
        'Encode'          => 0,
        'HTTP::Tiny'      => '0.070',
        'IO::Socket::SSL' => '1.56',
        'JSON::PP'        => 0,
        'MIME::Base64'    => 0,
        'Mozilla::CA'     => 0,
        'Net::SSLeay'     => '1.49',
        'Scalar::Util'    => 0,
    },
    TEST_REQUIRES => {
        'Pod::Checker' => 0,
        'Pod::Simple'  => 0,
        'Test::More'   => '0.98',
        'version'      => '0.77',
    },
    META_MERGE => {
        'meta-spec' => { version => 2 },
        resources   => {
            homepage   => 'https://paymos.io/docs/server-sdks',
            repository => {
                type => 'git',
                url  => 'https://github.com/Paymos-labs/perl-sdk.git',
                web  => 'https://github.com/Paymos-labs/perl-sdk',
            },
            bugtracker => {
                web => 'https://github.com/Paymos-labs/perl-sdk/issues',
            },
        },
        x_contributors => [
            'Paymos Labs <support@paymos.io>',
        ],
        provides => {
            'WebService::Paymos' => {
                file    => 'lib/WebService/Paymos.pm',
                version => 'v1.0.0',
            },
            'WebService::Paymos::Error' => {
                file    => 'lib/WebService/Paymos/Error.pm',
                version => 'v1.0.0',
            },
            'WebService::Paymos::Webhook' => {
                file    => 'lib/WebService/Paymos/Webhook.pm',
                version => 'v1.0.0',
            },
        },
    },
    dist  => { COMPRESS => 'gzip -9f', SUFFIX => 'gz' },
    clean => { FILES => 'WebService-Paymos-* MYMETA.*' },
);
