<?php
// Cross-checks pypaseto against paragonie/paseto and paragonie/paserk (the
// reference implementations). Run via scripts/php_interop/run.py, not directly.
declare(strict_types=1);
require __DIR__ . '/vendor/autoload.php';

use ParagonIE\HiddenString\HiddenString;
use ParagonIE\Paserk\Operations\Key\SealingSecretKey;
use ParagonIE\Paserk\Types\{Lid, Local, LocalPW, LocalWrap, Pid, PublicType, Seal, SecretPW, SecretType, SecretWrap, Sid};
use ParagonIE\Paseto\{Builder, Parser, ProtocolCollection};
use ParagonIE\Paseto\Keys\{AsymmetricPublicKey, AsymmetricSecretKey, SymmetricKey};
use ParagonIE\Paseto\Protocol\{Version3, Version4, Version5, Version6};
use ParagonIE\Paseto\Rules\{IssuedBy, ValidAt};

$dir = $argv[1];
$cases = json_decode(file_get_contents('php://stdin'), true);
$versions = ['v3' => new Version3, 'v4' => new Version4, 'v5' => new Version5, 'v6' => new Version6];
$allowed = array_map(fn ($v) => new ProtocolCollection($v), $versions);
$failures = 0;

// 1. Verify the tokens pypaseto made.
foreach ($cases['python_tokens'] as $t) {
    $v = $versions[$t['version']];
    try {
        $parser = $t['purpose'] === 'local'
            ? Parser::getLocal(new SymmetricKey(hex2bin($t['key']), $v), $allowed[$t['version']])
            : Parser::getPublic(new AsymmetricPublicKey(hex2bin($t['public_key_pem_hex']), $v), $allowed[$t['version']]);
        $token = $parser
            ->setImplicitAssertions($cases['implicit_assertions'])
            ->addRule(new IssuedBy($cases['claims']['iss']))
            ->addRule(new ValidAt())
            ->parse($t['token']);
        $ok = $token->getClaims() == $t['expected_claims'] && $token->getFooter() === $t['expected_footer'];
        echo ($ok ? 'ok  ' : 'FAIL'), " PHP parsed pypaseto {$t['version']}.{$t['purpose']}\n";
        $failures += $ok ? 0 : 1;
    } catch (Throwable $e) {
        $failures++;
        $prev = $e->getPrevious() ? ' (' . $e->getPrevious()->getMessage() . ')' : '';
        echo "FAIL PHP parsed pypaseto {$t['version']}.{$t['purpose']}: {$e->getMessage()}$prev\n";
    }
}

// 2. Make tokens for pypaseto to verify, with the same inputs.
$out = [];
foreach ($versions as $name => $v) {
    $sym = SymmetricKey::generate($v);
    $sk = AsymmetricSecretKey::generate($v);
    foreach (['local', 'public'] as $purpose) {
        $b = $purpose === 'local' ? Builder::getLocal($sym, $v) : Builder::getPublic($sk, $v);
        foreach ($cases['claims'] as $claim => $value) {
            $b = $b->set($claim, $value);
        }
        $out[] = [
            'version' => $name,
            'purpose' => $purpose,
            'key' => bin2hex($purpose === 'local' ? $sym->raw() : $sk->getPublicKey()->raw()),
            'token' => $b->setFooterArray($cases['footer'])
                ->setImplicitAssertions($cases['implicit_assertions'])
                ->toString(),
            'php_implicit_json' => json_encode($cases['implicit_assertions']),
            'php_footer_json' => json_encode($cases['footer']),
        ];
    }
}
file_put_contents("$dir/php_tokens.json", json_encode($out));

// 3. Read pypaseto's PASERKs, then make some for pypaseto to read.
$password = new HiddenString($cases['password']);
foreach ($cases['python_paserks'] as $p) {
    $v = $versions[$p['version']];
    $label = "PHP read pypaseto k{$p['version'][1]}";
    try {
        $localType = new Local($v);
        $secretType = new SecretType($v);
        $publicType = new PublicType($v);
        $wrapping = $localType->decode($p['wrapping']);
        $local = $localType->decode($p['local']);
        $secret = $secretType->decode($p['secret']);
        $public = $publicType->decode($p['public']);
        $results = [
            'public' => [$publicType->encode($secret->getPublicKey()), $p['public']],
            'lid' => [Lid::encodeLocal($local), $p['lid']],
            'sid' => [Sid::encodeSecret($secret), $p['sid']],
            'pid' => [Pid::encodePublic($public), $p['pid']],
            'local-wrap' => [$localType->encode(LocalWrap::initWithKey($wrapping)->decode($p['local-wrap'])), $p['local']],
            'secret-wrap' => [$secretType->encode(SecretWrap::initWithKey($wrapping)->decode($p['secret-wrap'])), $p['secret']],
            'local-pw' => [$localType->encode((new LocalPW($password, [], $v))->decode($p['local-pw'])), $p['local']],
            'secret-pw' => [$secretType->encode((new SecretPW($password, [], $v))->decode($p['secret-pw'])), $p['secret']],
            'seal' => [$localType->encode(Seal::fromSecretKey(new SealingSecretKey(hex2bin($p['sealing_key_hex']), $v))->decode($p['seal'])), $p['local']],
        ];
        foreach ($results as $kind => [$actual, $expected]) {
            $ok = $actual === $expected;
            echo ($ok ? 'ok  ' : 'FAIL'), " $label.$kind\n";
            $failures += $ok ? 0 : 1;
        }
    } catch (Throwable $e) {
        $failures++;
        echo "FAIL $label: {$e->getMessage()}\n";
    }
}

$out = [];
foreach ($versions as $name => $v) {
    $wrapping = SymmetricKey::generate($v);
    $local = SymmetricKey::generate($v);
    // Reloaded because a generated v3 key holds a PEM, which paragonie/paserk
    // 3.0.0's SecretPW encrypts as is. The spec requires the 48-byte scalar,
    // so pypaseto rejects that: https://github.com/paragonie/paserk-php/issues/19
    $secretType = new SecretType($v);
    $secret = $secretType->decode($secretType->encode(AsymmetricSecretKey::generate($v)));
    $public = $secret->getPublicKey();
    $sealing = SealingSecretKey::generate($v);
    $out[] = [
        'version' => $name,
        'wrapping' => (new Local($v))->encode($wrapping),
        'local' => (new Local($v))->encode($local),
        'secret' => (new SecretType($v))->encode($secret),
        'public' => (new PublicType($v))->encode($public),
        'lid' => Lid::encodeLocal($local),
        'sid' => Sid::encodeSecret($secret),
        'pid' => Pid::encodePublic($public),
        'local-wrap' => LocalWrap::initWithKey($wrapping)->encode($local),
        'secret-wrap' => SecretWrap::initWithKey($wrapping)->encode($secret),
        'local-pw' => (new LocalPW($password, [], $v))->encode($local),
        'secret-pw' => (new SecretPW($password, [], $v))->encode($secret),
        'sealing_key_hex' => bin2hex($sealing->raw()),
        'seal' => Seal::fromSecretKey($sealing)->encode($local),
    ];
}
file_put_contents("$dir/php_paserks.json", json_encode($out));
exit($failures ? 1 : 0);
