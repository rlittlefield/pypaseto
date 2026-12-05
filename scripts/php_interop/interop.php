<?php
// Cross-checks pypaseto against paragonie/paseto (the reference
// implementation). Run via scripts/php_interop/run.py, not directly.
declare(strict_types=1);
require __DIR__ . '/vendor/autoload.php';

use ParagonIE\Paseto\{Builder, Parser, ProtocolCollection};
use ParagonIE\Paseto\Keys\{AsymmetricPublicKey, AsymmetricSecretKey, SymmetricKey};
use ParagonIE\Paseto\Protocol\{Version3, Version4};
use ParagonIE\Paseto\Rules\{IssuedBy, ValidAt};

$dir = $argv[1];
$cases = json_decode(file_get_contents("$dir/cases.json"), true);
$versions = ['v3' => new Version3, 'v4' => new Version4];
$allowed = ['v3' => ProtocolCollection::v3(), 'v4' => ProtocolCollection::v4()];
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
exit($failures ? 1 : 0);
