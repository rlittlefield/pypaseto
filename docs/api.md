# API reference

## Building and parsing tokens

```{eval-rst}
.. autoclass:: paseto.Builder
   :members:

.. autodata:: paseto.builder.DEFAULT_EXPIRATION
   :no-value:

.. autoclass:: paseto.Parser
   :members:

.. autoclass:: paseto.Token()
   :members:
   :exclude-members: __init__

.. autoclass:: paseto.KeyRing
   :members:
```

## Rules

```{eval-rst}
.. automodule:: paseto.rules

.. autoclass:: paseto.rules.NotExpired
.. autoclass:: paseto.rules.ValidAt
.. autoclass:: paseto.rules.IssuedBy
.. autoclass:: paseto.rules.ForAudience
.. autoclass:: paseto.rules.Subject
.. autoclass:: paseto.rules.IdentifiedBy
.. autoclass:: paseto.rules.FooterJSON
.. autoclass:: paseto.rules.Rule()
   :members: check
```

## Keys

```{eval-rst}
.. autoclass:: paseto.keys.symmetric_key.SymmetricKey
   :members:
   :exclude-members: splitV3, splitV4, key_type, INFO_ENCRYPTION, INFO_AUTHENTICATION

.. autoclass:: paseto.keys.asymmetric_key.AsymmetricSecretKey
   :members:

.. autoclass:: paseto.keys.asymmetric_key.AsymmetricPublicKey
   :members:
```

## PASERK

See [PASERK keys](paserk.md) for an overview.

```{eval-rst}
.. autofunction:: paseto.paserk.serialize
.. autofunction:: paseto.paserk.deserialize
.. autofunction:: paseto.paserk.key_id
.. autofunction:: paseto.paserk.wrap
.. autofunction:: paseto.paserk.unwrap
.. autofunction:: paseto.paserk.password_wrap
.. autofunction:: paseto.paserk.password_unwrap
.. autofunction:: paseto.paserk.seal
.. autofunction:: paseto.paserk.unseal

.. autoclass:: paseto.experimental.sealing.SealingSecretKey
   :members:

.. autoclass:: paseto.experimental.sealing.SealingPublicKey
   :members:
```

## Protocol versions

```{eval-rst}
.. autoclass:: paseto.protocols.v4.ProtocolVersion4()
.. autoclass:: paseto.protocols.v3.ProtocolVersion3()
.. autoclass:: paseto.protocols.v2.ProtocolVersion2()
.. autoclass:: paseto.experimental.v5.ProtocolVersion5()
.. autoclass:: paseto.experimental.v6.ProtocolVersion6()
.. autoclass:: paseto.protocols.protocol.Protocol()
   :members: encrypt, decrypt, sign, verify
```

## Exceptions

```{eval-rst}
.. autoexception:: paseto.PasetoException()
.. autoexception:: paseto.InvalidVersionException()
   :show-inheritance:
.. autoexception:: paseto.InvalidPurposeException()
   :show-inheritance:
.. autoexception:: paseto.KeyNotFoundException()
   :show-inheritance:
.. autoexception:: paseto.PasetoValidationError()
   :show-inheritance:
.. autoexception:: paseto.RuleViolation()
   :show-inheritance:
.. autoexception:: paseto.PasetoTokenExpired()
   :show-inheritance:
.. autoexception:: paseto.InvalidTokenException()
   :show-inheritance:
.. autoexception:: paseto.PasetoExperimentalWarning()
```

## Legacy functions

The pypaseto 2.x API. Prefer `Builder` and `Parser`; see
[migrating](migrating.md).

```{eval-rst}
.. autofunction:: paseto.create
.. autofunction:: paseto.parse
```
