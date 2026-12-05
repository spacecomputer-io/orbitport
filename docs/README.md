# Orbitport | Dev Docs

This folder contains internal/dev documentation for Orbitport.


## Overview

Orbitport is a gateway to orbital services such as `KMS` (Key Management Service), served by multiple providers & satellites to ensure high availability and reliability.

Orbitport is designed to be easy to use and integrate with multiple types of web3 and web2 systems, making it an ideal choice for developers and organizations looking to leverage the power of space-based services.

### Services

Orbitport currently supports the following services:

#### 1. KMS

The Key Management Service (KMS) is a multi-tenant service backed by OpenBao that creates and rotates keys, encrypts, decrypts and signs with them, and stores JSON secrets in a key-store.
It is called over JSON-RPC at `POST /api/v1/rpc` with the `kms.*` and `kms_keystore.*` methods.

#### 2. Threshold KMS

Threshold KMS runs distributed key generation across the OpenBao nodes of a configured group, through the `kms_threshold.CoordinateDKG` method.

## Links

- [Roadmap](ROADMAP.md)
- [Design v1](DESIGN_v1.md)
- [Dev Guide](DEV_GUIDE.md)

## External Links

- [Orbitport user guide](https://docs.spacecomputer.io/using-orbitport/user-guide)
- [SpaceComputer docs](https://docs.spacecomputer.io)
