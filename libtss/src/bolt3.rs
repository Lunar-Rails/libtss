//! BOLT 3 key derivation for DKLs23 secp256k1 key shares (Lightning).
//!
//! Lightning derives a key for every commitment from a base key and the
//! per-commitment point (BOLT 3, "Key Derivation"). Each party applies the
//! derivation to its own share. The tweak is computed from public points,
//! except in [`bolt3_derive_from_tweak`], which takes the tweak itself for a
//! signer that is given it without the point, as LND's remote signer is. That
//! tweak is only ever added to a share, never multiplied.
//!
//! A derived share keeps the base share's pairwise OT state, so an abort that
//! bans a counterparty under a derived key applies to the base key and every
//! key derived from it.

use std::collections::BTreeMap;

use dkls23_secp256k1::protocols::bolt3::Bolt3Error;
use dkls23_secp256k1::protocols::{Parameters, PartyIndex};
use dkls23_secp256k1::{Party, PublicKeyPackage as DklsPublicKeyPackage};
use k256::elliptic_curve::ff::PrimeField;
use k256::{AffinePoint, ProjectivePoint, PublicKey, Scalar};
use zeroize::Zeroize;

use crate::dkls::convert_public_key_package;
use crate::keyshare::{self, KeyShareHandle};
use crate::types::{Ciphersuite, PublicKeyPackage};
use crate::TssError;

/// Derive the key share for a commitment: `basepoint + SHA256(per_commitment_point || basepoint)·G`
/// (`localpubkey`, `local_htlcpubkey`, `remote_htlcpubkey`, `local_delayedpubkey`,
/// `remote_delayedpubkey`). With `option_static_remotekey`, `remotepubkey` is
/// the remote payment basepoint itself and is not derived.
///
/// `per_commitment_point` is a 33-byte compressed SEC1 point. Every party
/// derives with the same point. The input handle stays valid.
pub fn bolt3_derive(
    key_share: &KeyShareHandle,
    per_commitment_point: &[u8],
) -> Result<KeyShareHandle, TssError> {
    require_secp256k1(key_share.ciphersuite())?;
    let point = parse_point(per_commitment_point)?;
    let party = keyshare::clone_dkls_party(key_share)?;
    let package = keyshare::clone_dkls_pubkey(key_share)?;
    let derived = party
        .bolt3_derive(&point, dkls23_secp256k1::compute_eth_address)
        .map_err(bolt3_error)?;
    let derived_package = package.bolt3_derive(&point).map_err(bolt3_error)?;
    keyshare::from_dkls_dkg(derived, derived_package)
}

/// Derive the revocation key share for a commitment whose per-commitment
/// secret was revealed: `revocationpubkey` and its private key.
///
/// `per_commitment_secret` (32-byte big-endian scalar) must match
/// `per_commitment_point`. The input handle stays valid.
pub fn bolt3_derive_revocation(
    key_share: &KeyShareHandle,
    per_commitment_point: &[u8],
    per_commitment_secret: &[u8],
) -> Result<KeyShareHandle, TssError> {
    require_secp256k1(key_share.ciphersuite())?;
    let point = parse_point(per_commitment_point)?;
    let mut secret = parse_scalar(per_commitment_secret)?;
    let party = keyshare::clone_dkls_party(key_share)?;
    let package = keyshare::clone_dkls_pubkey(key_share)?;
    let derived =
        party.bolt3_derive_revocation(&point, &secret, dkls23_secp256k1::compute_eth_address);
    secret.zeroize();
    let derived = derived.map_err(bolt3_error)?;
    let derived_package = package
        .bolt3_derive_revocation(&point)
        .map_err(bolt3_error)?;
    keyshare::from_dkls_dkg(derived, derived_package)
}

/// [`bolt3_derive`] on a public key package: the derived group key and
/// verifying shares, without a share.
pub fn bolt3_derive_public_keys(
    package: &PublicKeyPackage,
    per_commitment_point: &[u8],
) -> Result<PublicKeyPackage, TssError> {
    let point = parse_point(per_commitment_point)?;
    let derived = to_dkls_package(package)?
        .bolt3_derive(&point)
        .map_err(bolt3_error)?;
    convert_public_key_package(&derived)
}

/// [`bolt3_derive_revocation`] on a public key package: the revocation
/// group key and verifying shares, without a share or the secret.
pub fn bolt3_derive_revocation_public_keys(
    package: &PublicKeyPackage,
    per_commitment_point: &[u8],
) -> Result<PublicKeyPackage, TssError> {
    let point = parse_point(per_commitment_point)?;
    let derived = to_dkls_package(package)?
        .bolt3_derive_revocation(&point)
        .map_err(bolt3_error)?;
    convert_public_key_package(&derived)
}

/// Derive the key share for a commitment from the tweak
/// `SHA256(per_commitment_point || basepoint)` instead of the point:
/// `basepoint + tweak·G`. For a signer that is given the tweak but not the
/// point, as LND's remote signer is (`SignDescriptor.single_tweak`). With that
/// hash as the tweak, the result is the share [`bolt3_derive`] gives.
///
/// `tweak` is a 32-byte big-endian scalar, nonzero and below the group order.
/// It is only ever added to the share, never multiplied. Every party derives
/// with the same tweak. The input handle stays valid.
pub fn bolt3_derive_from_tweak(
    key_share: &KeyShareHandle,
    tweak: &[u8],
) -> Result<KeyShareHandle, TssError> {
    require_secp256k1(key_share.ciphersuite())?;
    let tweak = parse_tweak(tweak)?;
    let party = keyshare::clone_dkls_party(key_share)?;
    let package = keyshare::clone_dkls_pubkey(key_share)?;
    let derived = shift_party(party, &tweak)?;
    let derived_package = shift_package(&package, &tweak)?;
    keyshare::from_dkls_dkg(derived, derived_package)
}

/// [`bolt3_derive_from_tweak`] on a public key package: the derived group key
/// and verifying shares, without a share.
pub fn bolt3_derive_from_tweak_public_keys(
    package: &PublicKeyPackage,
    tweak: &[u8],
) -> Result<PublicKeyPackage, TssError> {
    let tweak = parse_tweak(tweak)?;
    let derived = shift_package(&to_dkls_package(package)?, &tweak)?;
    convert_public_key_package(&derived)
}

fn require_secp256k1(suite: Ciphersuite) -> Result<(), TssError> {
    if suite == Ciphersuite::Secp256k1ECDSA {
        Ok(())
    } else {
        Err(TssError::ProtocolMismatch)
    }
}

fn bolt3_error(error: Bolt3Error) -> TssError {
    TssError::TweakError(error.to_string())
}

fn parse_point(bytes: &[u8]) -> Result<AffinePoint, TssError> {
    if bytes.len() != 33 {
        return Err(TssError::InvalidConfig(
            "per-commitment point must be a 33-byte compressed point".into(),
        ));
    }
    PublicKey::from_sec1_bytes(bytes)
        .map(|key| *key.as_affine())
        .map_err(|_| TssError::InvalidConfig("invalid per-commitment point".into()))
}

fn parse_scalar(bytes: &[u8]) -> Result<Scalar, TssError> {
    let mut repr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| TssError::InvalidConfig("per-commitment secret must be 32 bytes".into()))?;
    let scalar = Option::<Scalar>::from(Scalar::from_repr(repr.into()));
    repr.zeroize();
    scalar.ok_or_else(|| TssError::InvalidConfig("invalid per-commitment secret".into()))
}

fn to_dkls_package(package: &PublicKeyPackage) -> Result<DklsPublicKeyPackage, TssError> {
    require_secp256k1(package.suite())?;
    crate::dkls_package::to_dkls_package::<k256::Secp256k1>(package)
}

fn parse_tweak(bytes: &[u8]) -> Result<Scalar, TssError> {
    let repr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| TssError::InvalidConfig("tweak must be 32 bytes".into()))?;
    let tweak = Option::<Scalar>::from(Scalar::from_repr(repr.into()))
        .ok_or_else(|| TssError::InvalidConfig("invalid tweak".into()))?;
    if bool::from(tweak.is_zero()) {
        return Err(bolt3_error(Bolt3Error::HashOutOfRange));
    }
    Ok(tweak)
}

// DKLs23 0.6.2 has no derivation from a given tweak, so the two shifts below
// apply `x ↦ x + t` here, as its private `ShareMap` does with a factor of one.
fn shift_party(mut party: Party, tweak: &Scalar) -> Result<Party, TssError> {
    if party.pk == AffinePoint::IDENTITY {
        return Err(bolt3_error(Bolt3Error::IdentityPublicKey));
    }
    let pk = (ProjectivePoint::from(party.pk) + ProjectivePoint::GENERATOR * tweak).to_affine();
    if pk == AffinePoint::IDENTITY {
        return Err(bolt3_error(Bolt3Error::IdentityPublicKey));
    }
    party.poly_point += tweak;
    party.pk = pk;
    party.derivation_data.poly_point = party.poly_point;
    party.derivation_data.pk = pk;
    party.address = dkls23_secp256k1::compute_eth_address(&pk);
    Ok(party)
}

fn shift_package(
    package: &DklsPublicKeyPackage,
    tweak: &Scalar,
) -> Result<DklsPublicKeyPackage, TssError> {
    let offset = ProjectivePoint::GENERATOR * tweak;
    let shift = |point: &AffinePoint| (ProjectivePoint::from(*point) + offset).to_affine();
    if *package.verifying_key() == AffinePoint::IDENTITY {
        return Err(bolt3_error(Bolt3Error::IdentityPublicKey));
    }
    let verifying_key = shift(package.verifying_key());
    if verifying_key == AffinePoint::IDENTITY {
        return Err(bolt3_error(Bolt3Error::IdentityPublicKey));
    }
    let mut verifying_shares = BTreeMap::new();
    for index in 1..=package.share_count() {
        let party_index = PartyIndex::new(index).map_err(|_| TssError::InvalidIdentifier)?;
        let share = package
            .verifying_share(party_index)
            .ok_or_else(|| TssError::DeserializeFailed("missing verifying share".into()))?;
        verifying_shares.insert(party_index, shift(share));
    }
    let parameters = Parameters::new(package.threshold(), package.share_count())
        .map_err(|error| TssError::InvalidConfig(error.to_string()))?;
    Ok(DklsPublicKeyPackage::new(
        verifying_key,
        verifying_shares,
        parameters,
    ))
}
