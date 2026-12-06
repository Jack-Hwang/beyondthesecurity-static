"""P0 signed evidence manifest (gap analysis Section 8.5 + Section 5.4).

The shared credibility backbone the Fix Orchestrator and Approval Center (both
deferred) will sit on. A fix that an AI proposed and a machine re-verified is
only trustworthy if the *evidence set* behind it is immutable and tamper-evident:
which finding, over which inputs, with which analyzer/DB/policy/compiler
versions, which AI model produced the candidate, which build/test/rescan proved
it, what changed before vs after, and which human approved it.

``build_manifest`` assembles that immutable set (the fields listed in doc 5.4).
``canonical_digest`` is a sha256 over canonically-sorted JSON of the manifest
body - the integrity "signature" that makes any later mutation detectable.

HONESTY (CLAUDE.md 2.1). ``sign_manifest`` attaches a digest, and it is labelled
for exactly what it is: an integrity digest, NOT a cryptographic identity
signature. There is no real signing key on this host, so we do not pretend to
have one - ``is_cryptographic_signature`` is always False and ``method`` says
"sha256-integrity-digest". A digest proves the manifest body has not changed
since it was computed; it does NOT prove *who* computed it. Claiming otherwise
would be fake crypto. If a real key-backed signer is wired in later, that path
must set these honestly; until then a supplied ``signer`` name is recorded as a
*declared* (unauthenticated) label only, the same discipline as
common/approval_contracts.py ``approver_auth="declared"``.

ASCII-only output helpers; no network, no external tool required.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from typing import Any, Dict, List, Optional

MANIFEST_SCHEMA = "ecu-sentinel-evidence-manifest-v1"
DIGEST_ALGORITHM = "sha256"
DIGEST_METHOD = "sha256-integrity-digest"

# Every top-level evidence key doc 5.4 requires. build_manifest always emits all
# of them (empty/placeholder rather than absent) so a partial manifest can never
# masquerade as complete, and the benchmark asserts membership against this set.
REQUIRED_KEYS: tuple = (
    "schema",            # manifest identity
    "finding",           # stable id + first/current status
    "inputs",            # original file / component / SBOM sha256 hashes
    "versions",          # analyzer, rule-pack, vuln-DB, policy, compiler, target ABI
    "ai",                # provider/model/version, prompt-template id, input scope, output hash
    "fix_candidates",    # candidate diff hash(es) + per-alternative risk/effect/standard impact
    "verification",      # build/test/rescan command + exit code + log/artifact hash
    "diffs",             # before/after finding / dep-graph / lockfile / SBOM / VEX / license diff refs
    "review",            # reviewer id/role, decision, reason, time, e-signature
    "traceability",      # merge commit, release/vehicle/ECU/variant, rollback
)

_DIGEST_ENVELOPE_KEY = "_signature"  # where sign_manifest stows the digest; never hashed


# ------------------------------------------------------------------- hashing
def canonical_json(payload: Any) -> str:
    """Deterministic JSON: key-sorted, compact, ASCII, str() for odd types.

    Same convention as common/approval_contracts.canonical_json so digests are
    comparable across the P0 backbone.
    """
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      default=str, ensure_ascii=True)


def hash_text(text: Any) -> str:
    """sha256 hex over the UTF-8 bytes of ``text`` (str/bytes accepted)."""
    if isinstance(text, bytes):
        data = text
    else:
        data = str(text).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: str, *, missing_ok: bool = True) -> str:
    """sha256 hex of a file's bytes, streamed so large firmware/SBOM files are fine.

    Honest on a missing input: with ``missing_ok`` (default) an absent path
    yields the sentinel ``"UNAVAILABLE:<reason>"`` rather than a fabricated hash,
    so a manifest never records a hash for a file that was not actually read.
    """
    if not path or not os.path.isfile(path):
        if missing_ok:
            return "UNAVAILABLE:file-not-found"
        raise FileNotFoundError(path)
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _body(manifest: Dict[str, Any]) -> Dict[str, Any]:
    """The hashable manifest body: everything except any attached digest envelope."""
    return {k: v for k, v in manifest.items() if k != _DIGEST_ENVELOPE_KEY}


def canonical_digest(manifest: Dict[str, Any]) -> str:
    """sha256 over the canonically-sorted JSON of the manifest body.

    Key order is irrelevant (sort_keys) so the same evidence set always yields
    the same digest; any change to any field changes the digest. The digest
    envelope itself (if present) is excluded so signing is idempotent.
    """
    return DIGEST_ALGORITHM + ":" + hash_text(canonical_json(_body(manifest)))


# ------------------------------------------------------------- manifest build
def build_manifest(
    *,
    finding_id: str = "",
    first_status: str = "DETECTED",
    current_status: str = "DETECTED",
    input_hashes: Optional[Dict[str, str]] = None,
    versions: Optional[Dict[str, Any]] = None,
    ai: Optional[Dict[str, Any]] = None,
    fix_candidates: Optional[List[Dict[str, Any]]] = None,
    verification: Optional[Dict[str, Any]] = None,
    diffs: Optional[Dict[str, Any]] = None,
    review: Optional[Dict[str, Any]] = None,
    traceability: Optional[Dict[str, Any]] = None,
    generated_at: Optional[float] = None,
) -> Dict[str, Any]:
    """Assemble the immutable evidence set (doc 5.4) for one finding+fix.

    Every top-level key in REQUIRED_KEYS is always present; callers fill the
    parts they have and leave the rest as honest placeholders. The result is a
    plain dict (no digest yet) - call ``sign_manifest`` to attach the integrity
    digest.

    Notes on honesty:
      * ``versions`` records the six axes doc 5.4 lists; an unknown/unavailable
        analyzer or DB version should be recorded as "UNAVAILABLE"/"unknown",
        never invented.
      * ``ai.output_hash`` should be ``hash_text`` of the model's raw output so
        the exact candidate the model produced is pinned.
      * ``fix_candidates`` each carry ``diff_hash`` + ``risk`` so alternatives
        are comparable and the approved diff is bound by hash.
    """
    version_axes = {
        "analyzer": "unknown", "rule_pack": "unknown", "vuln_db": "unknown",
        "policy": "unknown", "compiler": "unknown", "target_abi": "unknown",
    }
    if versions:
        version_axes.update(versions)

    ai_block = {
        "provider": "", "model": "", "model_version": "",
        "prompt_template_id": "", "input_scope": "", "output_hash": "",
    }
    if ai:
        ai_block.update(ai)

    verification_block = {
        "build": {}, "test": {}, "rescan": {},
        # each of build/test/rescan is expected to be
        # {"command": str, "exit_code": int, "log_hash": str, "artifact_hash": str}
    }
    if verification:
        verification_block.update(verification)

    diffs_block = {
        "finding": None, "dependency_graph": None, "sbom": None,
        "vex": None, "license_obligation": None,
    }
    if diffs:
        diffs_block.update(diffs)

    review_block = {
        "reviewer_id": "", "reviewer_role": "", "decision": "",
        "reason": "", "decided_at": None, "e_signature": "",
    }
    if review:
        review_block.update(review)

    traceability_block = {
        "merge_commit": "", "release": "", "vehicle": "",
        "ecu": "", "variant": "", "rollback": "",
    }
    if traceability:
        traceability_block.update(traceability)

    manifest: Dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "finding": {
            "stable_id": finding_id,
            "first_status": first_status,
            "current_status": current_status,
        },
        "inputs": dict(input_hashes or {}),   # {"source_file": sha, "component": sha, "sbom": sha}
        "versions": version_axes,
        "ai": ai_block,
        "fix_candidates": copy.deepcopy(list(fix_candidates or [])),
        "verification": verification_block,
        "diffs": diffs_block,
        "review": review_block,
        "traceability": traceability_block,
    }
    if generated_at is not None:
        manifest["generated_at"] = generated_at
    return manifest


def required_keys_present(manifest: Dict[str, Any]) -> List[str]:
    """Return the REQUIRED_KEYS missing from ``manifest`` ([] means complete)."""
    return [k for k in REQUIRED_KEYS if k not in manifest]


# ------------------------------------------------------------------- signing
def sign_manifest(manifest: Dict[str, Any], signer: Optional[str] = None) -> Dict[str, Any]:
    """Attach an integrity digest to a copy of ``manifest``.

    HONEST LABELLING (CLAUDE.md 2.1): the attached ``_signature`` block is an
    integrity digest, not a cryptographic identity signature. There is no
    signing key on this host, so ``is_cryptographic_signature`` is False and
    ``method`` says so. A supplied ``signer`` is recorded as a *declared*
    (unauthenticated) label only - it does not upgrade the digest to a
    cryptographic signature, and no fake key material is manufactured.
    """
    signed = copy.deepcopy(manifest)
    body_digest = canonical_digest(signed)     # excludes any prior envelope
    signed[_DIGEST_ENVELOPE_KEY] = {
        "algorithm": DIGEST_ALGORITHM,
        "method": DIGEST_METHOD,
        "digest": body_digest,
        "is_cryptographic_signature": False,
        "signer": signer or "",
        "signer_auth": "declared" if signer else "none",
        "note": ("integrity digest over canonical manifest body; proves the "
                 "evidence set is unmodified since signing, NOT who signed it"),
    }
    return signed


def verify_manifest(signed: Dict[str, Any]) -> Dict[str, Any]:
    """Recompute the digest over the manifest body and detect any tampering.

    Returns {"ok": bool, "reason": str, ["expected"/"actual"]}. ok is True only
    when a digest envelope is present and the recomputed body digest matches it.
    Any change to any manifest field (or to the recorded digest) makes ok False.
    """
    if not isinstance(signed, dict):
        return {"ok": False, "reason": "not a manifest object"}
    envelope = signed.get(_DIGEST_ENVELOPE_KEY)
    if not isinstance(envelope, dict):
        return {"ok": False, "reason": "manifest is not signed (no digest envelope)"}
    recorded = envelope.get("digest")
    if not recorded:
        return {"ok": False, "reason": "digest envelope has no digest value"}
    recomputed = canonical_digest(signed)      # _body() drops the envelope
    if recomputed != recorded:
        return {
            "ok": False,
            "reason": "digest mismatch: manifest body was modified after signing",
            "expected": recorded,
            "actual": recomputed,
        }
    # Guard against a manifest that dishonestly claims to be cryptographically
    # signed while carrying only a digest.
    if envelope.get("is_cryptographic_signature"):
        return {
            "ok": False,
            "reason": "envelope claims a cryptographic signature but only a "
                      "digest is present (no key verification implemented)",
        }
    return {"ok": True, "reason": "integrity digest matches manifest body"}


__all__ = [
    "MANIFEST_SCHEMA", "DIGEST_ALGORITHM", "DIGEST_METHOD", "REQUIRED_KEYS",
    "canonical_json", "hash_text", "file_sha256", "canonical_digest",
    "build_manifest", "required_keys_present", "sign_manifest", "verify_manifest",
]
