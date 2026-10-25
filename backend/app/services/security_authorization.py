"""Asset and finding authorization for the security domain (ADR-023).

There is no second ACL model. A security asset belongs to a folder, and the existing folder engine
(`services.authorization`: inherited allow levels, deny anywhere in the ancestry wins, administrators bypass) decides
who may read it. A finding inherits its asset's folder.

Rules enforced here:
  * An asset with `folder_id IS NULL` is administrator-only. NULL never means unrestricted.
  * Readable asset ids are computed in bulk (one folder resolution per call, then set-based queries); callers must
    never check folders once per finding.
  * Nothing is cached between calls, so revoking a folder grant takes effect on the next request.
  * Callers that report counts or lists build them from the readable subset only and pass `complete=False` along when
    anything was filtered out, so a response can never imply a global total (`partition_assets`).
  * An unreadable asset is indistinguishable from an absent one; routers turn `False` into a 404.
"""
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from sqlalchemy import and_, false, select
from sqlalchemy.orm import Query, Session

from ..models import SecurityAsset, SecurityFinding, User
from .authorization import can_manage_folder, effective_folder_levels

_CHUNK = 500  # keeps candidate id lists well under SQLite's bound-variable limit


def _chunks(values: list[int]) -> Iterator[list[int]]:
    for start in range(0, len(values), _CHUNK):
        yield values[start:start + _CHUNK]


@dataclass(frozen=True)
class AssetVisibility:
    """The readable part of a set of assets, plus whether anything was filtered out of it."""
    readable: frozenset[int]
    complete: bool

    @property
    def readable_count(self) -> int:
        return len(self.readable)


def readable_asset_predicate(db: Session, user: User):
    """SQL predicate over `SecurityAsset`, or None for an administrator (who may read every asset, even unfiled ones)."""
    if user.role == "admin":
        return None
    folder_ids = list(effective_folder_levels(db, user))
    if not folder_ids:
        return false()
    return and_(SecurityAsset.folder_id.isnot(None), SecurityAsset.folder_id.in_(folder_ids))


def readable_assets_query(db: Session, user: User) -> Query:
    query = db.query(SecurityAsset)
    predicate = readable_asset_predicate(db, user)
    return query if predicate is None else query.filter(predicate)


def readable_findings_query(db: Session, user: User) -> Query:
    """Findings on assets the user may read."""
    query = db.query(SecurityFinding)
    predicate = readable_asset_predicate(db, user)
    if predicate is None:
        return query
    return query.filter(SecurityFinding.asset_id.in_(select(SecurityAsset.id).where(predicate)))


def readable_asset_ids(db: Session, user: User, candidates: Iterable[int] | None = None) -> set[int]:
    """Ids of readable assets; `candidates` narrows the lookup when only a few ids matter (unknown ids are ignored)."""
    query = readable_assets_query(db, user).with_entities(SecurityAsset.id)
    if candidates is None:
        return {asset_id for (asset_id,) in query}
    wanted = sorted(set(candidates))
    found: set[int] = set()
    for chunk in _chunks(wanted):
        found.update(asset_id for (asset_id,) in query.filter(SecurityAsset.id.in_(chunk)))
    return found


def can_read_asset(db: Session, user: User, asset: SecurityAsset | int | None) -> bool:
    if asset is None:
        return False
    asset_id = asset.id if isinstance(asset, SecurityAsset) else asset
    return bool(readable_asset_ids(db, user, [asset_id]))


def partition_assets(db: Session, user: User, asset_ids: Iterable[int]) -> AssetVisibility:
    """Split asset ids into the readable subset and a completeness flag.

    The input may include assets the caller cannot read (for example every asset a CVE affects). Only the readable ids
    leave this function; `complete` is False when at least one asset was filtered out.
    """
    wanted = set(asset_ids)
    readable = readable_asset_ids(db, user, wanted)
    return AssetVisibility(frozenset(readable), complete=readable == wanted)


def can_triage_asset(db: Session, user: User, asset: SecurityAsset | int | None) -> bool:
    """Triage and remediation approval need administrator or manager access on the asset's folder."""
    if asset is None:
        return False
    row = asset if isinstance(asset, SecurityAsset) else db.get(SecurityAsset, asset)
    if row is None:
        return False
    if user.role == "admin":
        return True
    return row.folder_id is not None and can_manage_folder(db, user, row.folder_id)
