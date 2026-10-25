"""SA1-6: asset and finding authorization (ADR-023).

Assets belong to folders and reuse the folder ACL engine: inherited allow levels, deny anywhere in the ancestry wins,
administrators bypass, and an asset with no folder is administrator-only. The helpers must stay in agreement with the
canonical engine, compute readable ids in bulk, and never cache a decision between calls.
"""
import os
from datetime import datetime
from types import SimpleNamespace

os.environ.setdefault("CYBERSHADOW_DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("CYBERSHADOW_EMBEDDING_PROVIDER", "deterministic")

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.migrations import apply_migrations
from app.models import Folder, FolderACL, Group, SecurityAsset, SecurityConnector, SecurityFinding, User
from app.services import security_authorization as authz
from app.services.authorization import can_read_folder

NOW = datetime(2026, 11, 1, 12, 0, 0)

# Who may read which assets, by the folder rules below.
EXPECTED = {
    "admin": {"pay1", "pay2", "corp1", "res1", "orphan"},
    "viewer": {"pay1", "pay2"},
    "folder_manager": {"pay1", "pay2"},
    "group_member": {"corp1"},
    "broad": {"pay1", "pay2", "corp1"},  # viewer on the parent folder, deny on the restricted child
    "mixed": set(),                       # a personal allow on the restricted folder loses to the group's deny
    "outsider": set(),
}


@pytest.fixture()
def world():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    apply_migrations(engine)
    db = sessionmaker(bind=engine, autoflush=False, autocommit=False)()

    def make_user(name: str, role: str = "employee") -> User:
        row = User(username=name, password_hash="x", role=role)
        db.add(row)
        db.flush()
        return row

    def make_group(name: str) -> Group:
        row = Group(name=name)
        db.add(row)
        db.flush()
        return row

    def make_folder(name: str, parent: Folder | None = None) -> Folder:
        row = Folder(name=name, parent_id=parent.id if parent else None)
        db.add(row)
        db.flush()
        return row

    def grant(folder: Folder, *, user: User | None = None, group: Group | None = None, level: str = "viewer", effect: str = "allow") -> None:
        db.add(FolderACL(
            folder_id=folder.id, user_id=user.id if user else None, group_id=group.id if group else None,
            access_level=level, effect=effect,
        ))

    root = make_folder("Security")
    payments, corporate, restricted = (make_folder(name, root) for name in ("Payments", "Corporate", "Restricted"))
    users = {name: make_user(name, "admin" if name == "admin" else "employee") for name in EXPECTED}
    soc, auditors = make_group("SOC"), make_group("Auditors")
    users["group_member"].groups.append(soc)
    users["mixed"].groups.append(auditors)

    grant(payments, user=users["viewer"])
    grant(payments, user=users["folder_manager"], level="manager")
    grant(corporate, group=soc)
    grant(root, user=users["broad"])
    grant(restricted, user=users["broad"], effect="deny")
    grant(restricted, user=users["mixed"])
    grant(restricted, group=auditors, effect="deny")

    connector = SecurityConnector(name="scanner-a")
    db.add(connector)
    db.flush()
    assets: dict[str, SecurityAsset] = {}
    findings: dict[str, SecurityFinding] = {}
    for name, folder in (("pay1", payments), ("pay2", payments), ("corp1", corporate), ("res1", restricted), ("orphan", None)):
        asset = SecurityAsset(asset_key=name, name=name, folder_id=folder.id if folder else None, first_seen=NOW, last_seen=NOW)
        db.add(asset)
        db.flush()
        assets[name] = asset
        finding = SecurityFinding(asset_id=asset.id, connector_id=connector.id, external_id=f"F-{name}", first_seen=NOW, last_seen=NOW)
        db.add(finding)
        findings[name] = finding
    db.commit()
    try:
        yield SimpleNamespace(
            db=db, engine=engine, users=users, assets=assets, findings=findings, connector=connector,
            folders=SimpleNamespace(root=root, payments=payments, corporate=corporate, restricted=restricted),
            groups=SimpleNamespace(soc=soc, auditors=auditors),
        )
    finally:
        db.close()
        engine.dispose()


def names(world, asset_ids) -> set[str]:
    return {name for name, asset in world.assets.items() if asset.id in asset_ids}


def test_each_principal_reads_exactly_the_expected_assets(world):
    for username, expected in EXPECTED.items():
        readable = authz.readable_asset_ids(world.db, world.users[username])
        assert names(world, readable) == expected, username


def test_unfiled_assets_are_administrator_only(world):
    orphan = world.assets["orphan"]
    assert orphan.folder_id is None
    for username, user in world.users.items():
        assert (orphan.id in authz.readable_asset_ids(world.db, user)) == (username == "admin"), username


def test_helpers_agree_with_the_canonical_folder_engine(world):
    for user in world.users.values():
        readable = authz.readable_asset_ids(world.db, user)
        for asset in world.assets.values():
            canonical = user.role == "admin" or (asset.folder_id is not None and can_read_folder(world.db, user, asset.folder_id))
            assert (asset.id in readable) == canonical, (user.username, asset.name)


def test_deny_in_the_ancestry_beats_an_inherited_or_personal_allow(world):
    assert world.assets["res1"].id not in authz.readable_asset_ids(world.db, world.users["broad"])
    assert world.assets["res1"].id not in authz.readable_asset_ids(world.db, world.users["mixed"])
    assert world.assets["pay1"].id in authz.readable_asset_ids(world.db, world.users["broad"])  # inherited from the parent


def test_findings_follow_their_assets(world):
    for username, expected in EXPECTED.items():
        rows = authz.readable_findings_query(world.db, world.users[username]).all()
        assert {row.external_id for row in rows} == {f"F-{name}" for name in expected}, username


def test_candidates_narrow_the_lookup_and_unknown_ids_are_ignored(world):
    viewer = world.users["viewer"]
    wanted = [world.assets["pay1"].id, world.assets["res1"].id, 999_999]
    assert authz.readable_asset_ids(world.db, viewer, wanted) == {world.assets["pay1"].id}
    assert authz.readable_asset_ids(world.db, viewer, []) == set()
    assert authz.readable_asset_ids(world.db, world.users["admin"], wanted) == {world.assets["pay1"].id, world.assets["res1"].id}


def test_chunked_candidate_lookups_match_the_unchunked_answer(world, monkeypatch):
    everything = [asset.id for asset in world.assets.values()] + [999_998, 999_999]
    expected = {username: authz.readable_asset_ids(world.db, user, everything) for username, user in world.users.items()}
    monkeypatch.setattr(authz, "_CHUNK", 2)
    for username, user in world.users.items():
        assert authz.readable_asset_ids(world.db, user, everything) == expected[username], username
        assert names(world, expected[username]) == EXPECTED[username], username


def test_partition_returns_only_readable_ids_and_flags_incomplete_results(world):
    viewer = world.users["viewer"]
    every = {asset.id for asset in world.assets.values()}
    visibility = authz.partition_assets(world.db, viewer, every)
    assert names(world, visibility.readable) == {"pay1", "pay2"} and visibility.readable_count == 2
    assert visibility.complete is False
    assert not visibility.readable & {world.assets["res1"].id, world.assets["orphan"].id}

    only_readable = authz.partition_assets(world.db, viewer, {world.assets["pay1"].id})
    assert only_readable.complete is True and only_readable.readable_count == 1
    assert authz.partition_assets(world.db, viewer, set()).complete is True
    assert authz.partition_assets(world.db, world.users["admin"], every).complete is True
    nothing = authz.partition_assets(world.db, world.users["outsider"], every)
    assert nothing.readable_count == 0 and nothing.complete is False


def test_can_read_asset_accepts_rows_ids_and_missing_assets(world):
    viewer, admin = world.users["viewer"], world.users["admin"]
    assert authz.can_read_asset(world.db, viewer, world.assets["pay1"]) is True
    assert authz.can_read_asset(world.db, viewer, world.assets["res1"].id) is False
    assert authz.can_read_asset(world.db, viewer, None) is False
    assert authz.can_read_asset(world.db, viewer, 999_999) is False
    assert authz.can_read_asset(world.db, admin, world.assets["orphan"]) is True
    assert authz.can_read_asset(world.db, admin, 999_999) is False


def test_revoking_a_grant_takes_effect_on_the_next_call(world):
    viewer = world.users["viewer"]
    assert names(world, authz.readable_asset_ids(world.db, viewer)) == {"pay1", "pay2"}
    world.db.query(FolderACL).filter(FolderACL.user_id == viewer.id).delete()
    world.db.commit()
    assert authz.readable_asset_ids(world.db, viewer) == set()
    assert authz.readable_findings_query(world.db, viewer).count() == 0
    world.db.add(FolderACL(folder_id=world.folders.corporate.id, user_id=viewer.id, access_level="viewer", effect="allow"))
    world.db.commit()
    assert names(world, authz.readable_asset_ids(world.db, viewer)) == {"corp1"}


def test_leaving_a_group_takes_effect_on_the_next_call(world):
    member = world.users["group_member"]
    assert names(world, authz.readable_asset_ids(world.db, member)) == {"corp1"}
    member.groups.clear()
    world.db.commit()
    assert authz.readable_asset_ids(world.db, member) == set()


def test_triage_needs_the_administrator_role_or_manager_access_on_the_folder(world):
    db, assets, users = world.db, world.assets, world.users
    assert authz.can_triage_asset(db, users["admin"], assets["orphan"]) is True
    assert authz.can_triage_asset(db, users["folder_manager"], assets["pay1"]) is True
    assert authz.can_triage_asset(db, users["folder_manager"], assets["pay2"].id) is True
    assert authz.can_triage_asset(db, users["folder_manager"], assets["corp1"]) is False  # manages another folder only
    assert authz.can_triage_asset(db, users["viewer"], assets["pay1"]) is False  # may read, may not triage
    assert authz.can_triage_asset(db, users["folder_manager"], assets["orphan"]) is False
    assert authz.can_triage_asset(db, users["outsider"], assets["pay1"]) is False
    assert authz.can_triage_asset(db, users["admin"], None) is False
    assert authz.can_triage_asset(db, users["admin"], 999_999) is False


def test_the_readable_set_is_computed_in_bulk_not_per_asset(world):
    statements: list[str] = []

    def record(connection, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    def statements_for_a_lookup() -> int:
        authz.readable_asset_ids(world.db, world.users["viewer"])  # warm up expired ORM attributes first
        statements.clear()
        event.listen(world.engine, "before_cursor_execute", record)
        try:
            authz.readable_asset_ids(world.db, world.users["viewer"])
            authz.readable_findings_query(world.db, world.users["viewer"]).all()
        finally:
            event.remove(world.engine, "before_cursor_execute", record)
        return len(statements)

    few = statements_for_a_lookup()
    for number in range(60):
        asset = SecurityAsset(
            asset_key=f"bulk-{number}", name=f"bulk-{number}", folder_id=world.folders.payments.id, first_seen=NOW, last_seen=NOW,
        )
        world.db.add(asset)
        world.db.flush()
        world.db.add(SecurityFinding(
            asset_id=asset.id, connector_id=world.connector.id, external_id=f"bulk-{number}", first_seen=NOW, last_seen=NOW,
        ))
    world.db.commit()
    many = statements_for_a_lookup()
    assert few == many, f"statement count grew with the data: {few} -> {many}"
    assert len(authz.readable_asset_ids(world.db, world.users["viewer"])) == 62
