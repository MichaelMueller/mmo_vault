"""Vaults: creating, sharing, reading, writing, locking.

The content travels as a raw body with an ETag, not wrapped in JSON. That is
what HTTP already has for exactly this problem: If-Match settles who wrote
last, and no escaping layer sits between the file and the disk.

Two layers guard a write, and the order matters:

  the lock  keeps two people from editing at the same time - advisory
  the ETag  keeps a write from being lost - binding

A lock that expired unnoticed therefore cannot cause damage.
"""

from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import secrets
import uuid

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    HTTPException,
    Request,
    Response,
    status,
)
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from .. import deps, history, hooks, storage, vaults
from ..config import Config
from ..models import AuditLog, Generation, Group, User, Vault, VaultAccess, VaultLock, utcnow
from ..routing import UnitOfWork

router = APIRouter(prefix="/api/vaults", tags=["vaults"], route_class=UnitOfWork)

LOCK_HEADER = "x-vault-lock"

# Serialises compare-and-write. The ETag check and the file replacement are two
# steps; two requests holding the SAME lock token - two tabs of one person -
# could interleave between them, and one write would vanish without a trace.
# One worker process is the deployment this is built for; the mutex covers it.
_write_mutex = asyncio.Lock()


@contextlib.asynccontextmanager
async def _write_section():
    """Within the process first (cheap, no thread), then across processes."""
    async with _write_mutex:
        process_lock = storage.ProcessLock()
        await asyncio.to_thread(process_lock.acquire)
        try:
            yield
        finally:
            process_lock.release()


async def _read_body_limited(request: Request, max_bytes: int) -> bytes:
    """Reads the body without ever holding more than the limit.

    request.body() first and validate() afterwards would mean a 10 GB upload
    sits fully in memory before anyone looks at its size - uvicorn imposes no
    body limit of its own. The Content-Length check alone is not enough either:
    the header is client-supplied and absent on chunked uploads.
    """
    too_large = HTTPException(
        status_code=413,  # constant renamed across Starlette versions
        detail=f"file is larger than the limit of {max_bytes} bytes",
    )
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > max_bytes:
        raise too_large
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise too_large
        chunks.append(chunk)
    return b"".join(chunks)


class VaultCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=255)


class VaultUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=255)


class AccessEntry(BaseModel):
    subject_type: str = Field(pattern="^(user|group)$")
    subject: str
    permission: str = Field(pattern="^(read|readwrite)$")


class AccessUpdate(BaseModel):
    entries: list[AccessEntry]


# -------------------------------------------------------------------- helpers


def _commit_or_undo(db: DbSession, vault_id: str, previous: str | None, generation_seq: int | None) -> None:
    """Commits the database half of a write - or, if that fails, takes the
    file half back.

    The file has to be written first (the ETag is computed from it, under the
    mutex). Without this, a failed commit left the new file in place while the
    rows rolled back: the writer's next save then met its own write as
    "changed elsewhere", and the generation file was an orphan.
    """
    try:
        db.commit()
    except BaseException:
        _undo_write(db, vault_id, previous, generation_seq)
        raise


def _undo_write(db: DbSession, vault_id: str, previous: str | None, generation_seq: int | None) -> None:
    db.rollback()
    if previous is None:
        storage.remove_current(vault_id)
    else:
        storage.write(vault_id, previous)
    if generation_seq is not None:
        storage.delete_generation(vault_id, generation_seq)


def _subject_label(subject_type: str, subject) -> str:
    if subject is None:
        return "?"
    if subject_type == "user":
        return f"{subject.name} <{subject.email}>" if subject.email else subject.name
    return subject.name


def _audit(db: DbSession, user: User, action: str, target: str, detail: str = "") -> None:
    db.add(AuditLog(actor_id=user.id, action=action, target=target, detail=detail))


def _vault_json(db: DbSession, vault: Vault, permission: str | None, user: User) -> dict:
    lock = vaults.active_lock(db, vault.id)
    return {
        "id": vault.id,
        "name": vault.name,
        "description": vault.description,
        "permission": permission,
        # An administrator without an entry of their own sees the vault but
        # cannot open it. The interface has to be able to tell the difference.
        "manage": user.is_admin,
        "etag": vault.etag or None,
        "empty": not storage.exists(vault.id),
        "size_bytes": vault.size_bytes,
        "locked_by": vaults.holder_name(db, lock) if lock else None,
        "locked_until": lock.expires_at.isoformat() if lock else None,
        "generations": len(history.listing(db, vault.id)),
        "history_bytes": history.total_bytes(db, vault.id),
    }


def _get_vault(db: DbSession, vault_id: str) -> Vault:
    vault = db.get(Vault, vault_id)
    if vault is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown vault")
    return vault


def _require_permission(db: DbSession, user: User, vault_id: str, need: str) -> str:
    permission = vaults.effective_permission(db, user, vault_id)
    if permission is None or (need == vaults.READWRITE and permission != vaults.READWRITE):
        # Same answer for "not shared with you" and "read only": the difference
        # is none of the caller's business.
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="no access to this vault")
    return permission


# ------------------------------------------------------------------ managing


@router.get("")
def list_vaults(
    user: User = Depends(deps.require_full_user),
    db: DbSession = Depends(deps.get_db),
) -> list[dict]:
    return [
        _vault_json(db, vault, permission, user)
        for vault, permission in vaults.visible_vaults(db, user)
    ]


@router.post("", status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(deps.require_csrf_header)])
def create_vault(
    payload: VaultCreate,
    admin: User = Depends(deps.require_admin),
    db: DbSession = Depends(deps.get_db),
) -> dict:
    """Creates an empty shell.

    The vault itself comes into being in the browser of whoever first sets a
    master password. The service never sees it, so it cannot create one.
    """
    vault = Vault(id=str(uuid.uuid4()), name=payload.name,
                  description=payload.description, created_by=admin.id)
    db.add(vault)
    db.flush()
    _audit(db, admin, "vault_created", vault.name)
    return _vault_json(db, vault, None, admin)


@router.patch("/{vault_id}", dependencies=[Depends(deps.require_csrf_header)])
def update_vault(
    vault_id: str,
    payload: VaultUpdate,
    admin: User = Depends(deps.require_admin),
    db: DbSession = Depends(deps.get_db),
) -> dict:
    vault = _get_vault(db, vault_id)
    if payload.name is not None:
        name = payload.name.strip()
        if not name:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="name must not be empty")
        if name != vault.name:
            # The old name goes into the log: a vault is referred to by its name
            # wherever people talk about it, and "where did Team-Vault go"
            # deserves an answer.
            _audit(db, admin, "vault_renamed", name, f"was {vault.name}")
            vault.name = name
    if payload.description is not None:
        vault.description = payload.description.strip()
        if payload.name is None:
            _audit(db, admin, "vault_changed", vault.name, "description")
    return _vault_json(db, vault, vaults.effective_permission(db, admin, vault_id), admin)


@router.delete("/{vault_id}", dependencies=[Depends(deps.require_csrf_header)])
def delete_vault(
    vault_id: str,
    admin: User = Depends(deps.require_admin),
    db: DbSession = Depends(deps.get_db),
) -> dict:
    vault = _get_vault(db, vault_id)
    name = vault.name
    # Explicitly, and before the vault itself: relying on the unit of work to
    # get the order right fails against the foreign keys, and the message that
    # comes back then says nothing about what actually happened.
    db.query(VaultAccess).filter(VaultAccess.vault_id == vault_id).delete()
    db.query(VaultLock).filter(VaultLock.vault_id == vault_id).delete()
    db.query(Generation).filter(Generation.vault_id == vault_id).delete()
    db.delete(vault)
    # The file goes with it, including everything kept beside it - but only
    # once the rows are gone for good.
    history.after_commit(db, lambda: storage.delete(vault_id))
    _audit(db, admin, "vault_deleted", name)
    return {"ok": True}


@router.get("/{vault_id}/access")
def get_access(
    vault_id: str,
    _admin: User = Depends(deps.require_admin),
    db: DbSession = Depends(deps.get_db),
) -> list[dict]:
    _get_vault(db, vault_id)
    result = []
    for entry in db.query(VaultAccess).filter(VaultAccess.vault_id == vault_id):
        if entry.subject_type == "user":
            subject = db.get(User, entry.subject_id)
        else:
            subject = db.get(Group, entry.subject_id)
        result.append({
            "subject_type": entry.subject_type,
            # Accounts by id, groups by their (unique) name. `label` is what a
            # person reads; the id is what the interface sends back.
            "subject": (str(subject.id) if entry.subject_type == "user" else subject.name) if subject else "?",
            "label": _subject_label(entry.subject_type, subject),
            "permission": entry.permission,
        })
    return result


@router.put("/{vault_id}/access", dependencies=[Depends(deps.require_csrf_header)])
def set_access(
    vault_id: str,
    payload: AccessUpdate,
    admin: User = Depends(deps.require_admin),
    db: DbSession = Depends(deps.get_db),
) -> list[dict]:
    """Replaces the sharing wholesale.

    Deliberately not a patch: whoever edits sharing wants to see the resulting
    state, and a partial update makes it easy to leave an entry behind that
    nobody remembers.
    """
    _get_vault(db, vault_id)
    resolved = []
    for entry in payload.entries:
        if entry.subject_type == "user":
            subject = vaults.find_user(db, entry.subject)
        else:
            subject = db.query(Group).filter(Group.name == entry.subject).one_or_none()
        if subject is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"unknown {entry.subject_type} '{entry.subject}'",
            )
        resolved.append((entry, subject))

    db.query(VaultAccess).filter(VaultAccess.vault_id == vault_id).delete()
    for entry, subject in resolved:
        db.add(VaultAccess(vault_id=vault_id, subject_type=entry.subject_type,
                           subject_id=subject.id, permission=entry.permission))
    _audit(db, admin, "vault_access_changed", vault_id,
           ", ".join(f"{e.subject_type}:{_subject_label(e.subject_type, s)}={e.permission}"
                     for e, s in resolved))
    return [
        {"subject_type": e.subject_type,
         "subject": str(s.id) if e.subject_type == "user" else s.name,
         "label": _subject_label(e.subject_type, s),
         "permission": e.permission}
        for e, s in resolved
    ]


# ------------------------------------------------------------------- content


@router.get("/{vault_id}/content")
def read_content(
    vault_id: str,
    user: User = Depends(deps.require_full_user),
    db: DbSession = Depends(deps.get_db),
):
    _get_vault(db, vault_id)
    _require_permission(db, user, vault_id, vaults.READ)
    text = storage.read(vault_id)
    if text is None:
        # Created but never filled: the browser offers to create a vault here.
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    return PlainTextResponse(
        text,
        media_type="application/x-ndjson",
        headers={"ETag": f'"{storage.compute_etag(text)}"'},
    )


@router.put("/{vault_id}/content", dependencies=[Depends(deps.require_csrf_header)])
async def write_content(
    vault_id: str,
    request: Request,
    background: BackgroundTasks,
    user: User = Depends(deps.require_full_user),
    db: DbSession = Depends(deps.get_db),
    config: Config = Depends(deps.get_config),
) -> dict:
    vault = _get_vault(db, vault_id)
    _require_permission(db, user, vault_id, vaults.READWRITE)

    # Read (and bound) the body before anything else: a slow or oversized
    # upload must not get past this line, let alone hold the mutex.
    body_bytes = await _read_body_limited(request, config.vault.max_size_bytes)

    # 1. The lock: whoever writes has to hold it. Advisory, but it keeps two
    #    people from working past each other in the first place.
    lock = vaults.active_lock(db, vault_id)
    token = request.headers.get(LOCK_HEADER) or ""
    if lock is None or not secrets.compare_digest(lock.token, token):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="no valid lock - acquire one before writing",
        )
    if lock.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="the lock belongs to someone else")

    # 2. The ETag: this is what actually prevents a lost write.
    expected = request.headers.get("if-match")
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_428_PRECONDITION_REQUIRED,
            detail="If-Match is required",
        )

    try:
        body = body_bytes.decode("utf-8")
    except UnicodeDecodeError as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="file is not UTF-8") from err
    try:
        storage.validate(body, config.vault.max_size_bytes)
    except storage.InvalidVault as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(err)) from err

    # Compare-and-write in one piece: between reading the current ETag and
    # replacing the file, nobody else may slip in.
    async with _write_section():
        current = storage.read(vault_id)
        current_etag = storage.compute_etag(current) if current is not None else ""
        if expected.strip('"') != current_etag:
            raise HTTPException(
                status_code=status.HTTP_412_PRECONDITION_FAILED,
                detail="the vault was changed elsewhere in the meantime",
            )
        etag, size = storage.write(vault_id, body)
        generation = None
        try:
            vault.etag = etag
            vault.size_bytes = size
            # Every save is kept. Nothing here ever deletes on its own.
            generation = history.keep(db, vault, body, user)
            # The write counts as activity: the lock must not expire while
            # someone is demonstrably working.
            lock.expires_at = utcnow() + dt.timedelta(seconds=config.vault.lock_ttl_seconds)
            _audit(db, user, "vault_written", vault.name, f"{size} bytes")
        except BaseException:
            _undo_write(db, vault_id, current, generation.seq if generation else None)
            raise
        # Inside the mutex: the next writer must see file and rows agree.
        _commit_or_undo(db, vault_id, current, generation.seq)
    # After the response, never before: a backup script may take its time, and
    # the person saving should not wait for it.
    background.add_task(hooks.run_all, vault_id, vault.name, generation.seq, user.name)
    return {"etag": etag, "size_bytes": size}


@router.post("/{vault_id}/upload", dependencies=[Depends(deps.require_csrf_header)])
async def upload_content(
    vault_id: str,
    request: Request,
    background: BackgroundTasks,
    admin: User = Depends(deps.require_admin),
    db: DbSession = Depends(deps.get_db),
    config: Config = Depends(deps.get_config),
) -> dict:
    """Puts an existing vault file into a slot.

    The way in for a vault that already exists as a file - migrating a local
    one to the server, or putting a copy back after the server lost its own.

    Deliberately not the same door as `write_content`:

      no If-Match   the file being uploaded has no idea what stands here, and
                    the point is that it replaces whatever does
      no lock       nobody is holding one; that is checked instead
      admin only    it overwrites without seeing what it overwrites, which is
                    a caretaker's job, not a writer's

    What it does keep is everything that makes an overwrite recoverable: the
    content is checked for being a vault at all, the previous state becomes a
    generation like any other write, and the backup scripts run afterwards.
    """
    vault = _get_vault(db, vault_id)

    # Somebody has the vault open in a browser. Their next save would be
    # written against an ETag that this upload just invalidated - they would
    # get a conflict they did nothing to cause.
    lock = vaults.active_lock(db, vault_id)
    if lock is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"{vaults.holder_name(db, lock)} is editing this vault",
        )

    body_bytes = await _read_body_limited(request, config.vault.max_size_bytes)
    body = body_bytes.decode("utf-8", errors="replace")
    try:
        storage.validate(body, config.vault.max_size_bytes)
    except storage.InvalidVault as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(err)) from err

    replaced = storage.exists(vault_id)
    async with _write_section():
        previous = storage.read(vault_id)
        etag, size = storage.write(vault_id, body)
        generation = None
        try:
            vault.etag = etag
            vault.size_bytes = size
            generation = history.keep(db, vault, body, admin, note="uploaded")
            _audit(db, admin, "vault_uploaded", vault.name,
                   f"{size} bytes" + (" (replaced)" if replaced else ""))
        except BaseException:
            _undo_write(db, vault_id, previous, generation.seq if generation else None)
            raise
        _commit_or_undo(db, vault_id, previous, generation.seq)
    background.add_task(hooks.run_all, vault_id, vault.name, generation.seq, admin.name)
    return {"etag": etag, "size_bytes": size, "generation": generation.seq, "replaced": replaced}


# --------------------------------------------------------------------- locks


@router.get("/{vault_id}/lock")
def read_lock(
    vault_id: str,
    user: User = Depends(deps.require_full_user),
    db: DbSession = Depends(deps.get_db),
) -> dict:
    _get_vault(db, vault_id)
    _require_permission(db, user, vault_id, vaults.READ)
    lock = vaults.active_lock(db, vault_id)
    return {
        "locked_by": vaults.holder_name(db, lock) if lock else None,
        "locked_until": lock.expires_at.isoformat() if lock else None,
        "mine": bool(lock and lock.user_id == user.id),
    }


@router.post("/{vault_id}/lock", dependencies=[Depends(deps.require_csrf_header)])
def acquire_lock(
    vault_id: str,
    user: User = Depends(deps.require_full_user),
    db: DbSession = Depends(deps.get_db),
    config: Config = Depends(deps.get_config),
) -> dict:
    _get_vault(db, vault_id)
    _require_permission(db, user, vault_id, vaults.READWRITE)
    lock, held_by_other = vaults.acquire(db, config, vault_id, user)
    if lock is not None:
        # Two processes may both have seen "no lock" and both insert one; the
        # primary key lets only one through. The other gets the ordinary
        # answer instead of a 500.
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            lock, held_by_other = None, vaults.active_lock(db, vault_id)
    if lock is None:
        # Not an error to shout about: the caller opens the vault read-only and
        # says who is editing.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"in use by {vaults.holder_name(db, held_by_other)}",
        )
    return {"token": lock.token, "expires_at": lock.expires_at.isoformat()}


@router.put("/{vault_id}/lock", dependencies=[Depends(deps.require_csrf_header)])
def renew_lock(
    vault_id: str,
    request: Request,
    user: User = Depends(deps.require_full_user),
    db: DbSession = Depends(deps.get_db),
    config: Config = Depends(deps.get_config),
) -> dict:
    _get_vault(db, vault_id)
    _require_permission(db, user, vault_id, vaults.READWRITE)
    lock = vaults.renew(db, config, vault_id, request.headers.get(LOCK_HEADER, ""))
    if lock is None:
        # This is how the previous holder learns that the lock was broken.
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="the lock is gone")
    return {"token": lock.token, "expires_at": lock.expires_at.isoformat()}


@router.delete("/{vault_id}/lock", dependencies=[Depends(deps.require_csrf_header)])
def release_lock(
    vault_id: str,
    request: Request,
    force: bool = False,
    user: User = Depends(deps.require_full_user),
    db: DbSession = Depends(deps.get_db),
) -> dict:
    _get_vault(db, vault_id)
    if force:
        # Breaking someone else's lock is for administrators, and it is logged.
        if not user.is_admin:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="administrators only")
        broken = vaults.break_lock(db, vault_id)
        if broken:
            _audit(db, user, "vault_lock_broken", vault_id)
        return {"released": broken}
    _require_permission(db, user, vault_id, vaults.READWRITE)
    return {"released": vaults.release(db, vault_id, request.headers.get(LOCK_HEADER, ""))}


@router.post("/{vault_id}/lock/release-beacon")
async def release_lock_beacon(
    vault_id: str,
    request: Request,
    token: str | None = None,
    db: DbSession = Depends(deps.get_db),
) -> dict:
    """Releasing the lock when the tab goes away.

    navigator.sendBeacon can only send a plain POST - no custom headers, so
    neither the CSRF header nor the regular release endpoint are reachable from
    there. That is acceptable here because the token itself is the proof: only
    whoever holds the lock knows it, and all this does is give it up early.
    Without this the next person would have to wait out the lifetime.

    The token comes in the body, so it does not end up in access logs. The
    query parameter is still read for pages loaded before this change.
    """
    body = (await request.body())[:256].decode("utf-8", errors="replace").strip()
    return {"released": vaults.release(db, vault_id, body or token or "")}


# ------------------------------------------------------------------- history


@router.get("/{vault_id}/history")
def list_history(
    vault_id: str,
    user: User = Depends(deps.require_full_user),
    db: DbSession = Depends(deps.get_db),
    config: Config = Depends(deps.get_config),
) -> dict:
    _get_vault(db, vault_id)
    _require_permission(db, user, vault_id, vaults.READ)
    total = history.total_bytes(db, vault_id)
    return {
        "generations": [history.to_json(db, g) for g in history.listing(db, vault_id)],
        "total_bytes": total,
        # Not a limit - a mark. What goes is decided by a person.
        "warn": total >= config.vault.history_warn_bytes,
        "warn_bytes": config.vault.history_warn_bytes,
    }


@router.get("/{vault_id}/history/{seq}/content")
def read_generation(
    vault_id: str,
    seq: int,
    user: User = Depends(deps.require_full_user),
    db: DbSession = Depends(deps.get_db),
):
    """Hands out an old state - encrypted, like everything here.

    Read permission is enough: it is the same vault, and without the master
    password it is a block of noise either way.
    """
    _get_vault(db, vault_id)
    _require_permission(db, user, vault_id, vaults.READ)
    text = storage.read_generation(vault_id, seq)
    if text is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown generation")
    return PlainTextResponse(
        text,
        media_type="application/x-ndjson",
        headers={"Content-Disposition": f'attachment; filename="vault-{seq:06d}.ndjson"'},
    )


@router.post("/{vault_id}/history/{seq}/restore",
             dependencies=[Depends(deps.require_csrf_header)])
async def restore_generation(
    vault_id: str,
    seq: int,
    request: Request,
    background: BackgroundTasks,
    user: User = Depends(deps.require_full_user),
    db: DbSession = Depends(deps.get_db),
    config: Config = Depends(deps.get_config),
) -> dict:
    """Puts an old state back - as a new generation.

    Not a rewind: the history stays gapless and the restore itself can be
    undone. Write permission is enough, because whoever may write could produce
    the same result by hand - restoring only makes it possible at all.

    The lock is required, unlike If-Match: replacing the content is the point
    here, but nobody may be editing while it happens.
    """
    vault = _get_vault(db, vault_id)
    _require_permission(db, user, vault_id, vaults.READWRITE)

    lock = vaults.active_lock(db, vault_id)
    if lock is None or not secrets.compare_digest(lock.token, request.headers.get(LOCK_HEADER) or ""):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="no valid lock - acquire one before restoring",
        )

    text = storage.read_generation(vault_id, seq)
    if text is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown generation")

    async with _write_section():
        previous = storage.read(vault_id)
        etag, size = storage.write(vault_id, text)
        generation = None
        try:
            vault.etag = etag
            vault.size_bytes = size
            generation = history.keep(db, vault, text, user, note=f"restored from #{seq}")
            _audit(db, user, "vault_restored", vault.name, f"#{seq} -> #{generation.seq}")
        except BaseException:
            _undo_write(db, vault_id, previous, generation.seq if generation else None)
            raise
        _commit_or_undo(db, vault_id, previous, generation.seq)
    # A restore changes the file like any other write, so the scripts run too.
    background.add_task(hooks.run_all, vault_id, vault.name, generation.seq, user.name)
    return {"etag": etag, "size_bytes": size, "generation": generation.seq}


@router.delete("/{vault_id}/history/{seq}", dependencies=[Depends(deps.require_csrf_header)])
def delete_generation(
    vault_id: str,
    seq: int,
    admin: User = Depends(deps.require_admin),
    db: DbSession = Depends(deps.get_db),
) -> dict:
    """Deleting is for administrators - it is the one step that cannot be undone."""
    vault = _get_vault(db, vault_id)
    if not history.drop(db, vault_id, seq):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="unknown generation")
    _audit(db, admin, "vault_generation_deleted", vault.name, f"#{seq}")
    return {"ok": True}


@router.delete("/{vault_id}/history", dependencies=[Depends(deps.require_csrf_header)])
def delete_history(
    vault_id: str,
    before: int | None = None,
    admin: User = Depends(deps.require_admin),
    db: DbSession = Depends(deps.get_db),
) -> dict:
    """Everything, or everything below a sequence number. The current file stays."""
    vault = _get_vault(db, vault_id)
    removed = history.drop_many(db, vault_id, before_seq=before)
    _audit(db, admin, "vault_history_deleted", vault.name,
           f"{removed} generation(s)" + (f" before #{before}" if before else ""))
    return {"removed": removed}
