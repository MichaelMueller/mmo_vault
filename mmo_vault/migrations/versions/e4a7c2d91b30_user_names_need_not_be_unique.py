"""user names need not be unique

The display name comes from the provider and is rewritten at every sign-in.
Two people called Max Müller are an ordinary case; with UNIQUE the second one
could not sign in at all, and whoever took a name first received the shares
meant for it. Shares and group memberships now refer to the account id.

On SQLite this also restores AUTOINCREMENT on `user` and `group`. Revision
8b50a162c06d added it so that ids are never handed out twice; the rebuilds in
a1c0de5e2100 dropped it again without anyone noticing.

Revision ID: e4a7c2d91b30
Revises: c3f18a740b62
"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "e4a7c2d91b30"
down_revision: Union[str, None] = "c3f18a740b62"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# The initial schema declared the constraint without a name. SQLite keeps it
# nameless; the naming convention lets batch mode find it anyway.
NAMING = {"uq": "uq_%(table_name)s_%(column_0_name)s"}


def _name_constraints(bind) -> list[str]:
    inspector = sa.inspect(bind)
    return [
        uc["name"] for uc in inspector.get_unique_constraints("user")
        if uc.get("column_names") == ["name"] and uc.get("name")
    ]


def _sequence(bind) -> int | None:
    row = bind.execute(sa.text("SELECT seq FROM sqlite_sequence WHERE name = 'user'")).first()
    return row[0] if row else None


def _restore_sequence(bind, seq: int | None) -> None:
    if seq is None:
        return
    bind.execute(sa.text("UPDATE sqlite_sequence SET seq = MAX(seq, :seq) WHERE name = 'user'"), {"seq": seq})
    if not bind.execute(sa.text("SELECT 1 FROM sqlite_sequence WHERE name = 'user'")).first():
        bind.execute(sa.text("INSERT INTO sqlite_sequence (name, seq) VALUES ('user', :seq)"), {"seq": seq})


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        # The rebuild would reseed the id counter from the highest id copied
        # over - the ids of accounts deleted at the top would come back.
        seq = _sequence(bind)
        # sqlite_autoincrement has to be restated: a rebuild without it would
        # drop AUTOINCREMENT, and account ids could come back (see 8b50a162c06d).
        with op.batch_alter_table("user", naming_convention=NAMING, recreate="always",
                                  table_kwargs={"sqlite_autoincrement": True}) as batch:
            batch.drop_constraint("uq_user_name", type_="unique")
        _restore_sequence(bind, seq)
        with op.batch_alter_table("group", recreate="always",
                                  table_kwargs={"sqlite_autoincrement": True}):
            pass
    else:
        for name in _name_constraints(bind):
            op.drop_constraint(name, "user", type_="unique")


def downgrade() -> None:
    # Only possible while the names happen to be unique; otherwise this fails
    # loudly, which is the right outcome.
    with op.batch_alter_table("user", naming_convention=NAMING, recreate="always",
                              table_kwargs={"sqlite_autoincrement": True}) as batch:
        batch.create_unique_constraint("uq_user_name", ["name"])
