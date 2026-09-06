"""Sessions last a working day

setup() writes every setting, defaults included. An installation from before
therefore still carries 12 hours and 30 idle minutes in its database and would
notice nothing of the new defaults.

Only what still holds the old default is raised. Whoever chose something
deliberately keeps it.

Revision ID: c3f18a740b62
Revises: b2d41f7c9a05
"""

from typing import Sequence, Union

from alembic import op

revision: str = "c3f18a740b62"
down_revision: Union[str, None] = "b2d41f7c9a05"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("UPDATE setting SET value = '24' WHERE key = 'auth.session_hours' AND value = '12'")
    op.execute(
        "UPDATE setting SET value = '480' "
        "WHERE key = 'auth.session_idle_minutes' AND value = '30'"
    )


def downgrade() -> None:
    op.execute("UPDATE setting SET value = '12' WHERE key = 'auth.session_hours' AND value = '24'")
    op.execute(
        "UPDATE setting SET value = '30' "
        "WHERE key = 'auth.session_idle_minutes' AND value = '480'"
    )
