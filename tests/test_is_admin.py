"""Unit tests for the fail-closed admin check.

discord.py is stubbed so these run without installing it or connecting
to Discord; only the pure ``member_is_admin`` logic is exercised.
Run: python3 -m unittest discover -s tests -v
"""
import sys
import types
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bot"))  # flat imports used by discord_bot.py


def _install_discord_stub():
    if "discord" in sys.modules:
        return
    class _StubModule(types.ModuleType):
        def __getattr__(self, name):  # e.g. discord.Interaction annotations
            return object

    discord = _StubModule("discord")
    app_commands = types.ModuleType("discord.app_commands")
    ext = types.ModuleType("discord.ext")
    commands = types.ModuleType("discord.ext.commands")
    tasks = types.ModuleType("discord.ext.tasks")

    def _decorator_factory(*args, **kwargs):
        return lambda fn: fn

    app_commands.command = _decorator_factory
    app_commands.describe = _decorator_factory

    class _Loop:
        def __init__(self, fn):
            self.fn = fn

        def before_loop(self, fn):
            return fn

    tasks.loop = lambda *a, **k: (lambda fn: _Loop(fn))
    commands.Bot = object
    commands.Cog = object
    discord.app_commands = app_commands
    discord.ext = ext
    ext.commands = commands
    ext.tasks = tasks
    sys.modules.update({
        "discord": discord,
        "discord.app_commands": app_commands,
        "discord.ext": ext,
        "discord.ext.commands": commands,
        "discord.ext.tasks": tasks,
    })


_install_discord_stub()

import importlib.util

_spec = importlib.util.spec_from_file_location(
    "discord_bot_under_test", ROOT / "bot" / "discord_bot.py"
)
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
member_is_admin = _mod.member_is_admin


def member(user_id=1, guild_id=100, administrator=False, role_ids=()):
    return SimpleNamespace(
        id=user_id,
        guild=SimpleNamespace(id=guild_id),
        guild_permissions=SimpleNamespace(administrator=administrator),
        roles=[SimpleNamespace(id=r) for r in role_ids],
    )


class MemberIsAdminTests(unittest.TestCase):
    def test_no_admin_role_configured_denies_regular_user(self):
        # The original Critical: this used to return True for everyone.
        self.assertFalse(member_is_admin(member(), admin_role_id=None, guild_id=100))

    def test_guild_administrator_allowed_without_role(self):
        self.assertTrue(
            member_is_admin(member(administrator=True), admin_role_id=None, guild_id=100)
        )

    def test_configured_role_allowed_others_denied(self):
        self.assertTrue(member_is_admin(member(role_ids=[42]), admin_role_id=42, guild_id=100))
        self.assertFalse(member_is_admin(member(role_ids=[7]), admin_role_id=42, guild_id=100))

    def test_admin_user_allowlist(self):
        self.assertTrue(
            member_is_admin(member(user_id=9), admin_user_ids={9}, guild_id=100)
        )
        self.assertFalse(
            member_is_admin(member(user_id=8), admin_user_ids={9}, guild_id=100)
        )

    def test_dm_user_denied(self):
        dm_user = SimpleNamespace(id=1)  # discord.User: no guild/permissions/roles
        self.assertFalse(member_is_admin(dm_user, admin_user_ids={1}, guild_id=100))
        self.assertFalse(member_is_admin(None, guild_id=100))

    def test_wrong_guild_denied_even_for_administrator(self):
        self.assertFalse(
            member_is_admin(
                member(guild_id=999, administrator=True), guild_id=100
            )
        )


if __name__ == "__main__":
    unittest.main()
