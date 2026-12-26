"""User management commands."""

import json
from datetime import datetime, timezone

import click

from ...authz import registration_enabled
from ...client import Space
from ...crypto import get_identifier_type
from ..utils import echo_verbose, get_credential, handle_errors, parse_private_key


@click.group()
def user():
    """Manage users in a space."""
    pass


@user.command("add")
@click.argument("user_id")
@click.option(
    "--space-key",
    "-k",
    default=None,
    help="Space owner's private key in hex format",
)
@click.option(
    "--symmetric-root",
    "-s",
    default=None,
    help="Space's symmetric root key in hex format",
)
@click.pass_context
@handle_errors
def add_user(ctx, user_id: str, space_key: str, symmetric_root: str):
    """Add a user to the space's authorization.

    USER_ID: The user's 44-character identifier (starting with 'U')
    """
    base_url = ctx.obj["base_url"]

    # Validate user_id format
    if len(user_id) != 44:
        raise click.BadParameter(f"User ID must be 44 characters, got {len(user_id)}")
    try:
        id_type = get_identifier_type(user_id)
        if id_type != "USER":
            raise click.BadParameter(f"Expected USER identifier, got {id_type}")
    except ValueError as e:
        raise click.BadParameter(str(e))

    space_key = get_credential(ctx, space_key, "private_key", "'--space-key' / '-k'")
    symmetric_root = get_credential(ctx, symmetric_root, "symmetric_root", "'--symmetric-root' / '-s'")
    keypair = parse_private_key(space_key)
    sym_root = _parse_symmetric_root(symmetric_root)
    space_id = keypair.to_space_id()
    echo_verbose(ctx, f"Space ID: {space_id}")
    admin_user_id = keypair.to_user_id()

    # Create member data
    member_data = json.dumps({
        "public_key": user_id,
        "added_at": int(datetime.now(timezone.utc).timestamp() * 1000),
        "added_by": admin_user_id,
        "enabled": True,
    })

    with Space(
        space_id=space_id,
        member_id=keypair.to_user_id(),
        private_key=keypair.private_key,
        symmetric_root=sym_root,
        base_url=base_url,
    ) as space:
        space.set_plaintext_state(f"auth/users/{user_id}", member_data)

    click.echo(f"User added: {user_id}")
    click.echo(f"Space: {space_id}")


@user.command("remove")
@click.argument("user_id")
@click.option(
    "--space-key",
    "-k",
    default=None,
    help="Space owner's private key in hex format",
)
@click.option(
    "--symmetric-root",
    "-s",
    default=None,
    help="Space's symmetric root key in hex format",
)
@click.option(
    "--purge",
    is_flag=True,
    default=False,
    help="Also delete the user's rights and role grants (after disabling them)",
)
@click.pass_context
@handle_errors
def remove_user(ctx, user_id: str, space_key: str, symmetric_root: str, purge: bool):
    """Remove a user from the space's authorization.

    The user is disabled ("enabled": false), not deleted, so they can't be
    re-created by anyone with only create rights (e.g. an invitation).

    USER_ID: The user's 44-character identifier (starting with 'U')
    """
    base_url = ctx.obj["base_url"]

    # Validate user_id format
    if len(user_id) != 44:
        raise click.BadParameter(f"User ID must be 44 characters, got {len(user_id)}")

    space_key = get_credential(ctx, space_key, "private_key", "'--space-key' / '-k'")
    symmetric_root = get_credential(ctx, symmetric_root, "symmetric_root", "'--symmetric-root' / '-s'")
    keypair = parse_private_key(space_key)
    sym_root = _parse_symmetric_root(symmetric_root)
    space_id = keypair.to_space_id()
    echo_verbose(ctx, f"Space ID: {space_id}")

    with Space(
        space_id=space_id,
        member_id=keypair.to_user_id(),
        private_key=keypair.private_key,
        symmetric_root=sym_root,
        base_url=base_url,
    ) as space:
        space.remove_user(user_id, purge=purge)

    click.echo(f"User removed: {user_id}")
    click.echo(f"Space: {space_id}")


@user.command("list")
@click.option(
    "--space-key",
    "-k",
    default=None,
    help="Space owner's private key in hex format",
)
@click.option(
    "--symmetric-root",
    "-s",
    default=None,
    help="Space's symmetric root key in hex format",
)
@click.option(
    "--output-format",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format",
)
@click.pass_context
@handle_errors
def list_users(ctx, space_key: str, symmetric_root: str, output_format: str):
    """List users in the space (via state history)."""
    base_url = ctx.obj["base_url"]

    space_key = get_credential(ctx, space_key, "private_key", "'--space-key' / '-k'")
    symmetric_root = get_credential(ctx, symmetric_root, "symmetric_root", "'--symmetric-root' / '-s'")
    keypair = parse_private_key(space_key)
    sym_root = _parse_symmetric_root(symmetric_root)
    space_id = keypair.to_space_id()
    echo_verbose(ctx, f"Space ID: {space_id}")

    with Space(
        space_id=space_id,
        member_id=keypair.to_user_id(),
        private_key=keypair.private_key,
        symmetric_root=sym_root,
        base_url=base_url,
    ) as space:
        # Get state history and filter for auth/users/ paths
        history = space.get_state_history()
        users = {}
        for msg in history:
            if msg.type.startswith("auth/users/"):
                user_id = msg.type.replace("auth/users/", "")
                # Track the latest state for each user
                if registration_enabled(msg):
                    users[user_id] = msg.data
                else:
                    # Disabled, or deleted (empty data): not a member
                    users.pop(user_id, None)

    if output_format == "json":
        click.echo(json.dumps({"users": list(users.keys())}, indent=2))
    else:
        if users:
            click.echo(f"Users in space {space_id}:")
            for uid in users:
                click.echo(f"  {uid}")
        else:
            click.echo(f"No users found in space {space_id}")


@user.command("grant")
@click.argument("user_id")
@click.option(
    "--space-key",
    "-k",
    default=None,
    help="Space owner's private key in hex format",
)
@click.option(
    "--symmetric-root",
    "-s",
    default=None,
    help="Space's symmetric root key in hex format",
)
@click.option(
    "--cap-id",
    "-c",
    required=True,
    help="Capability ID",
)
@click.option(
    "--op",
    required=True,
    type=click.Choice(["read", "create", "modify", "delete", "write"]),
    help="Operation to grant",
)
@click.option(
    "--path",
    required=True,
    help="Resource path for the capability",
)
@click.option(
    "--must-be-owner",
    is_flag=True,
    default=False,
    help=(
        "Restrict non-create operations to resources the holder owns "
        "(state entry sender, data entry signer, or blob uploader). "
        "Create is always allowed. Not supported for topics."
    ),
)
@click.pass_context
@handle_errors
def grant_user(ctx, user_id: str, space_key: str, symmetric_root: str, cap_id: str, op: str, path: str, must_be_owner: bool):
    """Grant a capability to a user.

    USER_ID: The user's 44-character identifier (starting with 'U')
    """
    base_url = ctx.obj["base_url"]

    if len(user_id) != 44:
        raise click.BadParameter(f"User ID must be 44 characters, got {len(user_id)}")
    try:
        id_type = get_identifier_type(user_id)
        if id_type != "USER":
            raise click.BadParameter(f"Expected USER identifier, got {id_type}")
    except ValueError as e:
        raise click.BadParameter(str(e))

    space_key = get_credential(ctx, space_key, "private_key", "'--space-key' / '-k'")
    symmetric_root = get_credential(ctx, symmetric_root, "symmetric_root", "'--symmetric-root' / '-s'")
    keypair = parse_private_key(space_key)
    sym_root = _parse_symmetric_root(symmetric_root)
    space_id = keypair.to_space_id()
    echo_verbose(ctx, f"Space ID: {space_id}")

    capability = {"op": op, "path": path}
    if must_be_owner:
        capability["must_be_owner"] = True

    with Space(
        space_id=space_id,
        member_id=keypair.to_user_id(),
        private_key=keypair.private_key,
        symmetric_root=sym_root,
        base_url=base_url,
    ) as space:
        space.grant_capability_to_user(user_id, cap_id, capability)

    click.echo(f"Capability granted to user {user_id}: {op} on {path}{' (owner only)' if must_be_owner else ''}")
    click.echo(f"Space: {space_id}")


@user.command("assign-role")
@click.argument("user_id")
@click.option(
    "--space-key",
    "-k",
    default=None,
    help="Space owner's private key in hex format",
)
@click.option(
    "--symmetric-root",
    "-s",
    default=None,
    help="Space's symmetric root key in hex format",
)
@click.option(
    "--role",
    "-r",
    required=True,
    help="Name of the role to assign",
)
@click.pass_context
@handle_errors
def assign_role(ctx, user_id: str, space_key: str, symmetric_root: str, role: str):
    """Assign a role to a user.

    USER_ID: The user's 44-character identifier (starting with 'U')
    """
    base_url = ctx.obj["base_url"]

    if len(user_id) != 44:
        raise click.BadParameter(f"User ID must be 44 characters, got {len(user_id)}")
    try:
        id_type = get_identifier_type(user_id)
        if id_type != "USER":
            raise click.BadParameter(f"Expected USER identifier, got {id_type}")
    except ValueError as e:
        raise click.BadParameter(str(e))

    space_key = get_credential(ctx, space_key, "private_key", "'--space-key' / '-k'")
    symmetric_root = get_credential(ctx, symmetric_root, "symmetric_root", "'--symmetric-root' / '-s'")
    keypair = parse_private_key(space_key)
    sym_root = _parse_symmetric_root(symmetric_root)
    space_id = keypair.to_space_id()
    echo_verbose(ctx, f"Space ID: {space_id}")

    with Space(
        space_id=space_id,
        member_id=keypair.to_user_id(),
        private_key=keypair.private_key,
        symmetric_root=sym_root,
        base_url=base_url,
    ) as space:
        space.assign_role_to_user(user_id, role)

    click.echo(f"Role '{role}' assigned to user {user_id}")
    click.echo(f"Space: {space_id}")


def _parse_symmetric_root(symmetric_root_hex: str) -> bytes:
    """Parse a hex-encoded symmetric root key."""
    try:
        if len(symmetric_root_hex) != 64:
            raise click.BadParameter(
                f"Symmetric root must be 64 hex characters (32 bytes), got {len(symmetric_root_hex)}"
            )
        return bytes.fromhex(symmetric_root_hex)
    except ValueError as e:
        raise click.BadParameter(f"Invalid hex format for symmetric root: {e}")
