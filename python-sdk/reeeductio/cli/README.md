# reeeductio-admin CLI

Command-line tool for administering [reeeductio](https://github.com/cvwright/reeeductio) spaces.

## Installation

```bash
pip install reeeductio-client
```

The `reeeductio-admin` command is installed automatically.

## Global Options

```
reeeductio-admin [OPTIONS] COMMAND [ARGS]...

Options:
  -u, --base-url TEXT        Base URL of the reeeductio server  [default: http://localhost:8000]
  -o, --output [text|json]   Output format  [default: text]
  --version                  Show version and exit.
  --help                     Show this message and exit.
```

## Commands

### `key` — Key generation and management

#### `key generate`
Generate a new Ed25519 keypair and print the derived identifiers.

```bash
reeeductio-admin key generate [--output-format text|json]
```

#### `key info`
Show the type of a typed identifier.

```bash
reeeductio-admin key info <IDENTIFIER>
```

`IDENTIFIER` is a 44-character typed identifier (User, Space, Tool, Message, or Blob).

---

### `space` — Space management

#### `space generate`
Generate new space credentials locally (keypair + symmetric root) without creating anything on the server.

```bash
reeeductio-admin space generate [--output-format text|json]
```

#### `space create`
Create a new space on the server.

```bash
reeeductio-admin space create \
  --private-key <HEX> \
  [--symmetric-root <HEX>] \
  [--output-format text|json]
```

Options:
- `-k / --private-key` (required) — Ed25519 private key for the new space owner (64 hex chars)
- `-s / --symmetric-root` — Symmetric root key (64 hex chars); generated randomly if omitted

#### `space info`
Derive the Space ID, User ID, and Tool ID from a private key.

```bash
reeeductio-admin space info --private-key <HEX>
```

---

### `auth` — Authentication

#### `auth test`
Verify that an admin keypair can authenticate to the server.

```bash
reeeductio-admin auth test --private-key <HEX>
```

---

### `user` — User management

All `user` subcommands require the space owner's private key (`-k`) and the space's symmetric root (`-s`).

#### `user add`
Authorize a user to access the space.

```bash
reeeductio-admin user add <USER_ID> \
  --space-key <HEX> \
  --symmetric-root <HEX>
```

`USER_ID` is a 44-character identifier starting with `U`.

#### `user remove`
Revoke a user's access to the space. The user is disabled (`"enabled": false`), not deleted, so only someone with `modify` rights can re-enable it; an invitation can't re-create it. `--purge` also deletes the user's rights and role grants, after disabling it.

```bash
reeeductio-admin user remove <USER_ID> \
  --space-key <HEX> \
  --symmetric-root <HEX> \
  [--purge]
```

#### `user list`
List all currently authorized (enabled) users in the space.

```bash
reeeductio-admin user list \
  --space-key <HEX> \
  --symmetric-root <HEX> \
  [--output-format text|json]
```

#### `user grant`
Grant a specific capability to a user.

```bash
reeeductio-admin user grant <USER_ID> \
  --space-key <HEX> \
  --symmetric-root <HEX> \
  --cap-id <CAP_ID> \
  --op read|create|modify|delete|write \
  --path <RESOURCE_PATH> \
  [--must-be-owner]
```

`--must-be-owner` adds `"must_be_owner": true` to the capability. Non-create operations are then allowed only on resources the holder owns: the state entry's sender, the data entry's signer, or the blob's uploader. Create is always allowed. Topics don't track ownership, so the server denies non-create operations on topics under this flag. Without the flag, the capability applies to every matching resource. The flag works the same way on `tool grant` and `role grant`.

```bash
# Members can modify only the documents they wrote
reeeductio-admin role grant member \
  --cap-id edit-own-docs \
  --op modify \
  --path "data/docs/{any}" \
  --must-be-owner
```

#### `user assign-role`
Assign a named role to a user.

```bash
reeeductio-admin user assign-role <USER_ID> \
  --space-key <HEX> \
  --symmetric-root <HEX> \
  --role <ROLE_NAME>
```

---

### `tool` — Tool management

All `tool` subcommands require the space owner's private key (`-k`) and the space's symmetric root (`-s`).

#### `tool add`
Authorize a tool to access the space.

```bash
reeeductio-admin tool add <TOOL_ID> \
  --space-key <HEX> \
  --symmetric-root <HEX>
```

`TOOL_ID` is a 44-character identifier starting with `T`.

#### `tool remove`
Revoke a tool's access to the space. The tool is disabled (`"enabled": false`), not deleted, so only someone with `modify` rights can re-enable it; an invitation can't re-create it. `--purge` also deletes the tool's rights, after disabling it.

```bash
reeeductio-admin tool remove <TOOL_ID> \
  --space-key <HEX> \
  --symmetric-root <HEX> \
  [--purge]
```

#### `tool list`
List all currently authorized (enabled) tools in the space.

```bash
reeeductio-admin tool list \
  --space-key <HEX> \
  --symmetric-root <HEX> \
  [--output-format text|json]
```

#### `tool grant`
Grant a specific capability to a tool.

```bash
reeeductio-admin tool grant <TOOL_ID> \
  --space-key <HEX> \
  --symmetric-root <HEX> \
  --cap-id <CAP_ID> \
  --op read|create|modify|delete|write \
  --path <RESOURCE_PATH> \
  [--must-be-owner]
```

---

### `role` — Role management

#### `role create`
Create a named role in the space.

```bash
reeeductio-admin role create <ROLE_NAME> \
  --space-key <HEX> \
  --symmetric-root <HEX> \
  [--description <TEXT>]
```

#### `role grant`
Grant a capability to a role (all users/tools assigned that role inherit it).

```bash
reeeductio-admin role grant <ROLE_NAME> \
  --space-key <HEX> \
  --symmetric-root <HEX> \
  --cap-id <CAP_ID> \
  --op read|create|modify|delete|write \
  --path <RESOURCE_PATH> \
  [--must-be-owner]
```

---

### `opaque` — Password authentication

#### `opaque enable`
Enable OPAQUE password-based authentication for the space. Must be run once before users can register passwords. It is idempotent: re-running it adds anything missing, such as the capability that lets users change their own password.

```bash
reeeductio-admin opaque enable \
  --space-key <HEX> \
  --symmetric-root <HEX>
```

#### `opaque register`
Register OPAQUE credentials (username + password) for a user so they can recover their keypair by logging in.

```bash
reeeductio-admin opaque register \
  --space-key <HEX> \
  --symmetric-root <HEX> \
  --username <USERNAME> \
  [--password <PASSWORD>]
```

If `--password` is omitted, the password is prompted interactively (with confirmation).

#### `opaque change-password`
Change the password for an OPAQUE username. Logs in with the current password to recover the stored credentials, then re-registers the username with the new password, keeping the same keys. Only the user who registered the username can change it.

```bash
reeeductio-admin opaque change-password \
  --space-key <HEX> \
  --symmetric-root <HEX> \
  --username <USERNAME> \
  [--old-password <PASSWORD>] \
  [--new-password <PASSWORD>]
```

If either password is omitted, it is prompted interactively (the new one with confirmation).

Spaces set up before password changes were supported need `opaque enable` re-run once, which adds the owner-only MODIFY capability to the `opaque-user` role.

---

### `blob` — Blob management (admin)

#### `blob delete`
Delete a blob from server storage.

```bash
reeeductio-admin blob delete <BLOB_ID> --private-key <HEX>
```

`BLOB_ID` is a 44-character identifier starting with `B`.

---

## Common Patterns

### Bootstrap a new space

```bash
# 1. Generate credentials for the space owner
reeeductio-admin space generate --output-format json > owner-creds.json

OWNER_KEY=$(jq -r .private_key_hex owner-creds.json)
SYM_ROOT=$(jq -r .symmetric_root_hex owner-creds.json)

# 2. Create the space on the server
reeeductio-admin space create --private-key $OWNER_KEY

# 3. Enable OPAQUE password login
reeeductio-admin opaque enable --space-key $OWNER_KEY --symmetric-root $SYM_ROOT

# 4. Add a user
reeeductio-admin user add <USER_ID> --space-key $OWNER_KEY --symmetric-root $SYM_ROOT
```

### Point to a non-default server

```bash
reeeductio-admin --base-url https://my-server.example.com space info --private-key <HEX>
```

### Get machine-readable output

Most commands support `--output-format json` (or the global `-o json` flag where applicable):

```bash
reeeductio-admin key generate --output-format json
reeeductio-admin user list --space-key <HEX> --symmetric-root <HEX> --output-format json
```
