# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build & Run Commands

```bash
cargo build                          # Build the project
cargo run -- --init                  # Initialize database with admin user
cargo run                            # Start server (default: 127.0.0.1:2222)
cargo run -- -c path/to/config.toml  # Use custom config file
cargo run -- --generate-config       # Generate default rustion.toml
cargo test                           # Run all tests
cargo test <test_name>               # Run a single test by name
```

## Architecture Overview

**Rustion** is a Rust SSH bastion/jump host server with RBAC, session recording, and a TUI admin interface. It is **not** a web application — it uses the `russh` crate to implement SSH protocol directly.

### Core Flow

```
main.rs → cli.rs (clap) → Config (TOML) → BastionServer::with_config()
  → russh TCP listener → BastionHandler per connection
    → Auth (password/pubkey) → Application enum dispatch:
       - Admin TUI (ratatui)
       - Target selector (interactive)
       - Direct target connection
       - Password change (forced reset)
       - Limited shell (`user@cmd@bastion`)
```

### Key Modules

- **`server/casbin.rs`** — Custom lightweight Casbin RBAC engine (~550 LOC) using `petgraph` for role hierarchy. `Snapshot` holds the role graphs and the `p` rules, each with its `v3` compiled; `BastionServer` keeps one and swaps it whole on `reload_policies`, which every write to `casbin_rule` must call. Supports time-of-day, IP CIDR, and expiry constraints via `ExtendPolicy`. Rule types: `p` (policy), `g1` (user→role), `g2` (secret→group), `g3` (action→group).
- **`database/`** — sea-orm 2.0 on SQLite, PostgreSQL, and MySQL. Repository pattern with `DatabaseRepository` trait (50+ async methods), backed by a single backend-agnostic `SeaOrmRepository` (`repository.rs`) — sea-orm picks the driver from the connection URL, so there is no per-backend impl. Factory: `create_repository()`.
  - `entity/` — sea-orm entities (one module per table, struct must be named `Model`). Storage shape only.
  - `models/` — domain types with validation and behaviour, plus `From<entity::Model>`/`into_active_model()` conversions. Deliberately separate from entities: `DeriveEntityModel` requires the name `Model`, and the boundary is where backend quirks are absorbed (e.g. `port` is `i32` in storage because sea-orm cannot read `u16` on PostgreSQL, but `u16` on `Target`).
  - `query.rs` — joins, aggregation, and composed display labels. Built through the query builder for dialect portability; string concatenation and `GROUP_CONCAT` are done in Rust because they have no portable SQL spelling.
  - Deletes take what cannot outlive the row in one transaction: a target's or secret's bindings, and every `casbin_rule` naming the row or those bindings (`v0`–`v2` are polymorphic, so no foreign key can). `dependents(id)` counts the same set without deleting, for the confirm dialog; the delete returns what it took, which goes into the audit row. The role graphs skip rules left dangling by older versions.
  - `target_secret.become_method` is a nullable active enum (`BecomeMethod`: `Su = 0`, `Sudo = 1`; `None` is become off, a state of its own, not a default). An old database gets the column from the schema probe — no migration file. `set_become_method(target_id, secret_id, method, updated_by)` writes it, keyed on the pair like `upsert_target_secret` and finding the row whether the binding is active or not; `None` when no row has the pair.
  - Schema is created by `SchemaBuilder::sync()` (feature `schema-sync`), skipped when all tables already exist.
- **`server/bastion_server.rs`** — Implements `russh::server::Server`. Holds config, database service, connection/rate-limit caches (moka), and the `casbin::Snapshot` of role graphs and policies that `enforce` reads.
- **`server/bastion_handler.rs`** — Implements `russh::server::Handler`. Per-connection state machine routing I/O to the active `Application`.
- **`server/app/sftp/`** — SFTP proxy: per-operation actions (`SftpActions`), regex `sftp_path` rules in `ExtendPolicy`, lexical path resolution against the target's home, handle table, audit rows under `EventKind::Sftp`.
- **`command/`** — The command parser vendored from `command_demo`: a command set's JSON config (`Policy::from_json`, unknown fields refused), argument templates (`{{type:DESCRIPTION:mode}}`, hidden `{{{...}}}` text), the `cd` allowlist, and help lines built from the templates (`Template::usage`). Words reach a command only through typed placeholders, which reject shell syntax.
- **`server/app/limited_shell/`** — The limited shell: a reedline prompt on the bastion (`>` to pick a binding, `user@target>` inside one). `commands.rs` merges the granted sets (an alias from two sets runs nowhere), reads a line into a built-in (`help`, `cd`, `pwd`, `rjobs`, `rkill`, `become`, `exit`), an approved command, or approved commands joined by `|`, `&&` or `||` (`df | grep home && uptime`): each command checked as if typed alone — around a `|` only with `pipeout` (feeding) or `pipein` (reading), both `false` by default and neither with `pty`; a `pty` command first only — and run as one `exec` with each command replaced by what its alias means and joined by the operators as typed; the operators alone, outside quotes (a lone `&` is a word the sets refuse); an empty command is refused with its operator named; and words help; no I/O. `run.rs` runs one approved line as one `exec` on a fresh target channel, `cd -- '<pwd>' || exit 125; <line>`, with the first command's `pty`/`stdin`, Ctrl-C (every press sends `INT`; `rkill` is the forceful stop), `command_timeout`, and a line discipline for `stdin` without a pty. The 125 says the working directory could not be entered: the shell checks whether it still exists and, if not, says so (`PWD_GONE`) — moving nothing, so runs keep failing until the user `cd`s out; a `cd` naming an absolute path is asked of the target once more on its own — an absolute path needs no anchor — silently when it goes through, so the user's own escape works. The job table (`server/jobs.rs`) is process-wide, shared by all of a user's sessions. `rjobs` lists that user's running commands, numbered from a counter for the whole process that never hands a number back — so a stale `rkill` can only say "No such job"; `rkill [JOB_ID]` sends `KILL` and closes the channel — the close is what works on sshds that ignore `signal` requests, as OpenSSH before 7.9 does. `rkill` writes no row of its own: the run's `command_ran` row carries its job number and says `stopped by rkill` when a kill ended it, as it says when the time limit did. The row also names a signal the target reported (`"signal":"INT"`) and says when the target refused the exec (`"refused":true`); `run.rs`'s `Ending` maps each `Outcome` to the row's fields, naming `Closed` as the one that sets none. A guard on each run removes its entry when the run ends, however it ends. `ShellInput` routes the client's bytes to the running command or to reedline. Sets are re-read from the snapshot for every line. `become [USER]` is a built-in too: the visit keeps a mode (`Visit::as_user`, with `binding_home` and `saved_pwd`), and in one every line — chains and pipelines included, since `parse` goes through `granted` for each command — runs inside a single become, `cd -- '<pwd>' || exit 125; su USER -c '/bin/sh -c '<line>''` or `… sudo -n -u USER -- /bin/sh -c '<line>'` (`exec_string`/`in_become`, built from `sh_quote` alone), the `cd` outside it so 125 keeps meaning *gone*. `exit` — or Ctrl-D on an empty line — returns to the binding user and the directory left (`unbecome`), and `become <binding user>` does the same; Ctrl-D at the binding prompt leaves the target, and at `>` the shell, as `exit` does there. A command's `become` list names who it runs as — empty or absent means the binding user only, and the binding user is never implicit — and `granted` refuses the rest with `not_as_user` (126: `df: runs as root`). `become USER` for a user no granted command names is `become_not_allowed` (the available users are `Commands::become_users()`, the union over the granted sets), and on a binding without a method it is `become_blocked`; both write a `command_denied` row. The switch probe, `SWITCH` — the entry probe after a bare `cd` to the user's home, run inside the become, so `$HOME`, `$SHELL`, `$LANG` and `$PATH` read as the become user's — *is* the switch: its failure shows the target's words verbatim (`su: user oper does not exist`) or `cannot become USER`, a login shell that is not `sh`, `bash`, `zsh` or `dash` is refused by name (`ls_become_shell_refused`, `EXIT_FAILURE`, the mode not entered), the four variables are logged (`debug!`), and none of it writes a row. The prompt and the `rjobs` label show the current user; the audit label stays the binding's, and `command_ran.command` is the exec string. Entering a target asks one probe on its own channel, `PROBE` in `mod.rs`: `pwd -P; echo "$HOME"; echo "$SHELL"; echo "$LANG"; echo "$PATH"` — all builtins, so nothing is asked of the target beyond its login shell, and only those four variables, never the whole environment. A probe that answers no directory shows the target's stderr when it said any (a profile's `cd` into a directory that is gone, `nologin`), and `ls_connect_failed` when it said nothing. The directory is where the visit starts; `$HOME`, `$SHELL`, `$LANG` and `$PATH` are logged (`debug!`) and kept for diagnostics only; a login shell that is not `sh`, `bash`, `zsh` or `dash` by name is refused (`ls_shell_refused`) before any line runs, with no audit row. Audited under `EventKind::Command`.
- **`server/app/admin/`** — TUI admin interface using ratatui + reedline. CRUD for users, targets, secrets, roles, permissions, and bindings. The bind screen has a third pane, **Options**, beside Secrets: the same rows under one cursor and one scroll, one column per option a binding carries — today `become_method`, each cell `su`, `sudo`, `block` (off) or `-` for a secret not bound. `Space/Enter` on a cell — or `m` in any of the three panes — cycles `block → su → sudo → block` through `set_become_method` and records `Audit::BecomeMethod`; on an unbound row it says to bind first. `←→/hl` switch panes while Options has one column.
- **`server/app/history.rs`** — The DB-backed reedline history: a session preloads the user's rows for its scope into a `DbHistory`, and each accepted line is handed to a drain task that writes it behind the prompt; the sync `History` trait never awaits. `history_size` caps and `0` disables.
- **`server/widgets/`** — Widgets shared by the admin panels and the replay player. `theme.rs` holds the colour themes; widgets take a `&Theme` at render time instead of keeping colours, and `TabBar`, `render_footer`, `popup_block` and the dialogs keep the panels looking the same. `t` cycles the theme in any panel; the admin shell carries the choice from one panel to the next. Help text is written `(key) what it does | (key) …` and drawn as key caps in aligned columns; the inline surfaces — the footer's hint row and the status bar — cut each key list to its primary keys (the aliases after the first, and everything past two keys), because the popup spells out every alias; the footer fills its one hint row (`common::FOOTER_ROWS` rows in all) with as many hints as the width holds, always ending with `?  help`, which opens the panel's help popup with the current mode's full help — except in a text field taking input, where `?` still types; the popup closes on `Esc`, `?` or `q`. Message and confirm dialogs size themselves to their text and word-wrap it.
- **`i18n/`** — Interface languages: `en`, `zh-CN`, `zh-TW`, `ja`, `ru`, `fr`, `es`, `pt-BR`. One `Strings` constant per language, so a missing translation is a compile error; templates use `{name}` placeholders filled by `fill!`. Widgets take the session's `&Strings` at render time like the `Theme`; text a widget keeps (form labels, help) is a `Label`/`Help` fn of `&Strings`, so `L` (cycle the language in any panel) rewords it. Help keys stay as on the keyboard; only what they do is translated. The tests hold every language to the English placeholders and keys.
- **`server/event_log.rs`** — Audit events. `detail` stores an `Audit` as JSON, in no language, and `event_log::render` words it in the reader's language when the log is shown; rows from before are English text and shown as they are. The JSON tags and field names are the stored format: never rename them.
- **`asciinema/`** — Session recording in Asciinema v3 format.

### Key Traits

- **`DatabaseRepository`** (`database/mod.rs`) — Async trait for all DB operations, and the seam `HandlerBackend` hands to the rest of the app. Using a database sea-orm already supports means pointing the `database` URL at it, not a new impl.
- **`HandlerBackend`** (`server/mod.rs`) — Abstraction over server operations (auth, target connections, RBAC enforcement, encryption). Implemented by `BastionServer`.

### Error Handling

Nested enum pattern with `thiserror`. Top-level `Error` in `src/error.rs` wraps module-level errors: `ConfigError`, `DatabaseError`, `ServerError`, `AppError`, `AsciinemaError`. Each module has its own `error.rs`.

### Security

- Passwords: Argon2 hashing
- Stored secrets: AES-256-GCM encryption (key from `secret_key` in config)
- Rate limiting: moka caches for per-IP and per-user attempt tracking

### Dependencies with Custom Forks

Several dependencies use git forks (not crates.io): `russh`, `crossterm`, `reedline`, `inquire`, `ratatui`, `ratatui-textarea`, `tui-tree-widget`. Check `Cargo.toml` for exact sources.

## Configuration

Runtime config is in `rustion.toml` (TOML format). Key settings: listen address, server key path, auth rate limits, connection pooling, database config, session recording. See `src/config/mod.rs` for the `Config` struct.

`theme` picks the TUI theme sessions start with: `default`, `oled-black`,
`oled-white`, `nord` or `gruvbox` (omitted means `default`). `default` keeps the
terminal's own background and text colour; the others paint every cell.

`language` picks the interface language of a session whose client sends no
locale: `en` (the default), `zh-CN`, `zh-TW`, `ja`, `ru`, `fr`, `es` or `pt-BR`.
A client that sends `LC_ALL`, `LC_MESSAGES` or `LANG` (OpenSSH's `SendEnv`)
naming one of these gets it instead; other environment variables are refused.

`policy_reload_interval` (e.g. `"1m"`; `"0s"`, the default, is off) re-reads `casbin_rule`
on a timer. `enforce` answers from an in-memory `casbin::Snapshot` of the role
graphs and the `p` rules, with each `v3` parsed once; the admin TUI reloads it
after every write to `casbin_rule`, so only changes made outside this process
need the timer.

`command_timeout` (e.g. `"10m"`; `"0s"`, the default, is off) bounds how long one
limited-shell command may run; it is then sent `TERM` and its channel closed.

`become` is the limited shell's way to run a line as another user (see the
limited shell above). The binding's method — `target_secret.become_method`, set
in the bind screen's Options pane; `None` blocks become — picks how the line is
wrapped: `Su` runs `su USER -c '/bin/sh -c '<line>''` and `Sudo` runs
`sudo -n -u USER -- /bin/sh -c '<line>'`, in both cases after the `cd` to the
working directory and around the whole line. What the admin has to know, for
the method:

- `su -c` is util-linux and busybox `su` — Linux. BSD `su` has no `-c`; such
  bindings use `sudo`.
- `su USER -c` makes `HOME` and `SHELL` the user's (and `USER`, `LOGNAME`, unless
  the user is uid 0) and keeps every other variable, `PATH` included; the switch
  probe's bare `cd` relies on `HOME`. With `-c` it prints no PAM text, so the
  probe's stdout is the path alone. `sudo` with its default `env_reset` resets
  `PATH` to `secure_path`: a binary on the binding user's `PATH` but not on the
  user's own runs under `su` and is not found under `sudo`.
- `sudo` needs sudoers to grant the binding user a *shell* as the become user
  (`deploy ALL=(oper) ALL`): every line is wrapped in `/bin/sh -c`, so a rule
  naming only `/usr/bin/df` does not match. `Defaults requiretty` refuses a run
  without a pty.
- Neither program's password prompt is ever answered — `sudo` runs with `-n` —
  so a binding that would ask fails instead or, with a pty, waits for Ctrl-C.
- The account needs a home it can enter (the mode's `cd` checks are anchored
  there) and a shell that runs commands — and the *binding* user must be able
  to enter that home as well, since the `cd` before every line runs as the
  binding user, outside the become: `root` can; `deploy` becoming `oper` with a
  private `/home/oper` gets a mode whose every line ends with the target's own
  `cd: /home/oper: Permission denied` and 125. A `sudo` configured to keep the
  caller's `HOME` makes the switch probe answer the binding user's home.

`history_size` (default `3000`; `0` turns the histories off) is how many lines
each prompt keeps per user. The lines live in the `command_history` table, split
by prompt — admin, target selector and limited shell each have their own scope,
and the limited shell's two levels (`>` and `user@target>`) share one. A session
preloads its scope and writes each accepted line behind the prompt; the table is
pruned to the newest `history_size` rows per user and scope on write.

Command sets live in the `command_set` table (name, JSON `config`, `is_active`) and
are granted like actions: a set's id is the `v2` of a `p` rule or a member of a `g3`
group, so `list_action_group` and the permission labels include them. The snapshot
compiles the active sets at load (`Snapshot::command_sets`), skipping a config that
does not compile, and `HandlerBackend::command_sets_for` returns those granted on a
binding. Writes to `command_set` must call `reload_policies`. A command's
`pipein`/`pipeout` let it stand in a `|` pipeline (see the limited shell); both are
`false` unless set. `&&` and `||` need no flag; a `pty` command may stand in a
chain only first.

A command's `become` is the list of users it may run as through the limited
shell's `become`: `["oper", "dev"]` runs as each named user and *only* as those —
the binding user is not implicit, so a command that may run as `root` and as
`oper` names both (`df` with no list never runs as `oper`; `create_share_dir`
with `["oper", "dev"]` never runs as `root`). Empty or absent means the binding
user only. A name is 1 to 32 characters of `[A-Za-z0-9._-]`, not starting with
`-`, so `su` and `sudo` can never read it as an option; a bad one is refused at
load (`ConfigError::InvalidBecome`), and a set shared by targets whose bound user
has other names spells the binding user per target or leaves the command to the
named users only.

### Target classes

`target.kind` is what a target is, a `TargetKind` stored as a small integer
(`entity/target.rs`; `NOT NULL`, and a database from before the column gets it
with `0` from `migrations/005-target-kind-not-null.sql`): `Linux`, `CiscoIos`, `HuaweiVrp`,
`H3cComware` and `JuniperJunos`. The admin target form picks it with a
radio field, and the database panel shows it as a column. `TargetKind::is_network_os`
is the one branch the rest of the app reads: true for the four switch vendors,
false for Linux. SONiC is Debian with bash, so it is a `Linux` target and takes every
Linux path unchanged (entry probe, `cd`, chains, `become`, SFTP).

On a network-OS target:

- `Target::build_connect` appends `hmac-sha1-etm@openssh.com` and `hmac-sha1` to
  the offered MACs, after the defaults, so a device with a better MAC still picks
  it. Auth is whatever the binding's secret holds, as on a host: a key when the
  secret has one, otherwise the password.
- The limited shell enters with no probe and no landing: `help`, `rjobs`, `rkill`
  and `exit` are its built-ins, and each approved line runs as its own `exec`,
  bare — `switch_exec`, with Junos lines carrying `| no-more` — after one
  pager command per visit (`pager_off`: `terminal length 0` for Cisco,
  `screen-length disable` for VRP and Comware, nothing for Junos). `cd`, `pwd`,
  `become`, `help become`, a chain, and a command with `pipein`, `pipeout`, `pty`,
  `stdin` or a `become` list are refused on the bastion with `Not on a switch: X`
  (`DenyReason::NotOnSwitch`, code 2, a `command_denied` row) by
  `commands::switch_refusal`, after parsing, so nothing reaches the device.
- SFTP is refused (`ConnectTarget::sftp_on_target`), with an `sftp_refused` row.
- The interactive PTY passthrough is untouched.

Huawei VRP and H3C Comware often do not honour SSH `exec` (shell only); on those
the interactive passthrough is the supported path. Old IOS also needs a sha1 KEX,
which is not offered.

`database` is a sea-orm connection URL, passed to sea-orm verbatim. The scheme
selects the driver, so it is the whole of the backend choice
(`database::SUPPORTED_SCHEMES` is validated at config load; everything past the
scheme is sea-orm's to parse):

```toml
database = "sqlite://rustion.db?mode=rwc"   # mode=rwc creates the file if missing
# database = "sqlite::memory:"
# database = "postgres://rustion:password@localhost:5432/rustion"
# database = "mysql://rustion:password@localhost:3306/rustion"
```

Reserved characters in a password must be percent-encoded (`@` → `%40`). The URL
is never logged raw — `database::redact_url()` masks the password for the startup
banner, the connect log, and config errors.

## Testing

Tests are inline (`#[cfg(test)]` modules) in:
- `config/mod.rs` — Config parsing/validation
- `server/casbin.rs` — Casbin policy matching
- `database/fixture.rs` — The shared test dataset, built in Rust from the types in
  `database/models/`. `fixture::seed()` gives a temp-file SQLite database with the
  whole set written to it, plus name → id lookups (`user()`, `target()`,
  `secret()`, `name()`, `binding()`, `policy()`). Replaces the former
  `mock_data.json`.
- `database/test.rs` — Every `DatabaseRepository` method, against the fixture
- `database/service.rs` — `DatabaseService` construction and `Clone` sharing
- `server/test.rs` — `HandlerBackend` integration tests against the fixture:
  `enforce` and `list_targets_for_user`, built on a real `BastionServer` opened on
  the fixture's SQLite file (`TestDb::url`).
- `server/bastion_handler.rs` — A real russh client against a real
  `BastionServer` over `tokio::io::duplex`: the connection keeps answering past
  russh's per-channel queue (`channel_buffer_size`), which a retained, unread
  `Channel` would fill.
- `server/app/sftp/test.rs` — The SFTP proxy end to end: a `RawSftpSession`
  client, the proxy, and an in-memory fake target joined by `tokio::io::duplex`,
  with policies enforced by a real `BastionServer` on the fixture. Pure helpers
  are tested inline in `sftp/{path,audit,handles,client}.rs`.
- `server/widgets/{mod,theme}.rs` — Themes, and the shared widgets rendered into a
  `Buffer`: outside `default`, no cell is left at the terminal's default colours.
- `i18n/mod.rs` — Locale parsing, and every language against English: the same
  placeholders, the same help keys.
- `server/event_log.rs` — The stored form of audit events, rendering in each
  language, and the 512-character bound.
- `server/extend_policy.rs` — Extended-policy parsing and matching, including
  the regex `sftp_path` rules.
- `command/{policy,template,kind,lex}.rs`, `command/test.rs` — The command
  parser: JSON configs, templates, types, help lines, the `|`/`&&`/`||` split,
  and the port of the Go suite.
- `server/app/limited_shell/commands.rs` — Merging sets, reading lines, `cd`,
  pipelines and `&&`/`||` chains, help text, and `sh_quote` checked against a
  real `sh`.
- `server/jobs.rs` — The `rjobs`/`rkill` registry: numbering, listing, the
  number a run's row keeps, and the guard that removes an ended job.
- `server/app/limited_shell/test.rs` — The runner against a fake target over
  `tokio::io::duplex` (exact exec strings, pty, stdin, EOF, Ctrl-C, the kill
  channel, timeout, a signal, a refusal, a silent close), and one session
  through a real `BastionServer` to a fake target on a local port, whose
  accepted lines are checked to land in `command_history`, plus a second ssh
  session listing and killing the first's running command with
  `rjobs`/`rkill`, the stopped run's row in the audit log, and a signal, a
  refusal and a silent close, each on its own row.
- `server/app/history.rs` — `DbHistory` against reedline's own navigation
  queries, replayed through the public `SearchQuery` (the cursor itself is
  private to the reedline crate).
- `server/app/change_password.rs` — Password change logic
