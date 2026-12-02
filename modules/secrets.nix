{ config, lib, pkgs, ... }:

with lib;

let
  cfg = config.aegis.secrets;
  hostname = config.networking.hostName;

  stringPadRight = count: str:
    str + (strings.replicate (count - (stringLength str)) " ");

  # Resolve the host's secrets directory.
  #
  # The generated output directory is called deploy/; build/ is the historical
  # name and is still honoured so an un-migrated aegis-secrets keeps working.
  repoHostPath = repoPath:
    let
      deployPath = "${repoPath}/deploy/hosts/${hostname}";
      legacyPath = "${repoPath}/build/hosts/${hostname}";
    in if builtins.pathExists deployPath then deployPath else legacyPath;

  # Explicit secretsPath wins; otherwise derive from the repo.  Note the
  # ordering: deriving `secretsPath`'s *default* from this value while this
  # value read `cfg.secretsPath` was an infinite recursion whenever neither
  # option was set, which is why the VM tests could never evaluate.
  hostSecretsPath = if cfg.secretsPath != null then
    cfg.secretsPath
  else if cfg.secretsRepoPath != null then
    repoHostPath cfg.secretsRepoPath
  else
    null;

  # Where the decrypt scripts read ciphertext from *at runtime*, which need not
  # be where the manifest was read from *at evaluation time*.
  #
  # By default they are the same store path, and the whole aegis-secrets tree
  # is a dependency of every unit script -- so rotating one secret on one host
  # changes the closure of all of them.  Setting `runtimePath` points the
  # scripts at a path outside the store instead (in practice a deploy-rs
  # profile link), which takes the ciphertext out of the system closure and
  # lets it be deployed on its own.
  #
  # The layout under `runtimePath` mirrors the repo's `deploy/` directory --
  # `hosts/<host>/` and `roles/<role>/` -- because manifests name role secrets
  # relative to the host directory and climb out of it
  # (`../../roles/<role>/secrets/<name>.age`).  Anything that resolves under
  # the repo has to resolve the same way here.
  runtimeHostPath = if cfg.runtimePath != null then
    "${cfg.runtimePath}/hosts/${hostname}"
  else
    hostSecretsPath;

  # The manifest is the single source of truth for what this host gets and
  # where it goes.  It is plain TOML so it can be read at evaluation time.
  manifestPath =
    if hostSecretsPath == null then null else "${hostSecretsPath}/secrets.toml";
  manifestExists = manifestPath != null && builtins.pathExists manifestPath;

  # The context is discarded deliberately.  `readFile` on a store path yields a
  # string that still refers to it, and every unit script below is built out of
  # manifest values -- so without this, the whole aegis-secrets tree stays a
  # runtime dependency of the system closure even once `runtimePath` has moved
  # the ciphertext out of it.  Reading the file at evaluation time is exactly
  # what is wanted; carrying the repo into the closure is not.
  manifest = if manifestExists then
    builtins.fromTOML
    (builtins.unsafeDiscardStringContext (builtins.readFile manifestPath))
  else
    { };

  # sha256 of the manifest this system generation was built against, stamped
  # into /etc so a deploy of the ciphertext profile can refuse to activate
  # against a system that expects a different set of secrets.  See
  # `runtimePath` below.
  manifestSha256 = if manifestExists then
    builtins.hashString "sha256"
    (builtins.unsafeDiscardStringContext (builtins.readFile manifestPath))
  else
    null;

  # -------------------------------------------------------------------------
  # Manifest -> normalised secret list
  #
  # Every kind of secret becomes the same shape, so there is exactly one unit
  # generator.  `kind` only distinguishes the few behaviours that genuinely
  # differ: SSH keys have a plaintext .pub sidecar, and legacy keytabs may
  # carry a base64 wrapper.
  # -------------------------------------------------------------------------

  normaliseEntry = { name, kind, entry, defaultTarget ? null, defaultMode ? "0400" }: {
    inherit name kind;
    source = "${runtimeHostPath}/${entry.source}";
    target = entry.target or defaultTarget;
    user = entry.user or "root";
    group = entry.group or "root";
    mode = entry.mode or defaultMode;
    encoding = entry.encoding or null;
    phase = 1;
    identity = cfg.masterKeyPath;
    # Units this one must wait for, beyond its phase target.  The targets are
    # reached by `wantedBy`, which is weak: it activates even when a member
    # unit failed.  Anything that would silently produce a *wrong* result
    # rather than no result names its dependency directly instead.
    extraRequires = [ ];
  };

  # A secret encrypted to a role rather than to this host.  There is one
  # ciphertext, shared by every member of the role, so it cannot be decrypted
  # with the host master key: it needs the role key, which phase 1 unwrapped
  # to /run/aegis/roles/<role>.  That is the whole reason phase 2 exists.
  roleSecretEntry = role: base:
    base // {
      phase = 2;
      identity = "/run/aegis/roles/${role}";
      extraRequires = [ "aegis-role-${role}.service" ];
    };

  sshEntries = map (entry:
    let
      targetDir = entry.target_dir or "/etc/ssh";
      stem = entry.target or "ssh_host_${entry.type or "ed25519"}_key";
    in (normaliseEntry {
      name = "ssh-${entry.type or stem}";
      kind = "ssh-host-key";
      inherit entry;
      defaultTarget = "${targetDir}/${stem}";
      defaultMode = "0600";
    }) // {
      target = "${targetDir}/${stem}";
      # The public key ships in the clear alongside the encrypted private key
      pubSource = "${runtimeHostPath}/${
          removeSuffix ".age" entry.source
        }.pub";
      pubTarget = "${targetDir}/${stem}.pub";
      keyType = entry.type or null;
    }) (manifest.ssh-host-keys or [ ]);

  keytabEntries = optional (manifest ? keytab) (normaliseEntry {
    name = "keytab";
    kind = "plain";
    entry = manifest.keytab;
    defaultTarget = "/run/aegis/keytab";
    defaultMode = "0600";
  });

  nexusEntries = optional (manifest ? nexus-key) ((normaliseEntry {
    name = "nexus-key";
    kind = "plain";
    entry = manifest.nexus-key;
    defaultTarget = "/run/aegis/nexus-key";
  }) // {
    # "hmac" (legacy, shared-secret) or "ed25519" (Nexus /api/v3, pubkey).
    # Carried through the manifest's generic `type` field -- the same one
    # SSH host key entries use for their key type -- and defaulted here
    # because manifests written before the ed25519 format existed have no
    # `type` on this entry at all.
    format = manifest.nexus-key.type or "hmac";
  });

  extraEntries = mapAttrsToList (name: entry:
    let
      base = normaliseEntry {
        name = "secret-${name}";
        kind = "plain";
        inherit entry;
        defaultTarget = "/run/aegis/secrets/${name}";
      };
    in if (entry.role or null) != null then
      roleSecretEntry entry.role base
    else
      base) (manifest.secrets or { });

  # Named keytabs (`[keytabs.<name>]`), which `aegis build keytabs` writes
  # for a keytab declared in a realm's realm.toml: an explicit principal
  # list such as a service's client identity, as opposed to the host's own
  # `[keytab]`. The entry has exactly the shape of a `[secrets]` one --
  # source, target, owner, mode, and `role` when it arrives as one shared
  # copy through a role -- so it is handled the same way, under its own
  # prefix: `keytab-<name>` in `manifest.targets`, decrypted by
  # `aegis-keytab-<name>.service`.
  namedKeytabEntries = mapAttrsToList (name: entry:
    let
      base = normaliseEntry {
        name = "keytab-${name}";
        kind = "plain";
        inherit entry;
        defaultTarget = "/run/aegis/keytabs/${name}";
      };
    in if (entry.role or null) != null then
      roleSecretEntry entry.role base
    else
      base) (manifest.keytabs or { });

  # Roles named by a role secret or role keytab, for the assertion below. A
  # manifest entry pointing at a role this host does not hold is worth
  # failing evaluation over: at runtime it is a decrypt unit that can never
  # succeed.
  roleSecretRoles = unique (filter (r: r != null)
    (mapAttrsToList (_: entry: entry.role or null)
      ((manifest.secrets or { }) // (manifest.keytabs or { }))));

  manifestRoles = manifest.roles or [ ];

  # Users 'aegis build user-secrets' built for this host: one directory each
  # under users/, holding the manifest the host decrypts.  Who a user reaches
  # is decided in aegis-secrets (src/users/<user>.toml, where a host list can
  # be '*' or a role), so reading the result here is what lets a user be
  # added to many hosts without naming them in each host's config as well.
  hostUsersPath =
    if hostSecretsPath == null then null else "${hostSecretsPath}/users";
  builtUsers = if hostUsersPath != null && builtins.pathExists hostUsersPath then
    attrNames (filterAttrs (name: type:
      type == "directory"
      && builtins.pathExists "${hostUsersPath}/${name}/manifest.age")
      (builtins.readDir hostUsersPath))
  else
    [ ];

  # ...of those, the ones with an account here.  A user can be built for a
  # host they have no account on -- '*' reaches every host, while accounts
  # follow the host's own user lists -- and there is nobody to give those
  # secrets to.  Listing such a user explicitly still fails ownership
  # validation, as it should: that is a request, not a default.
  builtLocalUsers = filter (u: elem u declaredUsers) builtUsers;

  roleEntries = map (role: {
    name = "role-${role}";
    kind = "plain";
    source = "${runtimeHostPath}/roles/${role}.age";
    target = "/run/aegis/roles/${role}";
    user = "root";
    group = "root";
    mode = "0400";
    encoding = null;
    phase = 1;
    identity = cfg.masterKeyPath;
  }) cfg.roles;

  # The group a user's secrets are chowned to: an explicit
  # aegis.secrets.userGroups entry, else the account's own primary group, else
  # "users" (what NixOS gives an isNormalUser account without one).  Never the
  # username itself: a per-user group of that name exists only if something
  # declared it, and on most hosts nothing does.
  userGroup = username:
    cfg.userGroups.${username} or (let
      declared = (config.users.users.${username} or { }).group or "";
    in if declared != "" then declared else "users");

  # Not decrypt entries -- user secrets have their own unit, below -- but they
  # chown to an owner all the same, so they go through the same ownership
  # validation as everything else.
  userOwnerEntries = map (username: {
    name = "user-secrets-${username}";
    target = "/run/aegis/users/${username}";
    user = username;
    group = userGroup username;
  }) cfg.users;

  # Secrets declared directly in Nix, for anything the manifest cannot express
  manualEntries = mapAttrsToList (name: secretCfg: {
    inherit name;
    kind = "plain";
    source = toString secretCfg.source;
    target = secretCfg.target;
    user = secretCfg.user;
    group = secretCfg.group;
    mode = secretCfg.permissions;
    encoding = null;
    phase = secretCfg.phase;
    identity = secretCfg.identity;
  }) cfg.secrets;

  allEntries = sshEntries ++ keytabEntries ++ nexusEntries ++ extraEntries
    ++ namedKeytabEntries ++ roleEntries ++ manualEntries;

  # Everything that ends in a chown, for ownership validation.
  ownedEntries = allEntries ++ userOwnerEntries;

  # -------------------------------------------------------------------------
  # Ownership validation
  #
  # Every decrypt unit ends in `chown <user>:<group>`.  An owner that does not
  # exist on the host fails that chown -- at boot, and only *after* the
  # plaintext has been written, so the secret sits on disk owned by root while
  # the service that wanted it never starts.  The manifest that named the
  # missing owner was known to be wrong at evaluation time, so that is where it
  # is caught.
  #
  # Aegis validates but does not create.  A service user belongs to the module
  # that runs the service: only that module knows the uid, home, shell and
  # supplementary groups it needs, and a stub account minted here would collide
  # with the real one the day the service is enabled -- turning a loud failure
  # into a silently mis-owned secret.  Aegis creates exactly one account, the
  # aegis-secrets group, because that one is genuinely its own.
  #
  # In practice a missing owner means one of three things: the service that
  # owns the secret is not enabled on this host (the usual case -- a service
  # user appears only with its module), the manifest names the wrong user, or
  # the account is real but created outside the NixOS user database, which is
  # what unmanagedUsers/unmanagedGroups are for.
  #
  # In dry-run this is a warning rather than an assertion.  Dry-run does not
  # chown at all -- it prints the ownership it would have applied -- so there is
  # nothing to fail yet, and a host mid-migration must stay buildable.  The
  # warning is the point: it says what will break on the deploy that flips
  # dryRun off, while there is still time to fix it.
  # -------------------------------------------------------------------------

  # `users.users.<key>.name` defaults to the attribute name but can be set
  # independently, and it is the name chown will see, so both are accepted.
  declaredUsers = unique
    (attrNames config.users.users ++ mapAttrsToList (_: u: u.name) config.users.users);
  declaredGroups = unique
    (attrNames config.users.groups ++ mapAttrsToList (_: g: g.name) config.users.groups);

  # chown takes a numeric id just as happily as a name, and a manifest is free
  # to use one.  Nothing here can check whether the id is allocated.
  isNumericId = name: builtins.match "[0-9]+" name != null;

  knownUser = name:
    isNumericId name || elem name declaredUsers || elem name cfg.unmanagedUsers;
  knownGroup = name:
    isNumericId name || elem name declaredGroups || elem name cfg.unmanagedGroups;

  # One message per distinct owner, not per secret: a manifest that names the
  # same missing user in five places is one mistake, and listing the affected
  # secrets underneath says more than five copies of the same message.
  secretsOwnedBy = field: owner:
    map (entry: "${entry.name} -> ${entry.target}")
    (filter (entry: entry.${field} == owner) ownedEntries);

  missingUsers =
    filter (user: !knownUser user) (unique (map (entry: entry.user) ownedEntries));
  missingGroups = filter (group: !knownGroup group)
    (unique (map (entry: entry.group) ownedEntries));

  missingUserMessage = user: ''
    Aegis on ${hostname} deploys secrets owned by user "${user}", but no such
    user is declared on this host. The decrypt unit writes the plaintext and
    then fails at `chown ${user}`, leaving the secret in place owned by root:

      ${concatStringsSep "\n      " (secretsOwnedBy "user" user)}

    Aegis does not create service users -- the module that runs the service
    does. Fix this by one of:

      - enabling the service that owns the secret, so it declares the user
      - correcting `user =` for these entries in the host's secrets.toml
      - listing "${user}" in aegis.secrets.unmanagedUsers, if the account is
        real but created outside users.users
  '';

  missingGroupMessage = group: ''
    Aegis on ${hostname} deploys secrets owned by group "${group}", but no such
    group is declared on this host. The decrypt unit writes the plaintext and
    then fails at `chown :${group}`, leaving the secret in place owned by root:

      ${concatStringsSep "\n      " (secretsOwnedBy "group" group)}

    Fix this by enabling the service that declares the group, correcting
    `group =` in the host's secrets.toml, or listing "${group}" in
    aegis.secrets.unmanagedGroups if it is created outside users.groups.
  '';

  ownershipProblems = map missingUserMessage missingUsers
    ++ map missingGroupMessage missingGroups;

  # -------------------------------------------------------------------------
  # SSH host key validation
  #
  # `[[ssh-host-keys]]` means, specifically, the keys sshd presents as this
  # host's identity. It is not a list of "SSH keys this host holds": a deploy
  # key and an initrd key are both SSH keypairs and neither is an sshd host
  # key. Consumers cannot tell the difference -- the NixOS configuration in
  # front of this module builds services.openssh.hostKeys from every entry
  # carrying a `type` -- so anything else in the list becomes an identity sshd
  # offers, and its private half turns into a host key in everything but name.
  #
  # Both failure modes are quiet at build time and awkward at boot, which is
  # why they are caught here instead:
  #
  #   - A `type` ssh-keygen does not have (`deploy_ed25519`, `initrd_ed25519`)
  #     makes any sshd-keygen fallback run `ssh-keygen -t deploy_ed25519` and
  #     fail the unit, on a path that only runs when a key is already missing.
  #
  #   - A `type` repeated across entries collapses them: units are named
  #     `aegis-ssh-<type>` and collected with `listToAttrs`, so the last entry
  #     of a type wins and the others' targets are never written. sshd is then
  #     pointed at paths nothing populates, and on a tmpfs target a fallback
  #     mints a fresh identity on every boot.
  #
  # Keys that are not sshd identities belong in `[secrets]`, which deploys
  # them without handing them to sshd.
  # -------------------------------------------------------------------------

  # What `ssh-keygen -t` accepts, which is also what sshd will load as a host
  # key. A type outside this set cannot be an sshd identity, whatever else it
  # may legitimately be.
  sshdKeyTypes = [ "dsa" "ecdsa" "ecdsa-sk" "ed25519" "ed25519-sk" "rsa" ];

  # Untyped entries are left alone: consumers filter them out rather than
  # handing them to sshd, so they are merely unused, not wrong.
  typedSshEntries = filter (entry: entry.keyType != null) sshEntries;

  unknownTypeEntries =
    filter (entry: !elem entry.keyType sshdKeyTypes) typedSshEntries;

  duplicateSshTypes = let types = map (entry: entry.keyType) typedSshEntries;
  in unique (filter (type: count (other: other == type) types > 1) types);

  sshEntriesOfType = type:
    map (entry: entry.target)
    (filter (entry: entry.keyType == type) typedSshEntries);

  unknownTypeMessage = ''
    Aegis on ${hostname} declares SSH host keys whose `type` is not an SSH key
    type, so sshd cannot use them and `ssh-keygen -t` cannot generate them:

      ${
        concatMapStringsSep "\n      "
        (entry: "${entry.keyType} -> ${entry.target}") unknownTypeEntries
      }

    `[[ssh-host-keys]]` is the list of identities sshd presents. A deploy or
    initrd key is not one of those, and putting it here both hands its private
    half to sshd and breaks the fallback that regenerates a missing host key.

    Move these to `[secrets]` in the host's secrets.toml -- they are deployed
    the same way, just not offered to sshd -- and leave `[[ssh-host-keys]]`
    holding only ${concatStringsSep ", " sshdKeyTypes}.
  '';

  duplicateTypeMessage = ''
    Aegis on ${hostname} declares more than one SSH host key of the same type:

      ${
        concatMapStringsSep "\n      " (type: ''
          ${type}:
            ${concatStringsSep "\n            " (sshEntriesOfType type)}'')
        duplicateSshTypes
      }

    Decrypt units are named `aegis-ssh-<type>` and collected with listToAttrs,
    so entries sharing a type collapse into one unit: the last one wins and the
    others are never written. sshd is then configured to read paths nothing
    populates.

    Give each entry the type it actually is, and move any key that is not an
    sshd identity -- a deploy or initrd key -- to `[secrets]`.
  '';

  sshKeyProblems = optional (unknownTypeEntries != [ ]) unknownTypeMessage
    ++ optional (duplicateSshTypes != [ ]) duplicateTypeMessage;

  # Everything that makes this host's secrets wrong rather than merely absent.
  # Fatal when Aegis is placing secrets for real; a warning in dry-run, where
  # nothing has been written to production yet and a host mid-migration has to
  # stay buildable.
  deployProblems = ownershipProblems ++ sshKeyProblems;

  # Unit names of the SSH host key decrypt services, for sshd to depend on
  # directly rather than via the phase target.
  sshUnitNames = map (entry: "aegis-${entry.name}.service") sshEntries;

  # -------------------------------------------------------------------------
  # Decryption
  # -------------------------------------------------------------------------

  # In dry-run mode the whole tree is relocated under dryRunPath, preserving
  # directory structure.  Flattening to the basename made secrets with the
  # same basename in different directories silently overwrite each other.
  actualTarget = target:
    if cfg.dryRun then "${cfg.dryRunPath}${target}" else target;

  dryRunPrefix = if cfg.dryRun then "[AEGIS DRY-RUN] " else "";

  # What each decrypt unit last decrypted, when the ciphertext lives under
  # runtimePath: one file per entry holding the sha256 of the .age file it
  # read. Under /run on purpose -- a boot decrypts everything afresh, so an
  # empty directory after a reboot is exactly right.
  #
  # Needed because with runtimePath a unit's script names a path that never
  # changes, so new ciphertext does not change the unit and
  # switch-to-configuration has no reason to restart it. See
  # `staleSecretsActivation` below for what reads it.
  appliedPath = "/run/aegis-applied";
  trackApplied = cfg.runtimePath != null;

  # Legacy: material written before the tools became binary clean carries a
  # `base64:` sentinel.  Nothing writes it any more, but a keytab encrypted by
  # the old tooling still needs unwrapping, and the module used to ignore the
  # manifest's `encoding` field entirely -- deploying the literal string
  # "base64:AAAA..." instead of a keytab.
  decodeCommand = encoding: path:
    if encoding == "base64" then ''
      case "$(${pkgs.coreutils}/bin/head -c 7 "${path}")" in
        "base64:")
          ${pkgs.coreutils}/bin/tail -c +8 "${path}" \
            | ${pkgs.coreutils}/bin/base64 -d > "${path}.decoded"
          ;;
        *)
          ${pkgs.coreutils}/bin/base64 -d < "${path}" > "${path}.decoded"
          ;;
      esac
      mv "${path}.decoded" "${path}"
    '' else
      "";

  mkDecryptScript = entry:
    let
      realTarget = actualTarget entry.target;
      ownership = if cfg.dryRun then ''
        echo "${dryRunPrefix}Would set: owner=${entry.user}:${entry.group} mode=${entry.mode} on ${entry.target}"
        chmod 0400 "${realTarget}"
      '' else ''
        chown ${entry.user}:${entry.group} "${realTarget}"
        chmod ${entry.mode} "${realTarget}"
      '';
    in pkgs.writeShellScript "aegis-decrypt-${entry.name}" ''
      set -euo pipefail

      echo "${dryRunPrefix}Decrypting ${entry.name} -> ${realTarget}"

      TARGET_DIR=$(dirname "${realTarget}")
      if [ ! -d "$TARGET_DIR" ]; then
        mkdir -p "$TARGET_DIR"
        ${optionalString (!cfg.dryRun) ''
          chown ${entry.user}:${entry.group} "$TARGET_DIR"
          chmod 0750 "$TARGET_DIR"
        ''}
      fi

      # Decrypt to a temporary file and move into place, so a failure leaves
      # the previous secret intact rather than deleting it. A rebuild that
      # cannot decrypt should not take the service down.
      ${optionalString trackApplied ''
        # Hashed before decrypting, so a profile switched underneath us
        # leaves a stamp that is stale (one extra restart) rather than one
        # that claims ciphertext we never read.
        SOURCE_SHA=$(${pkgs.coreutils}/bin/sha256sum "${entry.source}" \
          | ${pkgs.coreutils}/bin/cut -d' ' -f1)
      ''}
      TMP=$(mktemp "${realTarget}.XXXXXX")
      trap 'rm -f "$TMP"' EXIT

      ${pkgs.age}/bin/age --decrypt \
        --identity "${entry.identity}" \
        --output "$TMP" \
        "${entry.source}"

      ${decodeCommand entry.encoding "$TMP"}

      mv "$TMP" "${realTarget}"
      trap - EXIT

      ${ownership}

      ${optionalString (entry.kind == "ssh-host-key") ''
        # Public key ships in the clear; keep it beside the private key so
        # sshd and anything reading known_hosts sees a consistent pair.
        install -m 0644 -o ${
          if cfg.dryRun then "root" else entry.user
        } "${entry.pubSource}" "${actualTarget entry.pubTarget}"
      ''}

      ${optionalString cfg.dryRun ''
        echo "${dryRunPrefix}Secret ${entry.name} validated successfully (dry-run mode)"
      ''}

      ${optionalString trackApplied ''
        ${pkgs.coreutils}/bin/mkdir -p -m 0700 ${appliedPath}
        echo "$SOURCE_SHA" > ${appliedPath}/${entry.name}
      ''}
    '';

  # ---------------------------------------------------------------------------
  # Profile verification, for the separately-deployed ciphertext case
  #
  # When `runtimePath` is set the .age files arrive as their own deploy-rs
  # profile, and the activation that installs them has to be able to fail
  # *before* it touches anything. Restarting a decrypt unit that then fails is
  # not a recoverable state on a host whose sshd `Requires=` its host-key
  # units: systemd propagates the failure and stops sshd, deploy-rs's
  # magic-rollback health check cannot reconnect, and rolling the ciphertext
  # profile back does not bring sshd up again.
  #
  # So the activation script runs this first, against the incoming profile
  # directory rather than the live one. Every secret is decrypted to /dev/null
  # with the identity its unit would use. Nothing is written, no unit is
  # touched, and a profile that cannot be decrypted is rejected while the host
  # is still running the previous one.
  #
  # Generated here rather than written in the deploy repo because this is
  # where the entry list is: which secrets exist, and which identity opens
  # each, is exactly what the manifest was parsed into above.
  # ---------------------------------------------------------------------------
  # Only entries whose ciphertext actually comes from the profile. A secret
  # declared in Nix with `source = ./foo.age` still points into the store and
  # is not the profile's to verify.
  verifiableEntries = if cfg.runtimePath == null then
    [ ]
  else
    filter (entry: hasPrefix "${cfg.runtimePath}/" entry.source) allEntries;

  aegisVerifyProfile = pkgs.writeShellScriptBin "aegis-verify-profile" ''
    set -euo pipefail

    root="''${1:?usage: aegis-verify-profile <profile-directory>}"
    host="$root/hosts/${hostname}"

    if [ ! -d "$host" ]; then
      echo "aegis-verify-profile: $host does not exist." >&2
      echo "  The profile does not carry secrets for this host." >&2
      exit 1
    fi

    # The manifest this verifier was built from -- stamped in, not read from
    # /etc.
    #
    # Reading /etc would tie the check to whichever generation happens to be
    # running, which is wrong in the case that matters. The ciphertext has to
    # be in place *before* the units that read it are restarted, so the
    # ciphertext profile is deployed first and the running system is, at that
    # moment, deliberately one step behind. Comparing against /etc there
    # rejects exactly the deploy that is supposed to happen.
    #
    # Stamped, the check says the thing actually worth saying: this ciphertext
    # and this verifier came out of the same evaluation of the host's config.
    # The deploy repo invokes the verifier from the generation it is about to
    # install, so the pair is checked against each other rather than against
    # whatever is on the machine.
    expected="${manifestSha256}"
    actual=$(${pkgs.coreutils}/bin/sha256sum "$host/secrets.toml" | cut -d' ' -f1)
    if [ "$expected" != "$actual" ]; then
      echo "aegis-verify-profile: manifest mismatch on ${hostname}." >&2
      echo "  this verifier was built against: $expected" >&2
      echo "  this profile carries:            $actual" >&2
      echo "" >&2
      echo "  The ciphertext and the units come from different evaluations of" >&2
      echo "  the host config. Rebuild both from one revision." >&2
      exit 1
    fi

    failed=0
    skipped=0

    verify() {
      local name="$1" identity="$2" source="$3"

      # Sources are absolute under runtimePath; re-root them at the incoming
      # profile, which is not linked into place yet.
      local rel="''${source#${cfg.runtimePath}/}"
      local path="$root/$rel"

      if [ ! -r "$path" ]; then
        echo "  FAIL $name: no ciphertext at $rel" >&2
        failed=$((failed + 1))
        return
      fi

      # A role key that phase 1 has not unwrapped yet is not this profile's
      # fault -- on a first deploy it does not exist at all. Say so and move
      # on rather than blocking the deploy that would create it.
      if [ ! -r "$identity" ]; then
        echo "  SKIP $name: identity $identity is not readable yet"
        skipped=$((skipped + 1))
        return
      fi

      if ! ${pkgs.age}/bin/age --decrypt --identity "$identity"              --output /dev/null "$path" 2>/dev/null; then
        echo "  FAIL $name: cannot be decrypted with $identity" >&2
        failed=$((failed + 1))
        return
      fi
    }

    ${concatMapStringsSep "\n" (entry:
      "verify ${escapeShellArg entry.name} ${escapeShellArg entry.identity} ${
        escapeShellArg entry.source
      }") verifiableEntries}

    if [ "$failed" -gt 0 ]; then
      echo "aegis-verify-profile: $failed secret(s) failed on ${hostname}; refusing the profile." >&2
      exit 1
    fi

    echo "aegis-verify-profile: ${
      toString (length verifiableEntries)
    } secret(s) verified on ${hostname} ($skipped skipped)."
  '';

  # -------------------------------------------------------------------------
  # Restarting units whose ciphertext changed underneath them
  #
  # With runtimePath the decrypt scripts name a path that is the same in every
  # generation, so a re-encrypted or re-signed secret does not change its unit
  # and switch-to-configuration leaves it alone. The ciphertext profile covers
  # the case where only ciphertext moved (it restarts every unit itself), but
  # not the one where the manifest moved too -- a secret added anywhere on the
  # host -- because then it defers to the system switch, which restarts only
  # the units whose definitions changed. Every unchanged unit keeps serving
  # the plaintext it decrypted at boot, indefinitely: a Nebula certificate
  # re-signed for a new address stayed on the old one until the host rebooted.
  #
  # So at activation, which runs after the ciphertext profile is linked and
  # before any unit is touched, compare what each unit last decrypted against
  # what is there now and queue the ones that differ for restart. Units with
  # no stamp are new, or have not run since boot or since this check was
  # added; the switch starts or restarts those on its own.
  #
  # /run/nixos/activation-restart-list is switch-to-configuration's own
  # channel for this: units named in it are restarted along with the changed
  # ones. A restart propagates to anything that `Requires=` the unit, which is
  # how a service consuming the secret (nebula, sshd) picks it up.
  # -------------------------------------------------------------------------
  staleSecretsActivation = ''
    check_applied() {
      local name="$1" source="$2" stamp="${appliedPath}/$1"
      [ -r "$stamp" ] || return 0
      [ -r "$source" ] || return 0
      local now
      now=$(${pkgs.coreutils}/bin/sha256sum "$source" | ${pkgs.coreutils}/bin/cut -d' ' -f1)
      if [ "$(${pkgs.coreutils}/bin/cat "$stamp")" != "$now" ]; then
        echo "aegis: $name has new ciphertext; restarting aegis-$name.service"
        ${pkgs.coreutils}/bin/mkdir -p /run/nixos
        echo "aegis-$name.service" >> /run/nixos/activation-restart-list
      fi
    }
    ${concatMapStringsSep "\n    " (entry:
      "check_applied ${escapeShellArg entry.name} ${escapeShellArg entry.source}")
      verifiableEntries}
    unset -f check_applied
  '';

  mkSecretService = entry: {
    description = "Aegis: decrypt ${entry.name}${
        optionalString cfg.dryRun " (DRY-RUN)"
      }";
    wantedBy = [ "aegis-phase${toString entry.phase}.target" ];
    before = [ "aegis-phase${toString entry.phase}.target" ];
    after = (if entry.phase == 1 then
      [ "local-fs.target" ]
    else
      [ "aegis-phase1.target" ]) ++ (entry.extraRequires or [ ]);
    requires = (if entry.phase == 1 then
      [ "local-fs.target" ]
    else
      [ "aegis-phase1.target" ]) ++ (entry.extraRequires or [ ]);

    restartIfChanged = true;
    # No ExecStop that removes the target: with restartIfChanged, a switch
    # would delete the live secret and, if the new unit failed to start, never
    # put it back. The decrypt script replaces the file atomically instead.
    stopIfChanged = false;

    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = mkDecryptScript entry;
    };
  };

  # -------------------------------------------------------------------------
  # User secrets (phase 2)
  # -------------------------------------------------------------------------

  # The ciphertext and its manifest are encrypted to this host's master key
  # (aegis build user-secrets), so that is the identity used for both.  There
  # is no per-user key on the host.
  userSecretsScript = username:
    let
      userSecretsPath = "${runtimeHostPath}/users/${username}";
      baseTarget = actualTarget "/run/aegis/users/${username}";
      owner = "${username}:${userGroup username}";
    in pkgs.writeShellScript "aegis-user-secrets-${username}" ''
      set -euo pipefail

      MASTER_KEY="${cfg.masterKeyPath}"
      MANIFEST_ENC="${userSecretsPath}/manifest.age"
      SECRETS_DIR="${userSecretsPath}/secrets"
      TARGET_DIR="${baseTarget}"

      echo "${dryRunPrefix}Decrypting secrets for user ${username}"

      if [ ! -r "$MASTER_KEY" ]; then
        echo "ERROR: Master key not readable: $MASTER_KEY"
        exit 1
      fi

      mkdir -p "$TARGET_DIR/env" "$TARGET_DIR/files"
      chown ${owner} "$TARGET_DIR" "$TARGET_DIR/env" "$TARGET_DIR/files"
      chmod 0700 "$TARGET_DIR" "$TARGET_DIR/env" "$TARGET_DIR/files"

      if [ ! -f "$MANIFEST_ENC" ]; then
        echo "WARNING: No manifest found at $MANIFEST_ENC"
        exit 0
      fi

      MANIFEST_TMP=$(mktemp)
      LIST_TMP=$(mktemp)
      trap 'rm -f "$MANIFEST_TMP" "$LIST_TMP"' EXIT

      ${pkgs.age}/bin/age --decrypt \
        --identity "$MASTER_KEY" \
        --output "$MANIFEST_TMP" \
        "$MANIFEST_ENC"

      # Manifest format (YAML):
      #   secrets:
      #     <hash>.age:
      #       name: <actual_name>
      #       type: env|file
      #       target: <optional target path for files>
      #
      # Written to a file first, not piped into the loop: a pipe would run the
      # loop in a subshell, and FAILED below would not survive it.
      ${pkgs.yq-go}/bin/yq e \
        '.secrets | to_entries | .[] | [.key, .value.name, .value.type, .value.target // ""] | @tsv' \
        "$MANIFEST_TMP" > "$LIST_TMP"

      FAILED=0
      while IFS=$'\t' read -r hashed_file actual_name secret_type target_path; do
        SOURCE_FILE="$SECRETS_DIR/$hashed_file"

        # Manifests built before the key carried its suffix name "<hash>"
        # for a file written as "<hash>.age".
        if [ ! -f "$SOURCE_FILE" ] && [ -f "$SOURCE_FILE.age" ]; then
          SOURCE_FILE="$SOURCE_FILE.age"
        fi

        if [ ! -f "$SOURCE_FILE" ]; then
          echo "ERROR: Secret file not found: $SOURCE_FILE (for $actual_name)"
          FAILED=1
          continue
        fi

        if [ "$secret_type" = "env" ]; then
          TARGET_FILE="$TARGET_DIR/env/$actual_name"
        elif [ "$secret_type" = "file" ] && [ -n "$target_path" ]; then
          ${
            if cfg.dryRun then ''
              TARGET_FILE="$TARGET_DIR/files/$actual_name"
              echo "${dryRunPrefix}Would place $actual_name at $target_path"
            '' else ''
              TARGET_FILE="$target_path"
            ''
          }
        else
          TARGET_FILE="$TARGET_DIR/files/$actual_name"
        fi

        mkdir -p "$(dirname "$TARGET_FILE")"

        echo "${dryRunPrefix}Decrypting $actual_name -> $TARGET_FILE"
        if ! ${pkgs.age}/bin/age --decrypt \
          --identity "$MASTER_KEY" \
          --output "$TARGET_FILE" \
          "$SOURCE_FILE"; then
          echo "ERROR: Could not decrypt $actual_name"
          FAILED=1
          continue
        fi

        chown ${owner} "$TARGET_FILE"
        chmod 0400 "$TARGET_FILE"
      done < "$LIST_TMP"

      if [ "$FAILED" -ne 0 ]; then
        echo "${dryRunPrefix}Some secrets for ${username} could not be decrypted"
        exit 1
      fi

      echo "${dryRunPrefix}User secrets for ${username} decrypted successfully"
    '';

  # Runs as root and chowns to the user, rather than running as the user.
  # Running as the user cannot work: the unit has to create directories under
  # /run/aegis/users, which root owns, and read the master key.
  mkUserSecretsService = username: {
    description = "Aegis: decrypt secrets for user ${username}${
        optionalString cfg.dryRun " (DRY-RUN)"
      }";
    wantedBy = [ "aegis-phase2.target" ];
    before = [ "aegis-phase2.target" ];
    after = [ "aegis-phase1.target" ];

    restartIfChanged = true;
    stopIfChanged = false;

    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = userSecretsScript username;
    };
  };

  # Secret options submodule (manual configuration)
  secretOpts = { name, ... }: {
    options = {
      source = mkOption {
        type = types.path;
        description = "Path to the encrypted .age file.";
      };

      target = mkOption {
        type = types.str;
        description = "Path where the decrypted secret will be placed.";
        default = "/run/aegis/${name}";
      };

      user = mkOption {
        type = types.str;
        description = "Owner of the decrypted file.";
        default = "root";
      };

      group = mkOption {
        type = types.str;
        description = "Group of the decrypted file.";
        default = "root";
      };

      permissions = mkOption {
        type = types.str;
        description = "Permissions for the decrypted file.";
        default = "0400";
      };

      phase = mkOption {
        type = types.enum [ 1 2 ];
        description = ''
          Decryption phase:
          - Phase 1: Uses host master key (for host secrets, role keys, user deployment keys)
          - Phase 2: Uses keys decrypted in phase 1 (for role-specific and user secrets)
        '';
        default = 1;
      };

      identity = mkOption {
        type = types.str;
        description = "Path to the age identity (private key) for decryption.";
        default = cfg.masterKeyPath;
      };

      service = mkOption {
        type = types.str;
        description = ''
          Name of the systemd unit that decrypts this secret.

          Consumers order themselves after it -- and `requires` it, so a
          failed decrypt stops the service rather than starting it against a
          secret that is not there.
        '';
        # `aegis-<name>`, matching how every unit is named from `allEntries`.
        # This read `aegis-secret-<name>`, which is the name of a *manifest*
        # `[secrets."<name>"]` entry, not of one declared here: anything that
        # trusted it ordered itself after a unit that does not exist, which
        # systemd accepts in silence.
        default = "aegis-${name}";
        readOnly = true;
      };
    };
  };

in {
  options.aegis.secrets = {
    enable = mkEnableOption "Aegis secrets management";

    dryRun = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Decrypt to a parallel tree under dryRunPath instead of the real
        targets, for migration testing.

        Ownership and permissions are logged rather than applied, and no
        production path is touched.

        Note this is NOT a safe default: services ordered after
        aegis-secrets.target still start, but find no secrets where they
        expect them. Enable it deliberately, verify, then turn it off.
      '';
    };

    dryRunPath = mkOption {
      type = types.str;
      default = "/run/aegis-dry-run";
      description = ''
        Root of the dry-run output tree. Targets are reproduced underneath it
        with their full path, so /etc/ssh/ssh_host_ed25519_key lands at
        ''${dryRunPath}/etc/ssh/ssh_host_ed25519_key.
      '';
    };

    secretsRepoPath = mkOption {
      type = types.nullOr types.path;
      description = ''
        Path to the aegis-secrets repository.

        The host's directory is found automatically as
          ''${secretsRepoPath}/deploy/hosts/''${networking.hostName}
        falling back to build/ for repositories that have not been migrated.

        This is the recommended way to configure aegis.

        Example (in a flake):
          aegis.secrets = {
            enable = true;
            secretsRepoPath = inputs.aegis-secrets;
            masterKeyPath = "/state/master-key/key";
          };
      '';
      default = null;
      example = "/path/to/aegis-secrets";
    };

    secretsPath = mkOption {
      type = types.nullOr types.path;
      description = ''
        Path to this specific host's secrets directory.

        Usually you should set secretsRepoPath instead and let this be
        computed as
          ''${secretsRepoPath}/deploy/hosts/''${networking.hostName}
        Only set this directly if you have a non-standard layout, or are
        supplying secrets from somewhere other than an aegis-secrets repo.

        Note that secrets encrypted to a role are shared, so the manifest
        names them relative to this directory and climbing out of it
        (../../roles/<role>/secrets/<name>.age). Pointing this somewhere
        detached from the rest of the repo leaves those unresolvable.
      '';
      default = null;
      defaultText = literalExpression
        ''derived from secretsRepoPath, or null'';
      example = "/path/to/aegis-secrets/deploy/hosts/myhost";
    };

    runtimePath = mkOption {
      type = types.nullOr types.str;
      description = ''
        Path the decrypt scripts read ciphertext from at runtime, instead of
        the store path the manifest was read from.

        Leave this null (the default) and Aegis behaves as it always has: the
        unit scripts name `''${secretsPath}/<source>` directly, so the whole
        aegis-secrets tree is part of the system closure. Rotating any secret
        anywhere in the repo then changes the closure of every host that uses
        it, and each one needs a full system deploy to pick the rotation up.

        Set it and the ciphertext leaves the closure. The scripts then read
        from `''${runtimePath}/hosts/<hostname>/<source>`, which is deployed
        separately -- as a deploy-rs profile, typically
        /nix/var/nix/profiles/aegis. Rotating a secret becomes a deploy of
        that profile alone; the system generation only has to change when the
        manifest does (a secret added, moved, or re-owned), because that is
        what the units are generated from.

        The tree it points at must mirror the repo's `deploy/` layout:

          ''${runtimePath}/hosts/<hostname>/    the host's own directory
          ''${runtimePath}/roles/<role>/        roles the host has secrets for

        Both are needed even though only the first is named here: manifests
        reach shared role secrets by climbing out of the host directory
        (`../../roles/<role>/secrets/<name>.age`), and that has to resolve.

        The manifest is still read from the store at evaluation time -- it has
        to be, since the units, their ownership assertions and
        `manifest.targets` are all generated from it. Only the ciphertext
        moves. To keep the two from drifting, the manifest's sha256 is written
        to /etc/aegis/manifest.sha256 when this is set, so the profile's
        activation can refuse to install ciphertext the running system was not
        built for.
      '';
      default = null;
      example = "/nix/var/nix/profiles/aegis";
    };

    resolvedSecretsPath = mkOption {
      type = types.nullOr types.str;
      description = "The host secrets directory actually in use (read-only).";
      default = if hostSecretsPath == null then null else toString hostSecretsPath;
      defaultText = literalExpression "secretsPath, or derived from secretsRepoPath";
      readOnly = true;
    };

    verifyProfilePackage = mkOption {
      type = types.nullOr types.package;
      description = ''
        The `aegis-verify-profile` package for this host (read-only), or null
        when runtimePath is unset.

        Exposed so a deploy tool can run the verifier belonging to the
        generation it is about to install, rather than the one already on the
        machine. The two differ in exactly the case that matters: the
        ciphertext profile is deployed before the system profile, so the
        running generation's verifier knows the old set of secrets and the old
        manifest, and would reject a correct deploy.
      '';
      default = if cfg.runtimePath == null then null else aegisVerifyProfile;
      defaultText = literalExpression "the generated aegis-verify-profile package";
      readOnly = true;
    };

    resolvedRuntimePath = mkOption {
      type = types.nullOr types.str;
      description = ''
        The host secrets directory the decrypt scripts actually read at
        runtime (read-only). Equal to resolvedSecretsPath unless runtimePath
        is set.
      '';
      default = if runtimeHostPath == null then null else toString runtimeHostPath;
      defaultText =
        literalExpression "''${runtimePath}/hosts/<hostname>, or resolvedSecretsPath";
      readOnly = true;
    };

    masterKeyPath = mkOption {
      type = types.str;
      description = ''
        Path to the host's master key (private key) for decryption.

        This is the key Aegis uses to decrypt secrets. It's typically an
        SSH ed25519 private key stored on persistent storage.

        NOTE: This is NOT an OpenSSH host key! This is the master key used
        specifically for Aegis secret decryption. The OpenSSH host keys are
        stored encrypted using this master key and decrypted at boot.
      '';
      example = "/state/master-key/key";
      default = "/state/master-key/key";
    };

    secrets = mkOption {
      type = types.attrsOf (types.submodule secretOpts);
      description = ''
        Extra secrets declared directly in Nix.

        Most secrets should come from the manifest instead; this is an escape
        hatch for anything it cannot express.
      '';
      default = { };
    };

    roles = mkOption {
      type = types.listOf types.str;
      description = ''
        Roles this host has (e.g., kdc, dns). Role keys are decrypted from
        roles/<role>.age inside the host secrets directory. Defaults to the
        roles list in secrets.toml.
      '';
      default = manifestRoles;
      defaultText = literalExpression "the roles list from secrets.toml";
      example = [ "kdc" "dns" ];
    };

    users = mkOption {
      type = types.listOf types.str;
      description = ''
        Users whose secrets should be decrypted on this host, from
        users/<user>/ in the host secrets directory (written by
        'aegis build user-secrets').  Each lands in /run/aegis/users/<user>,
        decrypted with the host master key and owned by the user.

        By default, every user whose secrets were built for this host
        (a users/<user>/manifest.age exists) and who has an account here
        (users.users).  So granting a user hosts in aegis-secrets -- by name,
        '*' or 'role:<role>' -- is all it takes; nothing is listed per host.

        Set it explicitly to restrict or extend that.  A user listed here
        whose secrets were not built for this host just gets an empty
        directory, and one without an account fails evaluation.
      '';
      default = builtLocalUsers;
      defaultText = literalExpression
        "users built under users/ in the host secrets directory that are declared in users.users";
      example = [ "alice" ];
    };

    userGroups = mkOption {
      type = types.attrsOf types.str;
      description = ''
        Group to own each user's secrets, by username.  Users not listed get
        the primary group of their account (users.users.<user>.group), or
        "users" if it has none.
      '';
      default = { };
      example = { alice = "staff"; };
    };

    exportUserEnv = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Export each of a user's env secrets (/run/aegis/users/<user>/env/<NAME>)
        as an environment variable in their login sessions, so a secret added
        with 'aegis-user add-env' needs no per-user configuration.  Runs from
        the shell environment setup NixOS shares between bash, zsh and fish
        (environment.extraInit).

        A variable that is already set when the session starts (PATH, HOME,
        ...) is left alone rather than overwritten by a secret of that name.
      '';
    };

    unmanagedUsers = mkOption {
      type = types.listOf types.str;
      description = ''
        Users that own secrets but are not declared in `users.users`.

        Aegis fails evaluation when a secret is owned by a user the host does
        not declare, because the decrypt unit would write the plaintext and
        then fail at `chown`. List an account here only if it genuinely exists
        outside the NixOS user database -- created by hand on a host with
        `users.mutableUsers`, or by something Nix cannot see.

        This is an escape hatch, not a fix: the usual cause of the assertion is
        that the service owning the secret is not enabled on this host, and
        adding its user here just moves the failure to boot.
      '';
      default = [ ];
      example = [ "legacy-app" ];
    };

    unmanagedGroups = mkOption {
      type = types.listOf types.str;
      description = ''
        Groups that own secrets but are not declared in `users.groups`.
        The counterpart to unmanagedUsers, on the same terms.
      '';
      default = [ ];
    };

    manageSshd = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Order sshd after aegis-phase1.target when the manifest supplies SSH
        host keys.

        Without this there is no ordering edge between them: sshd is wantedBy
        multi-user.target and so are the decryption units, so sshd can start
        before its host keys exist.
      '';
    };

    verbose = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Print the list of secrets configured for this host at evaluation time.
      '';
    };

    # =========================================================================
    # Manifest data (read-only), for reference from other NixOS config
    # =========================================================================

    manifest = {
      loaded = mkOption {
        type = types.bool;
        description = "Whether a secrets.toml manifest was found and loaded.";
        default = manifestExists;
        defaultText = literalExpression "true if secrets.toml exists";
        readOnly = true;
      };

      path = mkOption {
        type = types.nullOr types.str;
        description = "Path the manifest was read from, if any.";
        default = if manifestPath == null then null else toString manifestPath;
        defaultText = literalExpression "''${secretsPath}/secrets.toml";
        readOnly = true;
      };

      sshHostKeys = mkOption {
        type = types.listOf (types.attrsOf types.anything);
        description = ''
          SSH host keys from the manifest, with resolved target paths.
          Useful for referring to a key path elsewhere in your config.
        '';
        default = map (entry: {
          inherit (entry) target pubTarget user group mode;
          type = entry.keyType;
        }) sshEntries;
        readOnly = true;
      };

      targets = mkOption {
        type = types.attrsOf types.str;
        description = ''
          Map of secret name to the path it is decrypted to. Use this instead
          of hardcoding paths in service configuration.
        '';
        default = listToAttrs
          (map (entry: nameValuePair entry.name entry.target) allEntries);
        readOnly = true;
      };

      nexusKeyFormat = mkOption {
        type = types.nullOr (types.enum [ "hmac" "ed25519" ]);
        description = ''
          Format of this host's Nexus DDNS key, if the manifest declares one:
          "hmac" authenticates against Nexus's legacy /api/v2 (a shared
          secret set with `nexus.client.hmac-key-file`), "ed25519" against
          /api/v3 (a private key set with `nexus.client.private-key-file`).
          null if the manifest has no [nexus-key] entry at all.

          Only the private key is ever exposed here -- the corresponding
          Ed25519 public key is not a secret, is not part of this manifest,
          and is instead read directly (in cleartext) from the aegis-secrets
          checkout by whatever builds the Nexus server's host-public-keys.
        '';
        default = if nexusEntries != [ ] then (head nexusEntries).format else null;
        readOnly = true;
      };

      roles = mkOption {
        type = types.listOf types.str;
        description = "Roles declared in secrets.toml for this host.";
        default = manifestRoles;
        readOnly = true;
      };
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = manifestExists || cfg.secrets != { };
        message = ''
          Aegis is enabled for ${hostname} but there are no secrets to manage.

          ${
            if manifestPath == null then
              "Neither secretsRepoPath nor secretsPath is set, so there is nowhere to read a manifest from."
            else
              "No manifest was found at ${manifestPath}."
          }

          Either the host has not been built yet (run 'aegis build' in your
          aegis-secrets repo), or secretsRepoPath points somewhere unexpected.
        '';
      }
      {
        assertion = !(cfg.users != [ ] && !manifestExists);
        message = ''
          aegis.secrets.users is set for ${hostname} but no manifest was found,
          so this host has not been built and has no user secrets to decrypt.
        '';
      }
    ] ++ optionals (!cfg.dryRun) (map (problem: {
      assertion = false;
      message = problem;
    }) deployProblems) ++ map (role: {
      assertion = elem role cfg.roles;
      message = ''
        ${hostname} has a secret encrypted to role "${role}", but does not
        hold that role's key, so nothing here can decrypt it.

        Either the host was removed from the role and its manifest is stale,
        or the role key was never built. In your aegis-secrets repo:

          aegis role add-host ${role} ${hostname}
          aegis build role-keys
      '';
    }) roleSecretRoles;

    warnings = optionals cfg.dryRun [''
      ╔═══════════════════════════════════════════════════════════════════╗
      ║                    AEGIS DRY-RUN MODE ENABLED                     ║
      ╠═══════════════════════════════════════════════════════════════════╣
      ║  Secrets are being decrypted to ${stringPadRight 34 cfg.dryRunPath}║
      ║  for testing purposes only. Production paths are NOT affected.    ║
      ║                                                                   ║
      ║  Services depending on aegis-secrets.target WILL start, and will  ║
      ║  not find their secrets. Do not leave this enabled.               ║
      ║                                                                   ║
      ║  To deploy secrets for real, set:                                 ║
      ║    aegis.secrets.dryRun = false;                                  ║
      ╚═══════════════════════════════════════════════════════════════════╝
    ''] ++ optionals cfg.dryRun (map (problem: ''
      Aegis [${hostname}]: this will fail when dryRun is turned off.
      Dry-run logs ownership instead of applying it, so the chown below has not
      run yet.

      ${problem}'') ownershipProblems)
    # The SSH problems are not deferred by dry-run the way ownership is -- the
    # manifest is already wrong, and dry-run only moves where the wrong thing
    # lands. Warned rather than asserted here for the same reason as ownership:
    # a host mid-migration has to stay buildable.
    ++ optionals cfg.dryRun (map (problem: ''
      Aegis [${hostname}]: this will fail when dryRun is turned off.

      ${problem}'') sshKeyProblems)
    ++ optionals (!manifestExists && cfg.secrets != { }) [''
      Aegis [${hostname}]: no manifest found; using only the ${
        toString (length (attrNames cfg.secrets))
      } secret(s) declared in Nix.
    ''] ++ optionals cfg.verbose [''
      Aegis [${hostname}]: ${
        toString (length allEntries)
      } secret(s) configured for this host:
      ${
        concatMapStringsSep "\n"
        (entry: "  - ${entry.name} -> ${entry.target}") allEntries
      }
    ''];

    # Each login session picks up the user's env secrets.  Names are
    # re-checked here because they become shell code via eval/export: a file
    # dropped into env/ by other means must not be able to inject anything.
    # Listed with ls rather than a glob, which zsh would turn into an error
    # for an empty directory.
    environment.extraInit = mkIf (cfg.exportUserEnv && cfg.users != [ ]) ''
      __aegis_env="${actualTarget "/run/aegis/users"}/$(id -un 2>/dev/null)/env"
      if [ -d "$__aegis_env" ] && [ -r "$__aegis_env" ] && [ -x "$__aegis_env" ]; then
        for __aegis_n in $(command ls -A "$__aegis_env" 2>/dev/null); do
          case "$__aegis_n" in
            ""|[!A-Za-z_]*|*[!A-Za-z0-9_]*) continue ;;
          esac
          [ -f "$__aegis_env/$__aegis_n" ] && [ -r "$__aegis_env/$__aegis_n" ] || continue
          eval "[ -z \"\''${$__aegis_n+set}\" ]" || continue
          export "$__aegis_n=$(cat "$__aegis_env/$__aegis_n")"
        done
      fi
      unset __aegis_env __aegis_n
    '';

    systemd.tmpfiles.rules = [
      "d /run/aegis 0755 root root - -"
      "d /run/aegis/users 0755 root root - -"
      "d /run/aegis/roles 0755 root root - -"
    ] ++ optionals cfg.dryRun [ "d ${cfg.dryRunPath} 0755 root root - -" ];

    # Phase 1 target - host secrets decrypted with master key
    systemd.targets.aegis-phase1 = {
      description = "Aegis phase 1: host secrets available${
          optionalString cfg.dryRun " (DRY-RUN)"
        }";
      wantedBy = [ "multi-user.target" ];
      before = [ "multi-user.target" ];
      after = [ "local-fs.target" ];
    };

    # Phase 2 target - role/user secrets decrypted with phase 1 keys
    systemd.targets.aegis-phase2 = {
      description = "Aegis phase 2: role and user secrets available${
          optionalString cfg.dryRun " (DRY-RUN)"
        }";
      wantedBy = [ "multi-user.target" ];
      before = [ "multi-user.target" ];
      after = [ "aegis-phase1.target" ];
    };

    # Convenience target for services that need secrets
    systemd.targets.aegis-secrets = {
      description =
        "Aegis: all secrets available${optionalString cfg.dryRun " (DRY-RUN)"}";
      wantedBy = [ "multi-user.target" ];
      after = [ "aegis-phase2.target" ];
      requires = [ "aegis-phase2.target" ];
    };

    systemd.services = listToAttrs (map (entry:
      nameValuePair "aegis-${entry.name}" (mkSecretService entry)) allEntries)
      // listToAttrs (map (username:
        nameValuePair "aegis-user-secrets-${username}"
        (mkUserSecretsService username)) cfg.users)
      # sshd must not start before the keys it identifies itself with exist,
      # and must not start at all if decrypting them failed.
      #
      # Depending on aegis-phase1.target is not enough: the decrypt units are
      # wantedBy it, which is a *weak* dependency, so the target activates even
      # when a key unit has failed. sshd would then start with its key absent,
      # and NixOS's sshd preStart generates a replacement for any hostKeys path
      # that is missing -- silently changing the host's identity.
      #
      # That was survivable while keys lived in /etc/ssh, where the previous
      # key persisted across the failure. With a target under /run it is not:
      # tmpfs starts empty on every boot, so any failed decrypt mints a new
      # identity and breaks known_hosts and SSHFP records.
      #
      # Requires= on the units themselves makes the failure mode "sshd does not
      # start" instead of "sshd starts as somebody else".
      // optionalAttrs (cfg.manageSshd && sshEntries != [ ] && !cfg.dryRun) {
        sshd = {
          after = sshUnitNames;
          requires = sshUnitNames;
        };
      };

    # Fingerprint of the manifest this generation was built against.
    #
    # Only written when the ciphertext is deployed separately, because that is
    # the only arrangement in which the two can disagree: the units come from
    # the system profile and the .age files from another one, and a rollback
    # of either alone leaves them describing different sets of secrets. The
    # ciphertext profile's activation compares its own copy of secrets.toml
    # against this and refuses to install a mismatch, so the drift is caught
    # at deploy time -- where deploy-rs can still roll it back -- rather than
    # at the next boot.
    #
    # Deliberately not checked at boot: a mismatch there would have to either
    # be ignored or block phase 1, and blocking phase 1 on a host whose sshd
    # requires its host keys turns a bookkeeping error into an unreachable
    # machine.
    environment.etc = optionalAttrs (cfg.runtimePath != null && manifestExists) {
      "aegis/manifest.sha256".text = "${manifestSha256}\n";

      # The units the ciphertext profile's activation should restart, in phase
      # order, one per line. Generated here because the entry list is here;
      # read by the activation script so the deploy repo does not have to
      # reconstruct it from the manifest and get it subtly wrong.
      "aegis/profile-units".text = let
        # SSH host-key units go last within their phase. sshd `Requires=`
        # them, so a failure there is the one that stops sshd and strands the
        # deploy -- and anything else that was going to fail has then already
        # failed, with sshd still up to carry the rollback.
        isSshEntry = entry: entry.kind == "ssh-host-key";
        unitName = entry: "aegis-${entry.name}.service";
        unitsInPhase = phase:
          let inPhase = filter (entry: entry.phase == phase) verifiableEntries;
          in map unitName (filter (entry: !isSshEntry entry) inPhase)
          ++ map unitName (filter isSshEntry inPhase);
      in concatMapStrings (unit: "${unit}\n")
      (unitsInPhase 1 ++ unitsInPhase 2);
    };

    system.activationScripts.aegis-stale-secrets =
      mkIf (cfg.runtimePath != null && verifiableEntries != [ ])
      (stringAfter [ "specialfs" ] staleSecretsActivation);

    # The verifier the activation script runs before touching any unit.
    environment.systemPackages =
      optional (cfg.runtimePath != null) aegisVerifyProfile;

    users.groups.aegis-secrets = { };
  };
}
