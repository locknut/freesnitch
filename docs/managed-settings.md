# Managed settings (MDM)

The helper reads `/Library/Managed Preferences/io.isaaclins.freesnitch.plist`, which a configuration profile for the preference domain `io.isaaclins.freesnitch` writes. Keys:

| Key | Type | Meaning |
|---|---|---|
| `Profiles` | array of `{Name, Mode}` | Profiles to create (Mode: `alert`, `silentAllow`, `silentDeny`) |
| `Rules` | array of entries | Rules above every user rule (priority 950; while any exist, other rules cannot be given 950 or more); see the entry keys below. `Action` (`allow` / `deny`, default allow), `Profile` (default Always) |
| `NetworkBindings` | array of `{GatewayMAC, Profile}` | Network bindings |
| `VPNTriggers` | array of `{Profile, When, Service?}` | `When` is `connected` or `disconnected`; leave out `Service` for any VPN |
| `LockSettings` | bool | A profile chosen by a managed trigger cannot be overridden by hand |
| `HelperDeliversPolicy` | bool | The helper delivers policy to the extension even without triggers |
| `Enforcement` | bool | `true` keeps enforcement (the pf anchor and the DNS proxy) on, `false` keeps it off; the switch is then read-only. Leave it out to let the user decide. It does not affect the network extension's per-app rules, which apply either way |
| `VPNProbeAddresses` | array of strings | The probe addresses VPN triggers use, IPv4 and IPv6 mixed; at least one public IPv4. Replaces the standard and the user's addresses |
| `LockRulesInProfiles` | array of profile names | Nobody can add, change or remove a rule in these profiles (`Always` included); rules already there stay as they are. Usage counts still update |
| `LockProfileList` | bool | Nobody can add, rename or delete a profile. Modes stay the user's unless `Profiles` sets them |
| `PurgeUnmanagedProfiles` | bool | Each time the settings are applied, every profile they don't name is deleted, with its rules and blocklist choices. `default` can't be deleted and stays; it becomes active if the active profile goes |
| `PurgeUnmanagedRules` | bool | Each time the settings are applied, every rule MDM didn't set is deleted, in every profile and in Always |
| `PurgeUnmanagedRulesInLockedProfiles` | bool | The same, but only in the profiles `LockRulesInProfiles` lists; the user's rules in other profiles stay. `PurgeUnmanagedRules` covers this too |
| `PurgeUnmanagedBlocklists` | bool | Each time the settings are applied, every blocklist the user added is deleted, and no profile uses a built-in one (the built-in lists can't be deleted) |
| `DisableUninstall` | bool | The app offers no uninstall: the Uninstall button is off, and the app refuses Homebrew's request to remove its network extension. An administrator can still delete the app |

**Precedence and locking.**

- **Managed values come first.** Managed rules, triggers and profiles take precedence over the user's own.
- **Every key is optional.** A profile can set any one key, or any mix. What it leaves out stays the user's to set, in the app and the CLI. Within a key, only what is listed is locked: a `Profiles` entry without `Mode` creates the profile in Alert mode and leaves its mode to the user.
- **What MDM sets can't be changed on the Mac.** The helper refuses the change and the app shows the setting as managed, greyed out:
  - **Managed rules** can't be edited, disabled, moved to another profile or removed. A rule import leaves them as they are.
  - **Managed profiles** can't be renamed or deleted. This covers any profile that `Profiles`, a managed rule, trigger or binding names, since deleting it would take those with it. The mode is locked only where `Profiles` sets `Mode`. The symbol and blocklist choices stay the user's.
  - **Managed network bindings** can't be removed or pointed at another profile. Other networks stay the user's.
  - **Managed VPN triggers**, **probe addresses** and the **enforcement switch** are read-only. With `Enforcement` set, the helper puts enforcement in that state when the profile arrives and when it starts, before any user logs in. When the key is removed, enforcement stays as it is and the switch is the user's again.
- **Purges run when the settings are applied:** when the profile arrives or changes and each time the helper starts. Something the user adds in between stays until the next one, unless a lock refuses it: pair `PurgeUnmanagedRules` with `LockRulesInProfiles`, and `PurgeUnmanagedProfiles` with `LockProfileList`, to keep the Mac at exactly what MDM sets.
- **Removing the profile releases everything** once the file has stayed gone for 2 seconds (MDM may reinstall a profile by removing and rewriting it). Managed rules are removed; profiles MDM created stay, as ordinary profiles the user can edit.
- **All or nothing.** The file is read all or nothing. One invalid entry refuses the whole file, and the settings applied before stay in force.

**Rule entry keys.** These are shared with the fail-closed recovery list:

- `Host`: an exact name, or `*.example.com` for a domain and its subdomains.
- `Address`: an IP address or a CIDR range.
- `Port`: a port number.
- `BundleID` with `TeamID`: an app by its signed identity. An allow rule needs both, because a bundle id alone is only a claim.
- `Path`: an absolute path to an app or executable.
- `Comment`: free text.
